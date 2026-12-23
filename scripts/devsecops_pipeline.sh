#!/usr/bin/env bash
# Run the static pipeline locally, the same steps CI runs.
#   scripts/devsecops_pipeline.sh SRC_DIR IMAGE_TAG OUT_DIR PRESENCE_DB
# BUILDINFO_EXPECT (trusted, space-separated paths in the image) lists outputs that must have a build record.
# CROSSCHECK=1 adds the own implementations as reports (VULNMATCH_DB: a `vulnmatch fetch` DB file).
# Tools run from images pinned in $CI_DIR/tools.lock.json (default ./ci). In CI, CI_DIR is a checkout of the
# default branch, so a PR cannot change its own pins, drift policy or gate ignores.
set -euo pipefail
SRC=$(cd "$1" && pwd); TAG=$2; OUT=$(mkdir -p "$3" && cd "$3" && pwd); DB=$(cd "$(dirname "$4")" && pwd)/$(basename "$4")
ROOT=$(cd "$(dirname "$0")/.." && pwd)
# trusted config (tool pins, drift policy, gate ignores); CI points this at a default-branch checkout
CI_DIR=${CI_DIR:-$ROOT/ci}
img() { python3 -c "import json,sys;print(json.load(open('$CI_DIR/tools.lock.json'))[sys.argv[1]]['image'])" "$1"; }
PY=${PYTHON:-python3}
export PYTHONPATH="$ROOT/src"
U="$(id -u):$(id -g)"

echo "[1/8] source SBOM (Syft, directory)"
docker run --rm --network none --user "$U" --tmpfs /tmp:rw,exec,mode=1777 -e HOME=/tmp -e SYFT_CHECK_FOR_APP_UPDATE=false -v "$SRC:/in:ro" -v "$OUT:/out" "$(img syft)" \
  dir:/in -o cyclonedx-json=/out/source.cdx.json -q

echo "[2/8] build image"
# the build-record wrapper comes from the trusted checkout as a named build context; a Dockerfile that
# does not use it ignores it
docker build -q --build-context buildinfo-wrap="$ROOT/scripts" -t "$TAG" "$SRC" >/dev/null
# build records: a stage named "buildinfo", if the Dockerfile has one (same build, cached layers, so the
# bundles describe the files in the image just built). Always a fresh directory: no stale bundles.
rm -rf "$OUT/buildinfo"; mkdir -p "$OUT/buildinfo"
docker build -q --build-context buildinfo-wrap="$ROOT/scripts" --target buildinfo \
  --output "type=local,dest=$OUT/buildinfo" "$SRC" >/dev/null 2>&1 || echo "no buildinfo stage: no build records"

echo "[3/8] artifact SBOM (Syft, image archive)"
docker save "$TAG" -o "$OUT/image.tar"
docker run --rm --network none --user "$U" --tmpfs /tmp:rw,exec,mode=1777 -e HOME=/tmp -e SYFT_CHECK_FOR_APP_UPDATE=false -v "$OUT:/out" "$(img syft)" \
  docker-archive:/out/image.tar -o cyclonedx-json=/out/syft.cdx.json 

echo "[4/8] static libraries inside ELF files (binsbom, presence only)"
# never started: the command only lets images without CMD/ENTRYPOINT be created
CID=$(docker create "$TAG" /nonexistent); docker export "$CID" -o "$OUT/rootfs.tar"; docker rm "$CID" >/dev/null
$PY -m devsecops.presence "tar:$OUT/rootfs.tar" --db "$DB" -o "$OUT/presence.json"

BUILD_ARG=()
# runs whenever outputs are expected (so a missing or renamed stage still shows "build record missing")
if [ -n "${BUILDINFO_EXPECT:-}" ] || [ -n "$(ls -A "$OUT/buildinfo")" ]; then
  echo "[4b] build records (self-reported, review-only)"
  EXPECT=(); for p in ${BUILDINFO_EXPECT:-}; do EXPECT+=(--expect "$p"); done
  $PY -m devsecops.buildinfo "$OUT/buildinfo" "tar:$OUT/rootfs.tar" "${EXPECT[@]}" -o "$OUT/buildinfo.json" --markdown "$OUT/buildinfo.md"
  BUILD_ARG=(--build "$OUT/buildinfo.json")
fi

OW_ARG=()
# open-world presence: only with a pack or a prepared offline cache; never downloads here.
# OPENWORLD_CACHE (dir with archive/, literals3/ and literals_go/), OPENWORLD_SNAPSHOT, OPENWORLD_KEYRING, optional OPENWORLD_DF.
# OPENWORLD_PACK (a pack file) runs engine 6 without any of them.
if [ -n "${OPENWORLD_PACK:-}" ]; then
  echo "[4c] open-world names (engine 6, pack, offline, no version)"
  if $PY -m devsecops.openworld_presence "tar:$OUT/rootfs.tar" -o "$OUT/openworld.json" --pack "$OPENWORLD_PACK"; then
    OW_ARG=(--openworld "$OUT/openworld.json")
  else
    echo "open-world failed: reported as not assessed"
  fi
elif [ -n "${OPENWORLD_CACHE:-}" ] && { [ -z "${OPENWORLD_SNAPSHOT:-}" ] || [ -z "${OPENWORLD_KEYRING:-}" ]; }; then
  echo "[4c] open-world skipped: OPENWORLD_CACHE needs OPENWORLD_SNAPSHOT and OPENWORLD_KEYRING (not assessed)"
elif [ -n "${OPENWORLD_CACHE:-}" ]; then
  echo "[4c] open-world names (engine 4, offline cache, no version)"
  DF_ARG=(); [ -n "${OPENWORLD_DF:-}" ] && DF_ARG=(--df "$OPENWORLD_DF")
  if $PY -m devsecops.openworld_presence "tar:$OUT/rootfs.tar" -o "$OUT/openworld.json" \
       --snapshot "$OPENWORLD_SNAPSHOT" --keyring "$OPENWORLD_KEYRING" --cache "$OPENWORLD_CACHE" "${DF_ARG[@]}"; then
    OW_ARG=(--openworld "$OUT/openworld.json")
  else
    echo "open-world failed: reported as not assessed"
  fi
fi

echo "[5/8] merge"
$PY -m devsecops.merge "$OUT/syft.cdx.json" "$OUT/presence.json" "${BUILD_ARG[@]}" "${OW_ARG[@]}" --out "$OUT/artifact.cdx.json" --grype-out "$OUT/artifact.grype.cdx.json"

echo "[6/8] drift"
$PY -m devsecops.drift "$OUT/source.cdx.json" "$OUT/artifact.cdx.json" --policy "$CI_DIR/drift-policy.json" \
  --out "$OUT/drift.json" --markdown "$OUT/drift.md"

echo "[7/8] vulnerabilities (Grype on the version-matchable subset)"
docker volume create grype-db >/dev/null
docker run --rm -v grype-db:/db -e GRYPE_DB_CACHE_DIR=/db "$(img grype)" db update 
# the DB the scan used (built time, schema, archive checksum) is kept next to the results.
# Recorded, not pinned: nightly runs need today's DB.
docker run --rm -v grype-db:/db -e GRYPE_DB_CACHE_DIR=/db "$(img grype)" db status -o json > "$OUT/grype-db-status.json"
$PY -c "import json,sys,urllib.parse as u;p=sys.argv[1];d=json.load(open(p));q=u.parse_qs(u.urlparse(d.get('from','')).query);d['archive_checksum']=q.get('checksum',[None])[0];json.dump(d,open(p,'w'),indent=2);print('grype db',d.get('built'),d['archive_checksum'])" "$OUT/grype-db-status.json"
docker run --rm --network none -v grype-db:/db -e GRYPE_DB_CACHE_DIR=/db -e GRYPE_DB_AUTO_UPDATE=false -e GRYPE_CHECK_FOR_APP_UPDATE=false -v "$OUT:/out" "$(img grype)" \
  sbom:/out/artifact.grype.cdx.json -o json --file /out/grype.json 
docker run --rm --network none -v grype-db:/db -e GRYPE_DB_CACHE_DIR=/db -e GRYPE_DB_AUTO_UPDATE=false -e GRYPE_CHECK_FOR_APP_UPDATE=false -v "$OUT:/out" "$(img grype)" \
  sbom:/out/artifact.grype.cdx.json -o sarif --file /out/grype.sarif 

if [ "${CROSSCHECK:-0}" = 1 ]; then
  # own implementations next to the pinned tools: reports only, never part of the gate, never fatal
  echo "[7b] cross-checks (own catalog + integrity, entry-point load path, secrets; vulnmatch if VULNMATCH_DB)"
  mkdir -p "$OUT/crosscheck"
  $PY -m devsecops.catalog "tar:$OUT/rootfs.tar" --verify -o "$OUT/crosscheck/catalog.cdx.json" \
    --summary "$OUT/crosscheck/integrity.json" || echo "catalog failed (report only)"
  docker image inspect "$TAG" > "$OUT/crosscheck/image-inspect.json" \
    && $PY -m devsecops.loadpath "tar:$OUT/rootfs.tar" --config "$OUT/crosscheck/image-inspect.json" \
         -o "$OUT/crosscheck/loadpath.json" || echo "loadpath failed (report only)"
  $PY -m devsecops.secrets "$SRC" --json "$OUT/crosscheck/secrets.json" --sarif "$OUT/crosscheck/secrets.sarif" \
    || echo "secrets failed (report only)"
  if [ -n "${VULNMATCH_DB:-}" ]; then
    $PY -m devsecops.vulnmatch match "$OUT/syft.cdx.json" --db "$VULNMATCH_DB" -o "$OUT/crosscheck/vulnmatch.json" \
      && $PY -m devsecops.vulnmatch compare "$OUT/crosscheck/vulnmatch.json" "$OUT/grype.json" --db "$VULNMATCH_DB" \
           -o "$OUT/crosscheck/vulnmatch-vs-grype.json" || echo "vulnmatch failed (report only)"
  fi
fi

echo "[8/8] gate"
rm -f "$OUT/image.tar" "$OUT/rootfs.tar"
$PY -m devsecops.gate "$OUT/grype.json" --ignores "$CI_DIR/gate-ignores.json" --sbom "$OUT/artifact.cdx.json" --out "$OUT/gate.json" --markdown "$OUT/gate.md"
