#!/usr/bin/env bash
# Static firmware slice: unblob -> root file system -> Syft + binsbom presence inventory -> Grype on the
# version-matchable subset -> ELF hardening -> certificates/keys + Gitleaks -> one summary.
#   scripts/firmware_pipeline.sh FIRMWARE_IMAGE OUT_DIR PRESENCE_DB
# No source SBOM exists for a downloaded image, so there is no drift step: this is an inventory of what shipped.
# Nothing from the image is executed. unblob runs without network, with CPU/memory/time/depth caps.
set -uo pipefail
FW=$(cd "$(dirname "$1")" && pwd)/$(basename "$1"); OUT=$(mkdir -p "$2" && cd "$2" && pwd)
DB=$(cd "$(dirname "$3")" && pwd)/$(basename "$3")
ROOT=$(cd "$(dirname "$0")/.." && pwd); CI_DIR=${CI_DIR:-$ROOT/ci}; PY=${PYTHON:-python3}
export PYTHONPATH="$ROOT/src"
img() { python3 -c "import json,sys;print(json.load(open('$CI_DIR/tools.lock.json'))[sys.argv[1]]['image'])" "$1"; }
U="$(id -u):$(id -g)"
MAX_EXTRACT_MB=${MAX_EXTRACT_MB:-4096}
STEPS="$OUT/steps.tsv"; : > "$STEPS"
step() { printf '%s\t%s\n' "$1" "$2" >> "$STEPS"; }
finish() {
  $PY - "$OUT" "$FW" <<'PY'
import json, sys, hashlib
out, fw = sys.argv[1], sys.argv[2]
steps = dict(l.rstrip("\n").split("\t", 1) for l in open(f"{out}/steps.tsv") if "\t" in l)
h = hashlib.sha256(open(fw, "rb").read()).hexdigest()
st = "ok" if steps and all(v.startswith("ok") for v in steps.values()) else "failed"
json.dump({"input": fw.rsplit("/", 1)[-1], "input_sha256": h, "status": st, "steps": steps},
          open(f"{out}/status.json", "w"), indent=2)
PY
  $PY -m devsecops.firmware summary "$OUT" --markdown "$OUT/summary.md" >/dev/null
  cat "$OUT/summary.md"
  # report-only: findings do not fail the run, but any step that did not run to completion does
  $PY -c "import json,sys;sys.exit(json.load(open(sys.argv[1]))['status']!='ok')" "$OUT/status.json" || exit 1
}
trap finish EXIT

echo "[1/7] extract (unblob)"
# The extraction writes to a size-capped tmpfs inside the container, so an archive bomb hits ENOSPC there
# instead of filling the runner's disk; the result leaves the container as a tar stream.
rm -rf "$OUT/extract"; mkdir -p "$OUT/extract"
if timeout 1200 docker run --rm --network none --memory "$((MAX_EXTRACT_MB + 2048))m" --cpus 2 --pids-limit 512 \
     --user "$U" -w /tmp --tmpfs /tmp:rw,mode=1777 --tmpfs "/work:rw,size=${MAX_EXTRACT_MB}m,mode=1777" \
     -v "$(dirname "$FW"):/in:ro" --entrypoint sh "$(img unblob)" \
     -c 'mkdir /work/x; unblob -e /work/x -d 8 --report /work/x/unblob-report.json "$1" >&2; rc=$?
         echo "extract_used_mb=$(du -sm /work | cut -f1)" >&2; [ $rc -eq 0 ] && tar -C /work/x -cf - .; exit $rc' \
     sh "/in/$(basename "$FW")" 2> "$OUT/unblob.log" | tar -x -C "$OUT/extract"; then
  step extract "ok ($(du -sm "$OUT/extract" | cut -f1) MB, cap ${MAX_EXTRACT_MB} MB)"
else
  USED=$(grep -ao 'extract_used_mb=[0-9]*' "$OUT/unblob.log" | tail -1 | cut -d= -f2)
  if [ -n "$USED" ] && [ "$USED" -ge $((MAX_EXTRACT_MB * 95 / 100)) ]; then
    step extract "failed: extraction reached the ${MAX_EXTRACT_MB} MB cap (${USED} MB used)"
  else step extract "failed: unblob error (see unblob.log; encrypted or unsupported images end here)"; fi
  exit 1
fi

echo "[2/7] root file system"
if $PY -m devsecops.firmware rootfs "$OUT/extract" --clean-to "$OUT/rootfs" --out "$OUT/rootfs.json"; then
  step rootfs "ok"
else
  step rootfs "failed: no root file system found"; exit 1
fi
rm -rf "$OUT/extract"   # the clean copy is all later steps read

echo "[3/7] inventory (Syft + binsbom presence)"
docker run --rm --network none --user "$U" --tmpfs /tmp:rw,exec,mode=1777 -e HOME=/tmp -e SYFT_CHECK_FOR_APP_UPDATE=false \
  -v "$OUT/rootfs:/in:ro" -v "$OUT:/out" "$(img syft)" dir:/in -o cyclonedx-json=/out/syft.cdx.json -q \
  && $PY -m devsecops.presence "$OUT/rootfs" --db "$DB" -o "$OUT/presence.json" \
  && $PY -m devsecops.merge "$OUT/syft.cdx.json" "$OUT/presence.json" --out "$OUT/artifact.cdx.json" --grype-out "$OUT/artifact.grype.cdx.json" \
  && step inventory ok || step inventory failed

echo "[4/7] known vulnerabilities (Grype, report only)"
if [ -f "$OUT/artifact.grype.cdx.json" ]; then
  docker volume create grype-db >/dev/null
  docker run --rm -v grype-db:/db -e GRYPE_DB_CACHE_DIR=/db "$(img grype)" db update >/dev/null
  docker run --rm -v grype-db:/db -e GRYPE_DB_CACHE_DIR=/db "$(img grype)" db status -o json > "$OUT/grype-db-status.json"
  docker run --rm --network none -v grype-db:/db -e GRYPE_DB_CACHE_DIR=/db -e GRYPE_DB_AUTO_UPDATE=false -e GRYPE_CHECK_FOR_APP_UPDATE=false \
    -v "$OUT:/out" "$(img grype)" sbom:/out/artifact.grype.cdx.json -o json --file /out/grype.json \
  && { rm -f "$OUT/gate.json"; $PY -m devsecops.gate "$OUT/grype.json" --sbom "$OUT/artifact.cdx.json" --out "$OUT/gate.json" --markdown "$OUT/gate.md" >/dev/null;
         [ -s "$OUT/gate.json" ] && step vulnerabilities ok || step vulnerabilities "failed: gate did not produce a report"; } \
  || step vulnerabilities failed
else step vulnerabilities "failed: no inventory"; fi

echo "[5/7] ELF hardening"
$PY -m devsecops.elf_hardening "$OUT/rootfs" --json "$OUT/hardening.json" --sarif "$OUT/hardening.sarif" --markdown "$OUT/hardening.md" >/dev/null \
  && step hardening ok || step hardening failed

echo "[6/7] certificates and keys"
$PY -m devsecops.firmware certs "$OUT/rootfs" --out "$OUT/certs.json" && step certs ok || step certs failed

echo "[6b] cryptographic constants (experimental CBOM prototype)"
$PY -m devsecops.crypto_inventory "$OUT/rootfs" --out "$OUT/cbom.cdx.json" >/dev/null \
  && step crypto-inventory "ok (experimental)" || step crypto-inventory failed

echo "[7/7] secrets (Gitleaks, redacted)"
docker run --rm --network none --user "$U" -v "$OUT/rootfs:/in:ro" -v "$OUT:/out" "$(img gitleaks)" \
  detect --no-git --source /in --redact --report-format sarif --report-path /out/gitleaks.sarif --exit-code 0 > "$OUT/gitleaks.log" 2>&1 \
  && step secrets ok || step secrets failed
rm -rf "$OUT/rootfs"
