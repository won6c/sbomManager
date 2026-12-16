#!/bin/sh
# Load the frozen Grype DB (evaluations/devsecops/FREEZE.json) into a Docker volume, offline.
#
#   scripts/grype_db_frozen.sh ARCHIVE.tar.zst [VOLUME]      (default volume: grype-db-measure)
#
# Anchore's listing (grype db list) serves only the newest DB, so the frozen archive cannot be
# fetched again once a newer one is built: keep the .tar.zst (it was downloaded on 2026-12-16
# from https://grype.anchore.io/databases/v6/<path>, path as in FREEZE.json's run log).
# The archive's SHA-256 must equal FREEZE.json grype_db.archive_checksum, and after import
# `grype db status` must report FREEZE.json's build time and schema, or the script fails.
# (evaluations/devsecops/measure.py also compares the checksum that a listing download records;
# a volume made from this script differs there, so measure.py will refuse it: that check is the
# frozen harness of the published measurements and is left as it is.)
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
ARCHIVE=$1; VOL=${2:-grype-db-measure}
WANT=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['grype_db']['archive_checksum'])" "$ROOT/evaluations/devsecops/FREEZE.json")
HAVE="sha256:$(sha256sum < "$ARCHIVE" | cut -d' ' -f1)"
[ "$HAVE" = "$WANT" ] || { echo "archive is $HAVE, FREEZE.json wants $WANT" >&2; exit 1; }
IMG=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['grype']['image'])" "$ROOT/ci/tools.lock.json")
DIR=$(cd "$(dirname "$ARCHIVE")" && pwd); BASE=$(basename "$ARCHIVE")
run() { docker run --rm --network none -v "$VOL:/db" -v "$DIR:/in:ro" -e GRYPE_DB_CACHE_DIR=/db \
          -e GRYPE_DB_AUTO_UPDATE=false -e GRYPE_CHECK_FOR_APP_UPDATE=false "$IMG" "$@"; }
run db import "/in/$BASE"
# a file import does not record the listing URL (with its checksum) in "from", so after import the DB is
# checked by its build time and schema; the bytes were checked above, before import
run db status -o json > "${TMPDIR:-/tmp}/grype_db_status.$$"
python3 - "${TMPDIR:-/tmp}/grype_db_status.$$" "$ROOT/evaluations/devsecops/FREEZE.json" <<'PY'
import json, sys
got = json.load(open(sys.argv[1])); want = json.load(open(sys.argv[2]))["grype_db"]
print("db status:", json.dumps(got))
bad = [k for k in ("built", "schemaVersion") if got.get(k) != want[k]]
sys.exit(f"imported DB differs from FREEZE.json in {bad}" if bad else 0)
PY
rm -f "${TMPDIR:-/tmp}/grype_db_status.$$"
echo "volume $VOL holds the frozen Grype DB (archive $WANT)"
