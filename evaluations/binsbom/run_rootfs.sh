#!/bin/sh
# Firmware rootfs comparison, end to end. Needs docker, the corpus already
# built (corpus/README) in $1, and a fingerprint DB in $2.
#   sh run_rootfs.sh ../../corpus_out db_all.json
set -eu
C=$(cd "$1" && pwd); DB=$2; HERE=$(cd "$(dirname "$0")" && pwd)
docker run --rm -u "$(id -u):$(id -g)" -v "$C:/out" binsbom-corpus sh /src/rootfs/build_rootfs.sh
docker run --rm -v "$C:/in:ro" anchore/syft:v1.57.2 dir:/in/rootfs -o cyclonedx-json > "$C/syft_rootfs.cdx.json"
PYTHONPATH="$HERE/../../src" python3 -m binsbom scan "dir:$C/rootfs" --db "$DB" -o cyclonedx-json --file "$C/binsbom_rootfs.cdx.json"
python3 "$HERE/compare_syft.py" "$C" --ours "$C/binsbom_rootfs.cdx.json" --syft "$C/syft_rootfs.cdx.json" --out "$HERE/ROOTFS_RESULTS.md"
