#!/bin/sh
# Download library sources into dl/ and verify them against libs/<lib>/SHA256SUMS.
# usage: fetch.sh [library...]   (default: every libs/*/)
set -eu
cd "$(dirname "$0")"; mkdir -p dl
# atomic: a half-written download is never seen under its final name
get() { [ -f "dl/$1" ] || { curl -fsSL -o "dl/.$1.part" "$2" && mv "dl/.$1.part" "dl/$1"; }; }
libs=${*:-$(ls libs)}
for lib in $libs; do
  ( . "libs/$lib/lib.sh"; fetch )
  (cd dl && sha256sum -c "../libs/$lib/SHA256SUMS")
done
