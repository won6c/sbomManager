#!/bin/sh
# Download the zlib release tarballs into dl/ and verify them.
set -eu
cd "$(dirname "$0")"; mkdir -p dl
for v in 1.2.8 1.2.11 1.2.12 1.2.13 1.3 1.3.1; do
  [ -f dl/zlib-$v.tar.gz ] || curl -fsSL -o dl/zlib-$v.tar.gz https://zlib.net/fossils/zlib-$v.tar.gz
done
(cd dl && sha256sum -c ../SHA256SUMS)
