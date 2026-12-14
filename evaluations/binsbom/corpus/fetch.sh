#!/bin/sh
# Download library sources into dl/ and verify them against SHA256SUMS.
set -eu
cd "$(dirname "$0")"; mkdir -p dl
get() { [ -f "dl/$1" ] || curl -fsSL -o "dl/$1" "$2"; }
for v in 1.2.8 1.2.11 1.2.12 1.2.13 1.3 1.3.1; do
  get zlib-$v.tar.gz https://zlib.net/fossils/zlib-$v.tar.gz
done
# Release assets where Mbed TLS publishes one, otherwise the tag archive.
for v in 2.28.8 3.6.0; do
  get mbedtls-$v.tar.bz2 https://github.com/Mbed-TLS/mbedtls/releases/download/v$v/mbedtls-$v.tar.bz2
done
for v in 2.28.0 2.28.4 3.4.1 3.5.2; do
  get mbedtls-$v.tar.gz https://github.com/Mbed-TLS/mbedtls/archive/refs/tags/v$v.tar.gz
done
(cd dl && sha256sum -c ../SHA256SUMS)
