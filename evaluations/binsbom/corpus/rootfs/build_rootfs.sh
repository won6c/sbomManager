#!/bin/sh
# Assembles a small firmware-like root filesystem from corpus binaries plus
# Alpine packages, and writes expected.json (what is truly in each file).
# Run inside the binsbom-corpus image with the corpus output mounted at /out:
#   docker run --rm -u $(id -u):$(id -g) -v $PWD/corpus_out:/out binsbom-corpus sh /src/rootfs/build_rootfs.sh
set -eu
O=/out/rootfs; rm -rf "$O"; mkdir -p "$O/bin" "$O/usr/bin" "$O/usr/sbin" "$O/lib/apk/db"
B=/out/bin

cp /bin/busybox.static                                  "$O/bin/busybox"
cp $B/mbedtls/gcc-O2/3.6.0/tls_client_default.stripped  "$O/usr/bin/fw-updater"
cp $B/zlib/gcc-Os/1.2.11/gzip_header_gc.scrubbed        "$O/usr/sbin/logd"
cp $B/mbedtls/clang-O2/2.28.0/csr_writer_gc.stripped    "$O/usr/bin/csr-tool"
cp /out/neg/openssl.stripped                            "$O/usr/bin/ssl-probe"
# negatives: no truth row, so anything reported for them is a false positive
cp /out/neg/libdeflate.stripped                         "$O/usr/bin/gzip-lite"   # zlib-like tables, not zlib
cp /out/neg/xz.stripped                                 "$O/usr/bin/xz"

# dynamically linked against the distro zlib, with its apk database entry
gcc -O2 /src/apps/zlib/gzip_header.c -lz -o "$O/usr/bin/zpipe"
strip "$O/usr/bin/zpipe"
cp /lib/libz.so.1.3.2 "$O/lib/libz.so.1"
cp /lib/ld-musl-x86_64.so.1 "$O/lib/ld-musl-x86_64.so.1"
awk -v RS= -v ORS='\n\n' '/\nP:(zlib|musl)\n/' /lib/apk/db/installed > "$O/lib/apk/db/installed"

# a build that declares itself through an ELF package note
echo 'int main(void){return 0;}' > /tmp/noted.c
gcc -O2 /tmp/noted.c -static -Xlinker '--package-metadata={"type":"apk","name":"noted","version":"1.0.0"}' \
    -o "$O/usr/bin/noted"

zv=$(apk info -v 2>/dev/null | sed -n 's/^zlib-\([0-9.]*\)-r.*/\1/p')
ov=$(apk info -v 2>/dev/null | sed -n 's/^openssl-libs-static-\([0-9.]*\)-r.*/\1/p')
bv=$(apk info -v 2>/dev/null | sed -n 's/^busybox-static-\([0-9.]*\)-r.*/\1/p')
mv=$(apk info -v 2>/dev/null | sed -n 's/^musl-\([0-9.]*\)-r.*/\1/p')
cat > /out/rootfs.expected.json <<JSON
[
  {"path": "/bin/busybox",          "name": "busybox", "version": "$bv", "how": "own binary, named busybox"},
  {"path": "/usr/bin/fw-updater",   "name": "mbedtls", "version": "3.6.0", "how": "static, gcc -O2, banner present"},
  {"path": "/usr/sbin/logd",        "name": "zlib",    "version": "1.2.11", "how": "static, gcc -Os, gc-sections, banner removed"},
  {"path": "/usr/bin/csr-tool",     "name": "mbedtls", "version": "2.28.0", "how": "static, clang -O2, gc-sections, no banner"},
  {"path": "/usr/bin/ssl-probe",    "name": "openssl", "version": "$ov", "how": "static, distro libcrypto/libssl"},
  {"path": "/lib/libz.so.1",        "name": "zlib",    "version": "$zv", "how": "distro shared library (release not in the DB)"},
  {"path": "/lib/apk/db/installed", "name": "zlib",    "version": "$zv", "how": "apk database"},
  {"path": "/lib/apk/db/installed", "name": "musl",    "version": "$mv", "how": "apk database"},
  {"path": "/usr/bin/noted",        "name": "noted",   "version": "1.0.0", "how": "ELF .note.package"}
]
JSON
(cd "$O" && tar cf /out/rootfs.tar .)
echo "rootfs: $(find "$O" -type f | wc -l) files"
