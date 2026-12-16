#!/bin/sh
# M1 links, run inside the build stage (sources in /src). One bundle directory per case under /bi.
# DISTRO=debian12 builds every case except not-debian12; DISTRO=other builds only not-debian12.
set -eu
W=buildinfo_wrap.sh
BZ="-Wl,-Bstatic -lz -Wl,-Bdynamic"
mkdir -p /out /bi
c() { name=$1; shift; mkdir -p "/bi/$name"; $W "/bi/$name" -- gcc -O2 "-DCASE=\"$name\"" "$@"; }
cd /src
if [ "$DISTRO" = other ]; then
  c not-debian12 zuse.c -o /out/not-debian12 $BZ
  exit 0
fi
c normal zuse.c -o /out/normal $BZ
c unused-l nouse.c -o /out/unused-l $BZ
c gc -ffunction-sections gcuse.c -o /out/gc -Wl,--gc-sections $BZ
c lto -flto zuse.c -o /out/lto $BZ
c stripped zuse.c -o /out/stripped $BZ
strip /out/stripped
mkdir -p /bi/two
$W /bi/two -- gcc -O2 '-DCASE="two-a"' zuse.c -o /out/two-a $BZ
$W /bi/two -- gcc -O2 '-DCASE="two-b"' nouse.c -o /out/two-b $BZ
mkdir -p /tmp/zcopy && cp /usr/lib/x86_64-linux-gnu/libz.a /tmp/zcopy/
c copied zuse.c -o /out/copied -L/tmp/zcopy $BZ
gcc -O2 -c foo.c -o /tmp/foo.o && ar rcs /tmp/libfoo.a /tmp/foo.o
c own-archive usefoo.c -o /out/own-archive /tmp/libfoo.a
cp /tmp/libfoo.a ./libfoorel.a
c relative usefoo.c -o /out/relative ./libfoorel.a
ar rcsT /tmp/libthin.a /tmp/foo.o
c thin usefoo.c -o /out/thin /tmp/libthin.a
mkdir -p /tmp/d1 /tmp/d2
gcc -O2 -c foo.c -o /tmp/d1/foo.o && gcc -O2 -c foo2.c -o /tmp/d2/foo.o && ar q /tmp/libdup.a /tmp/d1/foo.o /tmp/d2/foo.o
c dup-members usefoo.c -o /out/dup-members /tmp/libdup.a
c mixed mixed.c -o /out/mixed /tmp/libdup.a $BZ
mkdir -p "/tmp/sp ace" && cp /tmp/libfoo.a "/tmp/sp ace/libfoo.a"
c space-path usefoo.c -o /out/space-path "/tmp/sp ace/libfoo.a"
c broken-map zuse.c -o /out/broken-map $BZ
gcc -O2 '-DCASE="no-record"' zuse.c -o /out/no-record $BZ
