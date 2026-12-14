#!/bin/sh
# Builds lib/<toolchain>/<version>/libz.a (reference objects for the
# fingerprint DB) and bin/<...> (the binaries under test) into $1.
set -eu
OUT=$1
VERSIONS="1.2.8 1.2.11 1.2.12 1.2.13 1.3 1.3.1"
SRCS="adler32 compress crc32 deflate gzclose gzlib gzread gzwrite infback inffast inflate inftrees trees uncompr zutil"
# toolchain name | compiler | flags.  -ffunction-sections is what lets
# --gc-sections drop single unused functions, as firmware builds commonly do.
TOOLCHAINS="gcc-O2:gcc:-O2 gcc-Os:gcc:-Os clang-O2:clang:-O2"
mkdir -p "$OUT"
manifest="$OUT/manifest.jsonl"; : > "$manifest"
for tc in $TOOLCHAINS; do
  name=${tc%%:*}; rest=${tc#*:}; cc=${rest%%:*}; flags=${rest#*:}
  for v in $VERSIONS; do
    lib="$OUT/lib/$name/$v"; mkdir -p "$lib/obj"
    for s in $SRCS; do
      $cc $flags -ffunction-sections -fdata-sections -w -Wno-error=implicit-function-declaration -c "/src/zlib-$v/$s.c" \
          -I"/src/zlib-$v" -o "$lib/obj/$s.o"
    done
    ar rcs "$lib/libz.a" "$lib"/obj/*.o
    for app in inflate_only deflate_only gzip_header; do
      for link in default gc; do
        ldflags=""; [ $link = gc ] && ldflags="-Wl,--gc-sections"
        base="$name/$v/${app}_$link"; mkdir -p "$OUT/bin/$name/$v"
        $cc $flags -I"/src/zlib-$v" "/src/apps/$app.c" "$lib/libz.a" \
            -static $ldflags -o "$OUT/bin/$base.plain"
        # ground truth: every function symbol the linker kept
        nm "$OUT/bin/$base.plain" | awk '$2 ~ /^[Tt]$/ {print $3}' | sort -u > "$OUT/bin/$base.syms"
        strip --strip-all -o "$OUT/bin/$base.stripped" "$OUT/bin/$base.plain"
        python3 /src/scrub.py "$OUT/bin/$base.stripped" "$OUT/bin/$base.scrubbed" "$v"
        for var in plain stripped scrubbed; do
          printf '{"path":"bin/%s.%s","library":"zlib","version":"%s","toolchain":"%s","app":"%s","link":"%s","variant":"%s","symbols":"bin/%s.syms"}\n' \
            "$base" "$var" "$v" "$name" "$app" "$link" "$var" "$base" >> "$manifest"
        done
      done
    done
  done
done
# Negative controls: binaries that contain no zlib. busybox has its own gunzip
# and CRC-32 tables; libdeflate is an independent DEFLATE implementation.
mkdir -p "$OUT/neg"
cp /bin/busybox.static "$OUT/neg/busybox.plain"
gcc -O2 /src/apps/libdeflate_app.c /usr/lib/libdeflate.a -static -o "$OUT/neg/libdeflate.plain"
gcc -O2 /src/apps/hello.c -static -o "$OUT/neg/hello.plain"
gcc -O2 /src/apps/xz_app.c /usr/lib/liblzma.a -static -o "$OUT/neg/xz.plain"
gcc -O2 /src/apps/bzip2_app.c /usr/lib/libbz2.a -static -o "$OUT/neg/bzip2.plain"
for b in busybox libdeflate hello xz bzip2; do
  strip --strip-all -o "$OUT/neg/$b.stripped" "$OUT/neg/$b.plain"
  for var in plain stripped; do
    printf '{"path":"neg/%s.%s","library":"none","version":null,"toolchain":"n/a","app":"%s","link":"n/a","variant":"%s","symbols":null}\n' \
      "$b" "$var" "$b" "$var" >> "$manifest"
  done
done
echo "built $(wc -l < "$manifest") binaries"
