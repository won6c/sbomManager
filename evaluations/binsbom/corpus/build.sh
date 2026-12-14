#!/bin/sh
# Builds, per library:
#   lib/<library>/<toolchain>/<version>/lib.a   reference objects for the DB
#   bin/<library>/<toolchain>/<version>/<app>_<link>.<variant>   binaries under test
# plus neg/ (binaries with neither library) and manifest.jsonl.
set -eu
OUT=$1
# toolchain name | compiler | flags.  -ffunction-sections is what lets
# --gc-sections drop single unused functions, as firmware builds commonly do.
TOOLCHAINS="gcc-O2:gcc:-O2 gcc-Os:gcc:-Os clang-O2:clang:-O2"
COMMON="-ffunction-sections -fdata-sections -w -Wno-error=implicit-function-declaration"
JOBS=$(nproc)
mkdir -p "$OUT"
manifest="$OUT/manifest.jsonl"; : > "$manifest"

# compile_all <cc> <flags> <objdir> <include flags> <sources...>
compile_all() {
  cc=$1; flags=$2; objdir=$3; inc=$4; shift 4
  mkdir -p "$objdir"
  printf '%s\n' "$@" | xargs -P "$JOBS" -I{} sh -c \
    'f={}; b=$(basename "$f" .c); '"$cc $flags $COMMON $inc"' -c "$f" -o '"$objdir"'/$b.o'
}

# link_variants <library> <toolchain> <version> <cc> <flags> <app> <lib.a> <include flags> [extra]
link_variants() {
  lib=$1; tc=$2; v=$3; cc=$4; flags=$5; app=$6; archive=$7; inc=$8
  for link in default gc; do
    ldflags=""; [ $link = gc ] && ldflags="-Wl,--gc-sections"
    base="$lib/$tc/$v/${app}_$link"; mkdir -p "$OUT/bin/$lib/$tc/$v"
    $cc $flags -w $inc "/src/apps/$lib/$app.c" "$archive" -static $ldflags -o "$OUT/bin/$base.plain"
    # ground truth: every function symbol the linker kept
    nm "$OUT/bin/$base.plain" | awk '$2 ~ /^[Tt]$/ {print $3}' | sort -u > "$OUT/bin/$base.syms"
    strip --strip-all -o "$OUT/bin/$base.stripped" "$OUT/bin/$base.plain"
    python3 /src/scrub.py "$OUT/bin/$base.stripped" "$OUT/bin/$base.scrubbed" "$v" 2>/dev/null
    for var in plain stripped scrubbed; do
      printf '{"path":"bin/%s.%s","library":"%s","version":"%s","toolchain":"%s","app":"%s","link":"%s","variant":"%s","symbols":"bin/%s.syms"}\n' \
        "$base" "$var" "$lib" "$v" "$tc" "$app" "$link" "$var" "$base" >> "$manifest"
    done
  done
}

for tc in $TOOLCHAINS; do
  name=${tc%%:*}; rest=${tc#*:}; cc=${rest%%:*}; flags=${rest#*:}

  for v in 1.2.8 1.2.11 1.2.12 1.2.13 1.3 1.3.1; do
    d="$OUT/lib/zlib/$name/$v"; src=/src/zlib-$v
    compile_all "$cc" "$flags" "$d/obj" "-I$src" \
      $(for s in adler32 compress crc32 deflate gzclose gzlib gzread gzwrite infback \
                 inffast inflate inftrees trees uncompr zutil; do echo $src/$s.c; done)
    ar rcs "$d/lib.a" "$d"/obj/*.o
    for app in inflate_only deflate_only gzip_header; do
      link_variants zlib "$name" "$v" "$cc" "$flags" "$app" "$d/lib.a" "-I$src"
    done
  done

  for v in 2.28.0 2.28.4 2.28.8 3.4.1 3.5.2 3.6.0; do
    d="$OUT/lib/mbedtls/$name/$v"; src=/src/mbedtls-$v
    compile_all "$cc" "$flags" "$d/obj" "-I$src/include -I$src/library" $src/library/*.c
    ar rcs "$d/lib.a" "$d"/obj/*.o
    for app in hash_only tls_client csr_writer; do
      link_variants mbedtls "$name" "$v" "$cc" "$flags" "$app" "$d/lib.a" "-I$src/include"
    done
  done
done

# Negative controls: binaries that contain neither library. busybox has its own
# gunzip and CRC-32 tables; libdeflate is an independent DEFLATE implementation.
mkdir -p "$OUT/neg"
cp /bin/busybox.static "$OUT/neg/busybox.plain"
gcc -O2 /src/apps/neg/libdeflate_app.c /usr/lib/libdeflate.a -static -o "$OUT/neg/libdeflate.plain"
gcc -O2 /src/apps/neg/hello.c -static -o "$OUT/neg/hello.plain"
gcc -O2 /src/apps/neg/xz_app.c /usr/lib/liblzma.a -static -o "$OUT/neg/xz.plain"
gcc -O2 /src/apps/neg/bzip2_app.c /usr/lib/libbz2.a -static -o "$OUT/neg/bzip2.plain"
gcc -O2 /src/apps/neg/openssl_app.c /usr/lib/libssl.a /usr/lib/libcrypto.a -static -o "$OUT/neg/openssl.plain"
for b in busybox libdeflate hello xz bzip2 openssl; do
  strip --strip-all -o "$OUT/neg/$b.stripped" "$OUT/neg/$b.plain"
  for var in plain stripped; do
    printf '{"path":"neg/%s.%s","library":"none","version":null,"toolchain":"n/a","app":"%s","link":"n/a","variant":"%s","symbols":null}\n' \
      "$b" "$var" "$b" "$var" >> "$manifest"
  done
done
# Background: unrelated crypto libraries. A pattern that also occurs here
# (spec constants such as SHA-256 K, S-boxes, curve parameters; tiny helpers)
# is "generic" and cannot identify a library. Kept disjoint from neg/.
mkdir -p "$OUT/background"
cp /usr/lib/libgcrypt.a /usr/lib/libnettle.a /usr/lib/libhogweed.a /usr/lib/libsodium.a /usr/lib/libwolfssl.a "$OUT/background/"
echo "built $(wc -l < "$manifest") binaries"
