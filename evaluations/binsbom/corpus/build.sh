#!/bin/sh
# Builds, per library (one libs/<library>/lib.sh each):
#   lib/<library>/<toolchain>/<version>/lib.a   reference objects for the DB
#   bin/<library>/<toolchain>/<version>/<app>_<link>.<variant>   binaries under test
# plus neg/ (binaries with none of the libraries), background/ and manifest.jsonl.
# usage: build.sh OUT [library...]   (default: every library, and neg/ + background/)
set -eu
OUT=$1; shift
[ $# = 0 ] && NEG=${NEG:-1}
LIBS=${*:-$(ls /src/libs)}
# toolchain name | compiler | flags.  -ffunction-sections is what lets
# --gc-sections drop single unused functions, as firmware builds commonly do.
TOOLCHAINS="gcc-O2:gcc:-O2 gcc-Os:gcc:-Os clang-O2:clang:-O2"
COMMON="-ffunction-sections -fdata-sections -w -Wno-error=implicit-function-declaration"
# libraries built at once; compiler jobs are split between them (7 GB RAM box)
MAX_LIBS=${MAX_LIBS:-3}
JOBS=$(( $(nproc) / MAX_LIBS + 1 ))
mkdir -p "$OUT/.manifest"

# compile_all <cc> <flags> <objdir> <include flags> <sources...>
compile_all() {
  cc=$1; flags=$2; objdir=$3; inc=$4; shift 4
  mkdir -p "$objdir"
  printf '%s\n' "$@" | xargs -P "$JOBS" -I{} sh -c \
    'f={}; b=$(basename "$f" .c); '"$cc $flags $COMMON $inc"' -c "$f" -o '"$objdir"'/$b.o'
}

# link_variants <library> <toolchain> <version> <cc> <flags> <app> <lib.a> <include flags> [link libs]
link_variants() {
  lib=$1; tc=$2; v=$3; cc=$4; flags=$5; app=$6; archive=$7; inc=$8; ldlibs=${9:-}
  for link in default gc; do
    ldflags=""; [ $link = gc ] && ldflags="-Wl,--gc-sections"
    base="$lib/$tc/$v/${app}_$link"; mkdir -p "$OUT/bin/$lib/$tc/$v"
    $cc $flags -w $inc "/src/apps/$lib/$app.c" "$archive" $ldlibs -static $ldflags -o "$OUT/bin/$base.plain"
    # ground truth: every function symbol the linker kept
    nm "$OUT/bin/$base.plain" | awk '$2 ~ /^[Tt]$/ {print $3}' | sort -u > "$OUT/bin/$base.syms"
    strip --strip-all -o "$OUT/bin/$base.stripped" "$OUT/bin/$base.plain"
    python3 /src/scrub.py "$OUT/bin/$base.stripped" "$OUT/bin/$base.scrubbed" "$v" 2>/dev/null
    for var in plain stripped scrubbed; do
      printf '{"path":"bin/%s.%s","library":"%s","version":"%s","toolchain":"%s","app":"%s","link":"%s","variant":"%s","symbols":"bin/%s.syms"}\n' \
        "$base" "$var" "$lib" "$v" "$tc" "$app" "$link" "$var" "$base" >> "$OUT/.manifest/$lib"
    done
  done
}

# One library: every toolchain x version x app. Runs in its own subshell so
# libraries build in parallel and one lib.sh cannot see another's variables.
build_library() {
  lib=$1; : > "$OUT/.manifest/$lib"
  . "/src/libs/$lib/lib.sh"
  for tc in $TOOLCHAINS; do
    name=${tc%%:*}; rest=${tc#*:}; cc=${rest%%:*}; flags=${rest#*:}
    for v in $VERSIONS; do
      d="$OUT/lib/$lib/$name/$v"; rm -rf "$d"; mkdir -p "$d"
      APP_INC=""; APP_LIBS=""
      build_lib "$name" "$cc" "$flags" "$v" "$d"
      [ -f "$d/lib.a" ] || { echo "$lib $name $v: no lib.a" >&2; exit 1; }
      for app in $APPS; do
        link_variants "$lib" "$name" "$v" "$cc" "$flags" "$app" "$d/lib.a" "$APP_INC" "$APP_LIBS"
      done
    done
  done
}

pids=""; fail=0
for lib in $LIBS; do
  ( build_library "$lib" ) > "$OUT/.manifest/$lib.log" 2>&1 &
  pids="$pids $!"
  # at most MAX_LIBS running: wait for the oldest before starting another
  set -- $pids
  if [ $# -ge "$MAX_LIBS" ]; then wait "$1" || fail=1; shift; pids="$*"; fi
done
for p in $pids; do wait "$p" || fail=1; done
for lib in $LIBS; do
  tail -n 5 "$OUT/.manifest/$lib.log" | sed "s/^/[$lib] /" >&2 || true
done
[ $fail = 0 ] || { echo "a library failed to build; see $OUT/.manifest/<lib>.log" >&2; exit 1; }

if [ "${NEG:-0}" = 1 ]; then
  # Negative controls: binaries that contain none of the libraries. busybox has
  # its own gunzip and CRC-32 tables; libdeflate is an independent DEFLATE implementation.
  mkdir -p "$OUT/neg"; : > "$OUT/.manifest/neg"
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
        "$b" "$var" "$b" "$var" >> "$OUT/.manifest/neg"
    done
  done
  # Background: unrelated crypto libraries. A pattern that also occurs here
  # (spec constants such as SHA-256 K, S-boxes, curve parameters; tiny helpers)
  # is "generic" and cannot identify a library. Kept disjoint from neg/.
  mkdir -p "$OUT/background"
  cp /usr/lib/libgcrypt.a /usr/lib/libnettle.a /usr/lib/libhogweed.a /usr/lib/libsodium.a /usr/lib/libwolfssl.a "$OUT/background/"
fi
# manifest = every library built so far in this OUT, plus neg if present
cat $(ls "$OUT"/.manifest/* | grep -v '\.log$') > "$OUT/manifest.jsonl"
echo "manifest: $(wc -l < "$OUT/manifest.jsonl") binaries"
