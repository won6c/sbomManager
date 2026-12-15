#!/bin/bash
# External-binary pilot: link callers against Debian-built static archives.
# Run inside debian:<release> with the repo mounted read-only at /repo and an output dir at /out:
#   bash /repo/evaluations/binsbom/external/build.sh
# Per binary it keeps: .plain (unstripped), .stripped, .map (linker map), .syms (nm function symbols).
# The scrubbed variant and all scoring happen on the host afterwards.
set -u
export DEBIAN_FRONTEND=noninteractive
. /etc/os-release
R=$VERSION_CODENAME
EXT=/repo/evaluations/binsbom/external
APPS=/repo/evaluations/binsbom/corpus/apps
OUT=/out/$R
mkdir -p "$OUT/bin" "$OUT/src" "$OUT/log"

if [ "$R" = bullseye ]; then   # Debian 11 left LTS on 2026-08-31
  printf 'deb http://archive.debian.org/debian bullseye main\ndeb-src http://archive.debian.org/debian bullseye main\ndeb http://archive.debian.org/debian-security bullseye-security main\ndeb-src http://archive.debian.org/debian-security bullseye-security main\n' > /etc/apt/sources.list
  rm -f /etc/apt/sources.list.d/*
else
  sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/debian.sources
fi
apt-get update -qq >/dev/null

# library -> dev package, archives in link order, extra link flags, source package
declare -A PKG=([zlib]=zlib1g-dev [mbedtls]=libmbedtls-dev [sqlite]=libsqlite3-dev [expat]=libexpat1-dev
  [lz4]=liblz4-dev [zstd]=libzstd-dev [pcre2]=libpcre2-dev [libyaml]=libyaml-dev [json-c]=libjson-c-dev
  [c-ares]=libc-ares-dev [nghttp2]=libnghttp2-dev)
declare -A LINK=([zlib]="-lz" [mbedtls]="-lmbedtls -lmbedx509 -lmbedcrypto" [sqlite]="-lsqlite3 -lm -ldl -lz -lpthread"
  [expat]="-lexpat -lm" [lz4]="-llz4" [zstd]="-lzstd -pthread" [pcre2]="-lpcre2-8" [libyaml]="-lyaml"
  [json-c]="-ljson-c -lm" [c-ares]="-lcares" [nghttp2]="-lnghttp2")
declare -A DEF=([nghttp2]="-DNGHTTP2_STATICLIB" [pcre2]="-DPCRE2_CODE_UNIT_WIDTH=8")
NEGPKG="libxml2-dev liblzma-dev libjansson-dev libbrotli-dev liblzo2-dev liblmdb-dev libbearssl-dev"
declare -A NEGLINK=([libxml2]="-lxml2 -lz -llzma -lm" [jansson]="-ljansson" [brotli]="-lbrotlienc -lbrotlidec -lbrotlicommon -lm"
  [lzo2]="-llzo2" [lmdb]="-llmdb -pthread" [bearssl]="-lbearssl")

extra=""; [ "$R" = trixie ] && extra="libxxhash-dev $NEGPKG"
apt-get install -y -qq --no-install-recommends gcc libc6-dev binutils dpkg-dev pkg-config python3 \
  "${PKG[@]}" $extra > "$OUT/log/apt.log" 2>&1 || { echo "apt failed"; tail "$OUT/log/apt.log"; exit 1; }

gcc -dumpfullversion > "$OUT/gcc.txt"
# Debian 13 builds liblz4 against the separate libxxhash (pkg-config --static says so)
[ "$R" = trixie ] && LINK[lz4]="-llz4 -lxxhash"
dpkg-query -W -f '${Package}\t${Version}\t${source:Package}\t${source:Version}\n' > "$OUT/dpkg.tsv"

# link <library> <caller-name> <caller.c> <extra cflags> <link flags>
link() {
  local lib=$1 name=$2 c=$3 cf=$4 lf=$5 base="$OUT/bin/$1/$2"
  mkdir -p "$OUT/bin/$lib"
  if gcc -O2 -w $cf "$c" -static -Wl,-Map="$base.map" $lf -pthread -o "$base.plain" >> "$OUT/log/link.log" 2>&1; then
    nm "$base.plain" | awk '$2 ~ /^[Tt]$/ {print $3}' | sort -u > "$base.syms"
    strip --strip-all -o "$base.stripped" "$base.plain"
    printf '{"release":"%s","library":"%s","caller":"%s","status":"ok"}\n' "$R" "$lib" "$name" >> "$OUT/built.jsonl"
  else
    echo "FAILED $lib $name" >> "$OUT/log/link.log"
    printf '{"release":"%s","library":"%s","caller":"%s","status":"link_failed"}\n' "$R" "$lib" "$name" >> "$OUT/built.jsonl"
  fi
}

: > "$OUT/built.jsonl"; rm -rf "$OUT/bin"; : > "$OUT/log/link.log"; rm -f "$OUT/examples.sha256"
for lib in "${!PKG[@]}"; do
  for c in "$APPS/$lib"/*.c; do
    link "$lib" "$(basename "$c" .c)" "$c" "${DEF[$lib]:-}" "${LINK[$lib]}"
  done
  # upstream example from the exact installed source version
  src=$(dpkg-query -W -f '${source:Package}' "${PKG[$lib]}"); ver=$(dpkg-query -W -f '${source:Version}' "${PKG[$lib]}")
  ex=$(python3 -c "import json,sys;e=json.load(open('$EXT/examples.json')).get('$lib');print('' if not e else e.get('path') or e['path_by_release']['$R'])")
  [ -z "$ex" ] && continue
  ( cd "$OUT/src" && [ -d "$lib" ] || { mkdir -p "$lib" && cd "$lib" && apt-get source -qq "$src=$ver" >> "$OUT/log/source.log" 2>&1; } )
  dir=$(find "$OUT/src/$lib" -mindepth 1 -maxdepth 1 -type d | head -1)
  if [ -n "$dir" ] && [ -f "$dir/$ex" ]; then
    sha256sum "$dir/$ex" | sed "s#$OUT/##" >> "$OUT/examples.sha256"
    link "$lib" "upstream_$(basename "$ex" .c)" "$dir/$ex" "${DEF[$lib]:-} -I$dir -I$dir/include -I$dir/src" "${LINK[$lib]}"
  else
    printf '{"release":"%s","library":"%s","caller":"upstream","status":"example_missing","path":"%s"}\n' "$R" "$lib" "$ex" >> "$OUT/built.jsonl"
  fi
done

# negatives: plain hello, and (trixie) similar libraries that are not in the DB
link none hello /repo/evaluations/binsbom/corpus/apps/neg/hello.c "" ""
if [ "$R" = trixie ]; then
  for n in "${!NEGLINK[@]}"; do link "neg-$n" "${n}_app" "$EXT/negapps/${n}_app.c" "$(pkg-config --cflags libxml-2.0 2>/dev/null)" "${NEGLINK[$n]}"; done
fi
sha256sum /usr/lib/x86_64-linux-gnu/*.a 2>/dev/null | sed 's#/usr/lib/x86_64-linux-gnu/##' > "$OUT/archives.sha256"
( cd "$OUT/bin" && find . -name '*.plain' -o -name '*.stripped' | sort | xargs sha256sum ) > "$OUT/binaries.sha256"
grep -c '"ok"' "$OUT/built.jsonl"; grep -v '"ok"' "$OUT/built.jsonl" || true
