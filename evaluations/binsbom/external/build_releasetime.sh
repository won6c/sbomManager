#!/bin/bash
# Positive challenge set: Debian 11 packages exactly as shipped on release day (2021-08-14, snapshot
# 20210815T000000Z), before any +deb11uN security update. Only libraries whose release-day -dev package differs
# from the final one. Headers and archives come from the extracted release-day .deb and are linked by explicit
# path, so the final system archives cannot be picked up silently. Callers = the same files as the final build.
# Run in debian:bullseye with /repo (ro), /out, and /rt (releasetime dir with debs/).
set -u
export DEBIAN_FRONTEND=noninteractive
printf 'deb http://archive.debian.org/debian bullseye main\ndeb http://archive.debian.org/debian-security bullseye-security main\n' > /etc/apt/sources.list
rm -f /etc/apt/sources.list.d/*
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends gcc libc6-dev binutils zlib1g-dev python3 >/dev/null 2>&1
EXT=/repo/evaluations/binsbom/external; APPS=/repo/evaluations/binsbom/corpus/apps
OUT=/out/bullseye-release; FINALSRC=/out/bullseye/src; L=/usr/lib/x86_64-linux-gnu
mkdir -p "$OUT/bin" "$OUT/log"; : > "$OUT/built.jsonl"; : > "$OUT/log/link.log"
declare -A DEB=([zlib]=zlib1g-dev [mbedtls]=libmbedtls-dev [sqlite]=libsqlite3-dev [expat]=libexpat1-dev
  [pcre2]=libpcre2-dev [json-c]=libjson-c-dev [c-ares]=libc-ares-dev [nghttp2]=libnghttp2-dev)
declare -A AR=([zlib]="libz.a" [mbedtls]="libmbedtls.a libmbedx509.a libmbedcrypto.a" [sqlite]="libsqlite3.a"
  [expat]="libexpat.a" [pcre2]="libpcre2-8.a" [json-c]="libjson-c.a" [c-ares]="libcares.a" [nghttp2]="libnghttp2.a")
declare -A SYS=([sqlite]="-lm -ldl -lz" [expat]="-lm" [json-c]="-lm")
declare -A DEF=([nghttp2]="-DNGHTTP2_STATICLIB" [pcre2]="-DPCRE2_CODE_UNIT_WIDTH=8")
for lib in "${!DEB[@]}"; do
  rt=/tmp/rt/$lib; mkdir -p $rt; dpkg-deb -x /rt/debs/${DEB[$lib]}_*.deb $rt
  arch=""; for a in ${AR[$lib]}; do arch="$arch $rt$L/$a"; sha256sum $rt$L/$a | sed "s#$rt##" >> "$OUT/archives.sha256"; done
  inc="-I$rt/usr/include -I$rt/usr/include/x86_64-linux-gnu"
  callers=$(ls $APPS/$lib/*.c)
  ex=$(python3 -c "import json;e=json.load(open('$EXT/examples.json')).get('$lib');print('' if not e else e.get('path',''))")
  d=$(find $FINALSRC/$lib -mindepth 1 -maxdepth 1 -type d 2>/dev/null | head -1)
  [ -n "$ex" ] && [ -n "$d" ] && [ -f "$d/$ex" ] && callers="$callers $d/$ex"
  for c in $callers; do
    name=$(basename $c .c); case $c in $FINALSRC/*) name=upstream_$name; cf="-I$d -I$d/include -I$d/src";; *) cf="";; esac
    base="$OUT/bin/$lib/$name"; mkdir -p "$OUT/bin/$lib"
    # release-day headers first, then the example's own source dirs
    if gcc -O2 -w ${DEF[$lib]:-} $inc $cf "$c" -static -Wl,-Map="$base.map" $arch ${SYS[$lib]:-} -pthread -o "$base.plain" >> "$OUT/log/link.log" 2>&1; then
      nm "$base.plain" | awk '$2 ~ /^[Tt]$/ {print $3}' | sort -u > "$base.syms"
      strip --strip-all -o "$base.stripped" "$base.plain"
      printf '{"release":"bullseye-release","library":"%s","caller":"%s","status":"ok"}\n' "$lib" "$name" >> "$OUT/built.jsonl"
    else
      printf '{"release":"bullseye-release","library":"%s","caller":"%s","status":"link_failed"}\n' "$lib" "$name" >> "$OUT/built.jsonl"
    fi
  done
  ( cd $rt$L && for a in ${AR[$lib]}; do nm -A --defined-only $a | grep -E " [TtWi] "; done ) >> "$OUT/archive_defs.txt"
done
( cd "$OUT/bin" && find . -name '*.plain' -o -name '*.stripped' | sort | xargs sha256sum ) > "$OUT/binaries.sha256"
grep -c '"ok"' "$OUT/built.jsonl"; grep -v '"ok"' "$OUT/built.jsonl" || true
