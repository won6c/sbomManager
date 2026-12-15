#!/bin/sh
# Preflight for the external-binary pilot: which distro-built static archives exist.
# Run inside a Debian container:  sh preflight.sh /out/<release>.tsv
# Records, per -dev package: binary version, source package and version, every .a it
# ships with its sha256, and pkg-config --static link flags. Nothing is built here.
set -u
OUT=$1
export DEBIAN_FRONTEND=noninteractive
. /etc/os-release
# Debian 11 left LTS on 2026-08-31 and moved to archive.debian.org
if [ "$VERSION_CODENAME" = bullseye ]; then
  printf 'deb http://archive.debian.org/debian bullseye main\ndeb http://archive.debian.org/debian-security bullseye-security main\n' > /etc/apt/sources.list
  rm -f /etc/apt/sources.list.d/*
fi
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends gcc pkg-config ca-certificates >/dev/null
TARGETS="zlib:zlib1g-dev mbedtls:libmbedtls-dev sqlite:libsqlite3-dev expat:libexpat1-dev lz4:liblz4-dev
zstd:libzstd-dev pcre2:libpcre2-dev libyaml:libyaml-dev json-c:libjson-c-dev c-ares:libc-ares-dev
nghttp2:libnghttp2-dev libmodbus:libmodbus-dev"
NEG="miniz:libminiz-dev libxml2:libxml2-dev jansson:libjansson-dev brotli:libbrotli-dev lzo2:liblzo2-dev
lmdb:liblmdb-dev bearssl:libbearssl-dev cjson:libcjson-dev oniguruma:libonig-dev"
. /etc/os-release
GCC=$(gcc -dumpfullversion)
printf 'role\tlibrary\tpackage\tbin_version\tsrc_package\tsrc_version\tarchive\tsha256\tpkgconfig_static\trelease\tgcc\n' > "$OUT"
for role in target neg; do
  [ $role = target ] && list=$TARGETS || list=$NEG
  for item in $list; do
    lib=${item%%:*}; pkg=${item#*:}
    if ! apt-get install -y -qq --no-install-recommends "$pkg" >/dev/null 2>&1; then
      printf '%s\t%s\t%s\tNOT_AVAILABLE\t\t\t\t\t\t%s\t%s\n' $role $lib $pkg "$VERSION_CODENAME" "$GCC" >> "$OUT"; continue
    fi
    bv=$(dpkg-query -W -f '${Version}' "$pkg")
    sp=$(dpkg-query -W -f '${source:Package}' "$pkg"); sv=$(dpkg-query -W -f '${source:Version}' "$pkg")
    archives=$(dpkg -L "$pkg" | grep '\.a$')
    if [ -z "$archives" ]; then
      pcs=""
      printf '%s\t%s\t%s\t%s\t%s\t%s\tNO_STATIC_ARCHIVE\t\t%s\t%s\t%s\n' $role $lib $pkg "$bv" "$sp" "$sv" "$pcs" "$VERSION_CODENAME" "$GCC" >> "$OUT"
    fi
    for a in $archives; do
      [ -L "$a" ] && a=$(readlink -f "$a")
      n=$(basename "$a" .a); n=${n#lib}; pcs=""
      for c in "$n" "lib$n"; do pkg-config --exists "$c" 2>/dev/null && pcs=$(pkg-config --static --libs "$c" | tr '\t' ' ') && break; done
      printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' $role $lib $pkg "$bv" "$sp" "$sv" "$a" \
        "$(sha256sum "$a" | cut -d' ' -f1)" "$pcs" "$VERSION_CODENAME" "$GCC" >> "$OUT"
    done
  done
done
