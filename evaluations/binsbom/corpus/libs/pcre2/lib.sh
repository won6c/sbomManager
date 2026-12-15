# PCRE2: the 8-bit library only, built from config.h.generic with JIT off
# (configure's and CMake's default) and the shipped character tables.
VERSIONS="10.23 10.32 10.34 10.40 10.45 10.48"
APPS="grep_lines dfa_scan glob_precompile"
fetch() {
  for v in $VERSIONS; do
    get pcre2-$v.tar.gz https://github.com/PCRE2Project/pcre2/releases/download/pcre2-$v/pcre2-$v.tar.gz
  done
}
# build_lib <toolchain> <cc> <flags> <version> <dir>: the shipped configure
# (defaults: 8-bit, Unicode on, JIT off) only writes config.h and pcre2.h; the
# library sources (COMMON_SOURCES in Makefile.am) are compiled with our flags.
build_lib() {
  s=$5/src; cp -r /src/pcre2-$4 "$s"
  (cd "$s" && CC="$2" CFLAGS="$3 $COMMON" ./configure -q --disable-shared --enable-static >/dev/null 2>&1)
  cp "$s/src/pcre2_chartables.c.dist" "$s/src/pcre2_chartables.c"
  srcs=$(awk '/^COMMON_SOURCES *=/,/^$/' "$s/Makefile.am" | tr -d '\\' | tr -s ' \t' '\n' | grep '\.c$')
  # relative source names: no build directory (which names the version) in the objects
  (cd "$s" && compile_all "$2" "$3" "$5/obj" "-DHAVE_CONFIG_H -DPCRE2_CODE_UNIT_WIDTH=8 -Isrc" \
    $srcs src/pcre2_chartables.c)
  ar rcs "$5/lib.a" "$5"/obj/*.o
  mkdir -p "$5/include"; cp "$s/src/pcre2.h" "$5/include/"
  rm -rf "$s" "$5/obj"
  APP_INC="-I$5/include"
}
