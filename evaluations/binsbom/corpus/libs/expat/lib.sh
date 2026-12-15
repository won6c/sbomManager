# Expat: lib/xmlparse.c xmlrole.c xmltok.c (xmltok_impl.c / xmltok_ns.c are
# #included by xmltok.c). The release's own configure is run in a copy only to
# generate expat_config.h (XML_DTD, XML_NS, XML_CONTEXT_BYTES=1024, entropy
# source); the objects are compiled with our flags, not with its Makefile.
VERSIONS="2.4.1 2.4.4 2.5.0 2.6.2 2.6.3 2.6.4"
APPS="sax_count stream_suspend ns_dtd"
fetch() {
  for v in $VERSIONS; do
    get expat-$v.tar.xz https://github.com/libexpat/libexpat/releases/download/R_$(echo $v | tr . _)/expat-$v.tar.xz
  done
}
build_lib() {
  src=/src/expat-$4; b=$5/src
  cp -r "$src" "$b"
  (cd "$b" && ./configure CC="$2" CFLAGS="$3 $COMMON" --disable-shared --enable-static \
      --without-xmlwf --without-examples --without-tests --without-docbook > configure.log 2>&1) \
    || { cat "$b/configure.log" >&2; return 1; }
  compile_all "$2" "$3" "$5/obj" "-DHAVE_EXPAT_CONFIG_H -I$b -I$b/lib" \
    "$b/lib/xmlparse.c" "$b/lib/xmlrole.c" "$b/lib/xmltok.c"
  ar rcs "$5/lib.a" "$5"/obj/*.o && rm -rf "$5/obj"
  rm -rf "$b"
  APP_INC="-I$src/lib"
}
