# zlib: the plain source files, no configure step.
VERSIONS="1.2.8 1.2.11 1.2.12 1.2.13 1.3 1.3.1"
APPS="inflate_only deflate_only gzip_header"
fetch() {
  for v in $VERSIONS; do get zlib-$v.tar.gz https://zlib.net/fossils/zlib-$v.tar.gz; done
}
# build_lib <toolchain> <cc> <flags> <version> <dir>: writes <dir>/lib.a, sets APP_INC
build_lib() {
  src=/src/zlib-$4
  compile_all "$2" "$3" "$5/obj" "-I$src" \
    $(for s in adler32 compress crc32 deflate gzclose gzlib gzread gzwrite infback \
               inffast inflate inftrees trees uncompr zutil; do echo $src/$s.c; done)
  ar rcs "$5/lib.a" "$5"/obj/*.o
  APP_INC="-I$src"
}
