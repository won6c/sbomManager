# LZ4: lib/*.c (lz4, lz4hc, lz4frame, xxhash; lz4file.c too from 1.10.0),
# plain source files, no configure step. GitHub tag archives.
VERSIONS="1.8.0 1.8.3 1.9.2 1.9.3 1.9.4 1.10.0"
APPS="block_compress block_decompress frame_roundtrip"
fetch() {
  for v in $VERSIONS; do get lz4-$v.tar.gz https://github.com/lz4/lz4/archive/refs/tags/v$v.tar.gz; done
}
build_lib() {
  src=/src/lz4-$4
  compile_all "$2" "$3" "$5/obj" "-I$src/lib" $src/lib/*.c
  ar rcs "$5/lib.a" "$5"/obj/*.o && rm -rf "$5/obj"
  APP_INC="-I$src/lib"
}
