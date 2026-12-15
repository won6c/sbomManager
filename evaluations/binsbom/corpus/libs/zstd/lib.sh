# Zstandard: lib/common, lib/compress, lib/decompress (what lib/Makefile puts in
# libzstd.a minus dictBuilder/legacy/deprecated). ZSTD_DISABLE_ASM is defined so
# that decompress/huf_decompress_amd64.S (1.5.1+) is not needed: the C fallback
# is compiled instead (releases without the .S file ignore the define).
# Multithreading stays off and legacy-format support stays at its source default (0).
# GitHub tag archives.
VERSIONS="1.3.4 1.3.7 1.4.5 1.5.0 1.5.5 1.5.7"
APPS="compress_only decompress_only stream_roundtrip"
fetch() {
  for v in $VERSIONS; do get zstd-$v.tar.gz https://github.com/facebook/zstd/archive/refs/tags/v$v.tar.gz; done
}
build_lib() {
  src=/src/zstd-$4
  compile_all "$2" "$3" "$5/obj" "-DZSTD_DISABLE_ASM -I$src/lib -I$src/lib/common" \
    $src/lib/common/*.c $src/lib/compress/*.c $src/lib/decompress/*.c
  ar rcs "$5/lib.a" "$5"/obj/*.o && rm -rf "$5/obj"
  APP_INC="-I$src/lib"
}
