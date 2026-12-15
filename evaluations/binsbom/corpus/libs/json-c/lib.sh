# json-c: the library's own build (autotools up to 0.13.1, CMake from 0.14) with
# our compiler and flags, static only. Release tarballs from the json-c S3 bucket.
VERSIONS="0.10 0.11 0.12.1 0.13.1 0.14 0.15"
APPS="config_lookup array_writer kv_cache"
fetch() {
  for v in $VERSIONS; do get json-c-$v.tar.gz https://s3.amazonaws.com/json-c_releases/releases/json-c-$v.tar.gz; done
}
build_lib() {
  b=$5/src; cp -a /src/json-c-$4 "$b"  # -a: keep mtimes, or make reruns automake
  case $4 in
    0.10|0.11|0.12.1|0.13.1)
      # 0.10 names the library libjson, later releases libjson-c
      t=libjson-c.la; [ "$4" = 0.10 ] && t=libjson.la
      (cd "$b" && CC="$2" CFLAGS="$3 $COMMON" ./configure --disable-shared --enable-static >/dev/null &&
        make $t >/dev/null)
      cp "$b"/.libs/${t%.la}.a "$5/lib.a"
      gen=$b ;;
    *)
      cmake -S "$b" -B "$b/_b" -DCMAKE_C_COMPILER="$2" -DCMAKE_BUILD_TYPE= \
        -DCMAKE_C_FLAGS="$3 $COMMON" -DBUILD_SHARED_LIBS=OFF -DBUILD_TESTING=OFF >/dev/null
      make -C "$b/_b" json-c >/dev/null
      cp "$b/_b/libjson-c.a" "$5/lib.a"
      gen=$b/_b ;;
  esac
  # headers for the apps (public headers + the generated json_config.h)
  mkdir -p "$5/include/json-c"
  cp "$b"/*.h "$5/include/json-c/"; cp "$gen/json_config.h" "$5/include/json-c/"
  rm -rf "$b"
  APP_INC="-I$5/include"
}
