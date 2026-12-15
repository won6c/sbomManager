# nghttp2: lib/*.c only (the HTTP/2 library; no nghttp/nghttpd/nghttpx/h2load,
# no hpack tools). Upstream release tarballs. The library's own CMake is run
# with ENABLE_LIB_ONLY only to generate config.h; the sources are then compiled
# with our flags plus the defines lib/CMakeLists.txt adds for a static library.
VERSIONS="1.31.0 1.40.0 1.55.0 1.57.0 1.61.0 1.68.1"
APPS="h2_server h2_reqgen hpack_codec"
fetch() {
  for v in $VERSIONS; do
    get nghttp2-$v.tar.xz https://github.com/nghttp2/nghttp2/releases/download/v$v/nghttp2-$v.tar.xz
  done
}
build_lib() {
  src=/src/nghttp2-$4; b=$5/build
  cp -r "$src" "$5/src"
  mkdir -p "$b"
  # option names changed in 1.60 (ENABLE_*_LIB -> BUILD_*_LIBS); pass both
  (cd "$b" && cmake -Wno-dev -S "$5/src" -B . -DENABLE_LIB_ONLY=ON \
      -DENABLE_SHARED_LIB=OFF -DENABLE_STATIC_LIB=ON -DBUILD_SHARED_LIBS=OFF -DBUILD_STATIC_LIBS=ON \
      -DCMAKE_BUILD_TYPE= -DCMAKE_C_COMPILER="$2" -DCMAKE_C_FLAGS="$3 $COMMON" >/dev/null)
  [ -f "$b/config.h" ] || { echo "nghttp2 $4: cmake did not write config.h" >&2; exit 1; }
  compile_all "$2" "$3" "$5/obj" \
    "-DHAVE_CONFIG_H -DBUILDING_NGHTTP2 -DNGHTTP2_STATICLIB -I$b -I$b/lib/includes -I$5/src/lib/includes -I$5/src/lib" \
    $5/src/lib/*.c
  ar rcs "$5/lib.a" "$5"/obj/*.o
  rm -rf "$5/src" "$b" "$5/obj"
  APP_INC="-DNGHTTP2_STATICLIB -I$src/lib/includes"
}
