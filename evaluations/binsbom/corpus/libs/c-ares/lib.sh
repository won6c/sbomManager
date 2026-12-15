# c-ares: the library's own CMake build with our compiler and flags, static
# library only (no tools, no tests). GitHub release assets.
VERSIONS="1.16.0 1.16.1 1.18.1 1.19.0 1.26.0 1.34.5"
APPS="sortlist_cfg parse_reply resolve_async"
fetch() {
  for v in 1.16.0 1.16.1 1.18.1 1.19.0 1.26.0; do
    get c-ares-$v.tar.gz https://github.com/c-ares/c-ares/releases/download/cares-$(echo $v | tr . _)/c-ares-$v.tar.gz
  done
  get c-ares-1.34.5.tar.gz https://github.com/c-ares/c-ares/releases/download/v1.34.5/c-ares-1.34.5.tar.gz
}
build_lib() {
  b=$5/src; cp -a /src/c-ares-$4 "$b"
  cmake -S "$b" -B "$b/_b" -DCMAKE_C_COMPILER="$2" -DCMAKE_BUILD_TYPE= \
    -DCMAKE_C_FLAGS="$3 $COMMON" -DCARES_STATIC=ON -DCARES_SHARED=OFF \
    -DCARES_BUILD_TOOLS=OFF -DCARES_BUILD_TESTS=OFF -DCARES_INSTALL=OFF >/dev/null
  make -C "$b/_b" >/dev/null
  cp "$(find "$b/_b" -name 'libcares*.a' | head -n 1)" "$5/lib.a"
  # public headers (top level up to 1.16, include/ later) + the generated ares_build.h
  mkdir -p "$5/include"
  if [ -d "$b/include" ]; then cp "$b"/include/*.h "$5/include/"; else cp "$b"/ares*.h "$5/include/"; fi
  cp "$(find "$b/_b" -name ares_build.h | head -n 1)" "$5/include/"
  rm -rf "$b"
  APP_INC="-I$5/include"
}
