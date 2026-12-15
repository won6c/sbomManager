# libmodbus: src/modbus*.c (TCP, TCP-PI and RTU backends; no tests). Upstream
# release tarballs (GitHub release assets). configure is run with our CC/CFLAGS
# to generate config.h; the four sources are compiled the way src/Makefile.am
# does (-include config.h), with our flags only.
VERSIONS="3.1.3 3.1.5 3.1.6 3.1.7 3.1.10 3.1.11"
APPS="tcp_server rtu_master reg_codec"
fetch() {
  for v in $VERSIONS; do
    get libmodbus-$v.tar.gz https://github.com/stephane/libmodbus/releases/download/v$v/libmodbus-$v.tar.gz
  done
}
build_lib() {
  src=/src/libmodbus-$4; b=$5/src
  cp -r "$src" "$b"
  (cd "$b" && ./configure CC="$2" CFLAGS="$3 $COMMON" --disable-shared --enable-static >/dev/null)
  [ -f "$b/config.h" ] || { echo "libmodbus $4: configure did not write config.h" >&2; exit 1; }
  compile_all "$2" "$3" "$5/obj" "-include $b/config.h -I$b -I$b/src" \
    $b/src/modbus.c $b/src/modbus-data.c $b/src/modbus-rtu.c $b/src/modbus-tcp.c
  ar rcs "$5/lib.a" "$5"/obj/*.o
  rm -rf "$b" "$5/obj"
  APP_INC="-I$src/src"
}
