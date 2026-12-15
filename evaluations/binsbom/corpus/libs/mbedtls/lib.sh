# Mbed TLS: library/*.c with the default config. Release assets where Mbed TLS
# publishes one, otherwise the tag archive.
VERSIONS="2.28.0 2.28.4 2.28.8 3.4.1 3.5.2 3.6.0"
APPS="hash_only tls_client csr_writer"
fetch() {
  for v in 2.28.8 3.6.0; do
    get mbedtls-$v.tar.bz2 https://github.com/Mbed-TLS/mbedtls/releases/download/v$v/mbedtls-$v.tar.bz2
  done
  for v in 2.28.0 2.28.4 3.4.1 3.5.2; do
    get mbedtls-$v.tar.gz https://github.com/Mbed-TLS/mbedtls/archive/refs/tags/v$v.tar.gz
  done
}
build_lib() {
  src=/src/mbedtls-$4
  compile_all "$2" "$3" "$5/obj" "-I$src/include -I$src/library" $src/library/*.c
  ar rcs "$5/lib.a" "$5"/obj/*.o
  APP_INC="-I$src/include"
}
