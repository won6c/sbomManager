/* Uses SHA-256 only: no TLS, no X.509, no bignum. */
#include <stdio.h>
#include "mbedtls/sha256.h"
int main(void) {
    unsigned char in[4096], out[32];
    size_t n = fread(in, 1, sizeof in, stdin);
#if MBEDTLS_VERSION_MAJOR >= 3
    mbedtls_sha256(in, n, out, 0);
#else
    mbedtls_sha256_ret(in, n, out, 0);
#endif
    for (int i = 0; i < 32; i++) printf("%02x", out[i]);
    puts("");
    return 0;
}
