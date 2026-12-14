/* Negative control for Mbed TLS: another TLS stack with the same spec tables. */
#include <stdio.h>
#include <openssl/ssl.h>
#include <openssl/sha.h>
int main(void) {
    unsigned char in[64] = {0}, md[32];
    SHA256(in, sizeof in, md);
    SSL_CTX *c = SSL_CTX_new(TLS_client_method());
    printf("%02x %p\n", md[0], (void *)c);
    return 0;
}
