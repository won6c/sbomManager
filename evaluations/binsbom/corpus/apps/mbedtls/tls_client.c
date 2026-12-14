/* TLS client: parses a CA file and an (encrypted) key, runs a handshake over a
 * stub transport, and logs the library version as many products do. */
#include <stdio.h>
#include "mbedtls/version.h"
#include "mbedtls/ssl.h"
#include "mbedtls/entropy.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/pk.h"
static int tx(void *c, const unsigned char *b, size_t n) { (void)c; (void)b; return (int)n; }
static int rx(void *c, unsigned char *b, size_t n) { (void)c; (void)b; (void)n; return MBEDTLS_ERR_SSL_WANT_READ; }
int main(int argc, char **argv) {
    char v[32];
    mbedtls_version_get_string_full(v);
    puts(v);
    mbedtls_entropy_context e; mbedtls_ctr_drbg_context d;
    mbedtls_ssl_context s; mbedtls_ssl_config c; mbedtls_x509_crt ca; mbedtls_pk_context k;
    mbedtls_entropy_init(&e); mbedtls_ctr_drbg_init(&d); mbedtls_ssl_init(&s);
    mbedtls_ssl_config_init(&c); mbedtls_x509_crt_init(&ca); mbedtls_pk_init(&k);
    mbedtls_ctr_drbg_seed(&d, mbedtls_entropy_func, &e, NULL, 0);
    if (argc > 1) mbedtls_x509_crt_parse_file(&ca, argv[1]);
    if (argc > 2) {
#if MBEDTLS_VERSION_MAJOR >= 3
        mbedtls_pk_parse_keyfile(&k, argv[2], "pw", mbedtls_ctr_drbg_random, &d);
#else
        mbedtls_pk_parse_keyfile(&k, argv[2], "pw");
#endif
    }
    mbedtls_ssl_config_defaults(&c, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                MBEDTLS_SSL_PRESET_DEFAULT);
    mbedtls_ssl_conf_rng(&c, mbedtls_ctr_drbg_random, &d);
    mbedtls_ssl_conf_ca_chain(&c, &ca, NULL);
    mbedtls_ssl_setup(&s, &c);
    mbedtls_ssl_set_bio(&s, NULL, tx, rx, NULL);
    printf("%d\n", mbedtls_ssl_handshake(&s));
    return 0;
}
