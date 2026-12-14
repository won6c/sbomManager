/* Generates an EC key and writes a CSR with a key-usage extension. */
#include <stdio.h>
#include "mbedtls/entropy.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/pk.h"
#include "mbedtls/ecp.h"
#include "mbedtls/x509_csr.h"
int main(void) {
    mbedtls_entropy_context e; mbedtls_ctr_drbg_context d; mbedtls_pk_context k;
    mbedtls_x509write_csr w; unsigned char buf[4096];
    mbedtls_entropy_init(&e); mbedtls_ctr_drbg_init(&d); mbedtls_pk_init(&k);
    mbedtls_x509write_csr_init(&w);
    mbedtls_ctr_drbg_seed(&d, mbedtls_entropy_func, &e, NULL, 0);
    mbedtls_pk_setup(&k, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY));
    mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(k), mbedtls_ctr_drbg_random, &d);
    mbedtls_x509write_csr_set_subject_name(&w, "CN=device");
    mbedtls_x509write_csr_set_key(&w, &k);
    mbedtls_x509write_csr_set_md_alg(&w, MBEDTLS_MD_SHA256);
    mbedtls_x509write_csr_set_key_usage(&w, MBEDTLS_X509_KU_DIGITAL_SIGNATURE);
    int r = mbedtls_x509write_csr_pem(&w, buf, sizeof buf, mbedtls_ctr_drbg_random, &d);
    if (r == 0) fputs((char *)buf, stdout);
    return r != 0;
}
