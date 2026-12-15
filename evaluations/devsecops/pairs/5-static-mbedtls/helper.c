#include <stdio.h>
#include <string.h>
#include <mbedtls/sha256.h>
#include <mbedtls/aes.h>
#include <mbedtls/md5.h>
#include <mbedtls/base64.h>
int main(void) {
    unsigned char buf[4096], h[32], m5[16], key[32] = {0}, blk[16] = {0}, enc[16], b64[64]; size_t olen;
    size_t n = fread(buf, 1, sizeof buf, stdin);
    mbedtls_sha256(buf, n, h, 0);
    mbedtls_md5(buf, n, m5);
    mbedtls_aes_context a; mbedtls_aes_init(&a); mbedtls_aes_setkey_enc(&a, key, 256);
    memcpy(blk, h, 16); mbedtls_aes_crypt_ecb(&a, MBEDTLS_AES_ENCRYPT, blk, enc); mbedtls_aes_free(&a);
    mbedtls_base64_encode(b64, sizeof b64, &olen, enc, 16);
    printf("%s %02x%02x\n", b64, m5[0], h[0]);
    return 0;
}
