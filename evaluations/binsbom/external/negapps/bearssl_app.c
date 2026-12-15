#include <stdio.h>
#include <string.h>
#include <bearssl.h>
int main(int c, char **v) {
    br_sha256_context h; unsigned char out[32]; const char *m = c > 1 ? v[1] : "abc";
    br_sha256_init(&h); br_sha256_update(&h, m, strlen(m)); br_sha256_out(&h, out);
    br_hmac_key_context kc; br_hmac_context hc; unsigned char mac[32];
    br_hmac_key_init(&kc, &br_sha256_vtable, "k", 1); br_hmac_init(&hc, &kc, 0);
    br_hmac_update(&hc, m, strlen(m)); br_hmac_out(&hc, mac);
    for (int i = 0; i < 32; i++) printf("%02x", out[i] ^ mac[i]); puts(""); return 0;
}
