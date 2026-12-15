#include <stdio.h>
#include <string.h>
#include <brotli/encode.h>
#include <brotli/decode.h>
int main(void) {
    const char *in = "brotli brotli brotli brotli brotli";
    uint8_t out[256], back[256]; size_t n = sizeof out, m = sizeof back;
    if (!BrotliEncoderCompress(5, 22, BROTLI_MODE_TEXT, strlen(in), (const uint8_t *)in, &n, out)) return 1;
    if (BrotliDecoderDecompress(n, out, &m, back) != BROTLI_DECODER_RESULT_SUCCESS) return 1;
    printf("%zu -> %zu -> %zu\n", strlen(in), n, m); return 0;
}
