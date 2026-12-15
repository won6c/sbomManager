#include <stdio.h>
#include <lzma.h>
int main(void) {
    unsigned char in[4096], out[8192]; size_t n = fread(in, 1, sizeof in, stdin), pos = 0;
    if (lzma_easy_buffer_encode(6, LZMA_CHECK_CRC64, NULL, in, n, out, &pos, sizeof out) != LZMA_OK) return 1;
    printf("%zu %zu\n", n, pos);
    return 0;
}
