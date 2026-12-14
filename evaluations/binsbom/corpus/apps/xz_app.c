/* Negative control (added after thresholds were set): liblzma, CRC tables. */
#include <stdio.h>
#include <lzma.h>
int main(void) {
    unsigned char in[4096], out[8192]; size_t n = fread(in, 1, sizeof in, stdin), pos = 0;
    lzma_easy_buffer_encode(6, LZMA_CHECK_CRC64, NULL, in, n, out, &pos, sizeof out);
    printf("%zu %u\n", pos, (unsigned)lzma_crc32(in, n, 0));
    return 0;
}
