#include <stdio.h>
#include <zlib.h>
int main(void) {
    unsigned char in[4096], out[8192]; size_t n = fread(in, 1, sizeof in, stdin);
    uLongf m = sizeof out;
    if (compress2(out, &m, in, n, 9) != Z_OK) return 1;
    uLongf back = sizeof in; unsigned char re[4096];
    if (uncompress(re, &back, out, m) != Z_OK) return 1;
    printf("%lu %lu %08lx\n", (unsigned long)n, (unsigned long)m, crc32(0, in, n));
    return 0;
}
