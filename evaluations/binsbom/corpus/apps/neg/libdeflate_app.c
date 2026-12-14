/* Negative control: a DEFLATE implementation that is not zlib. */
#include <stdio.h>
#include <libdeflate.h>
int main(void) {
    unsigned char in[4096], out[8192], back[4096];
    size_t n = fread(in, 1, sizeof in, stdin), m, k;
    struct libdeflate_compressor *c = libdeflate_alloc_compressor(6);
    m = libdeflate_zlib_compress(c, in, n, out, sizeof out);
    struct libdeflate_decompressor *d = libdeflate_alloc_decompressor();
    libdeflate_zlib_decompress(d, out, m, back, sizeof back, &k);
    printf("%zu %zu %u\n", m, k, (unsigned)libdeflate_crc32(0, in, n));
    return 0;
}
