/* One-shot Zstandard decompression with a reusable DCtx: never references the encoder. */
#include <stdio.h>
#include <stdlib.h>
#include <zstd.h>
int main(void) {
    static char in[1 << 17];
    size_t n = fread(in, 1, sizeof in, stdin);
    unsigned long long size = ZSTD_getFrameContentSize(in, n);
    if (size == ZSTD_CONTENTSIZE_ERROR) return 1;
    if (size == ZSTD_CONTENTSIZE_UNKNOWN || size > (1u << 24)) size = 1u << 24;
    char *out = malloc((size_t)size ? (size_t)size : 1);
    ZSTD_DCtx *d = ZSTD_createDCtx();
    size_t r = ZSTD_decompressDCtx(d, out, (size_t)size, in, n);
    ZSTD_freeDCtx(d);
    if (ZSTD_isError(r)) { fprintf(stderr, "%s\n", ZSTD_getErrorName(r)); return 2; }
    fwrite(out, 1, r, stdout);
    free(out);
    return 0;
}
