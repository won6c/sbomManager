/* One-shot Zstandard compression (ZSTD_compress): never references the decoder. */
#include <stdio.h>
#include <stdlib.h>
#include <zstd.h>
int main(int argc, char **argv) {
    static char in[1 << 17];
    size_t n = fread(in, 1, sizeof in, stdin);
    size_t cap = ZSTD_compressBound(n);
    char *out = malloc(cap);
    int level = argc > 1 ? atoi(argv[1]) : 3;
    size_t c = ZSTD_compress(out, cap, in, n, level);
    if (ZSTD_isError(c)) { fprintf(stderr, "%s\n", ZSTD_getErrorName(c)); return 1; }
    fwrite(out, 1, c, stdout);
    free(out);
    return 0;
}
