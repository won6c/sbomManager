/* Raw LZ4 block compression only (LZ4_compress_default): never references a decoder. */
#include <stdio.h>
#include <lz4.h>
int main(void) {
    static char in[65536], out[LZ4_COMPRESSBOUND(65536)];
    int n = (int)fread(in, 1, sizeof in, stdin);
    int c = LZ4_compress_default(in, out, n, LZ4_compressBound(n));
    if (c <= 0) return 1;
    fwrite(&n, sizeof n, 1, stdout);   /* original size header for the reader */
    fwrite(out, 1, (size_t)c, stdout);
    return 0;
}
