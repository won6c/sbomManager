/* Raw LZ4 block decompression only (LZ4_decompress_safe): never references a compressor. */
#include <stdio.h>
#include <lz4.h>
int main(void) {
    static char in[65536 + 1024], out[1 << 20];
    int orig = 0;
    if (fread(&orig, sizeof orig, 1, stdin) != 1) return 1;
    int n = (int)fread(in, 1, sizeof in, stdin);
    int cap = (orig > 0 && orig < (int)sizeof out) ? orig : (int)sizeof out;
    int d = LZ4_decompress_safe(in, out, n, cap);
    if (d < 0) return 2;
    fwrite(out, 1, (size_t)d, stdout);
    return 0;
}
