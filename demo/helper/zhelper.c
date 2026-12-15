#include <stdio.h>
#include <stdlib.h>
#include <zlib.h>

int main(void) {
    static unsigned char in[1 << 20], out[(1 << 20) + 1024];
    size_t n = fread(in, 1, sizeof in, stdin);
    uLongf m = sizeof out;
    if (compress2(out, &m, in, n, Z_BEST_COMPRESSION) != Z_OK) return 1;
    fwrite(out, 1, m, stdout);
    return 0;
}
