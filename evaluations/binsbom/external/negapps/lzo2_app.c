#include <stdio.h>
#include <string.h>
#include <lzo/lzo1x.h>
int main(void) {
    static unsigned char wrk[LZO1X_1_MEM_COMPRESS], out[512], back[256];
    const char *in = "lzo lzo lzo lzo lzo lzo lzo lzo";
    lzo_uint n, m = sizeof back;
    if (lzo_init() != LZO_E_OK) return 1;
    lzo1x_1_compress((const unsigned char *)in, strlen(in), out, &n, wrk);
    lzo1x_decompress_safe(out, n, back, &m, NULL);
    printf("%zu -> %lu -> %lu\n", strlen(in), (unsigned long)n, (unsigned long)m); return 0;
}
