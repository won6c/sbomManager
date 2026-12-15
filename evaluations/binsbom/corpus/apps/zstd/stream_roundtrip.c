/* Zstandard streaming API: compresses stdin chunk by chunk with a CStream,
   then decodes the result with a DStream and checks it. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zstd.h>
int main(void) {
    static char in[1 << 17], back[1 << 17];
    size_t n = fread(in, 1, sizeof in, stdin);
    size_t cap = ZSTD_compressBound(n) + ZSTD_CStreamOutSize();
    char *out = malloc(cap);
    ZSTD_CStream *cs = ZSTD_createCStream();
    ZSTD_initCStream(cs, 5);
    ZSTD_outBuffer o = { out, cap, 0 };
    for (size_t pos = 0; pos < n; pos += 4096) {
        ZSTD_inBuffer i = { in + pos, n - pos < 4096 ? n - pos : 4096, 0 };
        while (i.pos < i.size)
            if (ZSTD_isError(ZSTD_compressStream(cs, &o, &i))) return 1;
    }
    size_t left;
    do { left = ZSTD_endStream(cs, &o); if (ZSTD_isError(left)) return 1; } while (left);
    ZSTD_freeCStream(cs);

    ZSTD_DStream *ds = ZSTD_createDStream();
    ZSTD_initDStream(ds);
    ZSTD_inBuffer ci = { out, o.pos, 0 };
    ZSTD_outBuffer d = { back, sizeof back, 0 };
    while (ci.pos < ci.size) {
        size_t r = ZSTD_decompressStream(ds, &d, &ci);
        if (ZSTD_isError(r)) return 2;
        if (r == 0) break;
    }
    ZSTD_freeDStream(ds);
    if (d.pos != n || memcmp(in, back, n)) return 3;
    fwrite(out, 1, o.pos, stdout);
    free(out);
    return 0;
}
