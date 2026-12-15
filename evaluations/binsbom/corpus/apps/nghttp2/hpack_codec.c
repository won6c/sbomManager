/* HPACK round trip: encodes "name: value" lines from stdin into a header block
 * and decodes it again. Uses only the nghttp2_hd_* API, no HTTP/2 session. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <nghttp2/nghttp2.h>

int main(void) {
    static char lines[64][256];
    nghttp2_nv nva[64];
    size_t n = 0;
    while (n < 64 && fgets(lines[n], sizeof lines[n], stdin)) {
        char *c = strchr(lines[n], ':');
        if (!c || c == lines[n]) continue;
        *c = 0;
        char *v = c + 1;
        while (*v == ' ') v++;
        v[strcspn(v, "\r\n")] = 0;
        nva[n].name = (uint8_t *)lines[n]; nva[n].namelen = strlen(lines[n]);
        nva[n].value = (uint8_t *)v; nva[n].valuelen = strlen(v);
        nva[n].flags = NGHTTP2_NV_FLAG_NONE;
        n++;
    }
    nghttp2_hd_deflater *def;
    nghttp2_hd_inflater *inf;
    if (nghttp2_hd_deflate_new(&def, 4096) || nghttp2_hd_inflate_new(&inf)) return 1;
    size_t cap = nghttp2_hd_deflate_bound(def, nva, n);
    uint8_t *blk = malloc(cap ? cap : 1);
    ssize_t len = nghttp2_hd_deflate_hd(def, blk, cap, nva, n);
    if (len < 0) return 2;
    printf("encoded %zu headers into %zd bytes\n", n, len);
    uint8_t *in = blk;
    size_t left = (size_t)len;
    for (;;) {
        nghttp2_nv out;
        int fl = 0;
        ssize_t r = nghttp2_hd_inflate_hd2(inf, &out, &fl, in, left, 1);
        if (r < 0) return 3;
        in += r; left -= (size_t)r;
        if (fl & NGHTTP2_HD_INFLATE_EMIT)
            printf("%.*s: %.*s\n", (int)out.namelen, out.name, (int)out.valuelen, out.value);
        if (fl & NGHTTP2_HD_INFLATE_FINAL) { nghttp2_hd_inflate_end_headers(inf); break; }
        if (!(fl & NGHTTP2_HD_INFLATE_EMIT) && left == 0) break;
    }
    nghttp2_hd_inflate_del(inf);
    nghttp2_hd_deflate_del(def);
    free(blk);
    return 0;
}
