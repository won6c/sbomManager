/* Reads gzip headers (inflateGetHeader) and also compresses. */
#include <stdio.h>
#include <string.h>
#include <zlib.h>
int main(void) {
    unsigned char in[4096], out[65536], extra[64], ret[4096];
    size_t n = fread(in, 1, sizeof in, stdin);
    z_stream s; memset(&s, 0, sizeof s);
    gz_header h; memset(&h, 0, sizeof h);
    h.extra = extra; h.extra_max = sizeof extra;
    if (inflateInit2(&s, 31) != Z_OK) return 1;
    inflateGetHeader(&s, &h);
    s.next_in = in; s.avail_in = (uInt)n; s.next_out = out; s.avail_out = sizeof out;
    inflate(&s, Z_FINISH);
    uLong m = sizeof ret;
    compress2(ret, &m, out, sizeof out - s.avail_out, 6);
    fwrite(ret, 1, m, stdout);
    inflateEnd(&s);
    return 0;
}
