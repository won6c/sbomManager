/* Compresses only, with Z_FIXED: never references inflate. */
#include <stdio.h>
#include <string.h>
#include <zlib.h>
int main(void) {
    unsigned char in[4096], out[8192];
    size_t n = fread(in, 1, sizeof in, stdin);
    z_stream s; memset(&s, 0, sizeof s);
    if (deflateInit2(&s, 9, Z_DEFLATED, 15, 8, Z_FIXED) != Z_OK) return 1;
    s.next_in = in; s.avail_in = (uInt)n; s.next_out = out; s.avail_out = sizeof out;
    deflate(&s, Z_FINISH);
    deflateEnd(&s);
    fwrite(out, 1, sizeof out - s.avail_out, stdout);
    return 0;
}
