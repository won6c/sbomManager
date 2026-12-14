/* Decompresses only: never references deflate. */
#include <stdio.h>
#include <string.h>
#include <zlib.h>
int main(int argc, char **argv) {
    unsigned char in[4096], out[65536];
    size_t n = fread(in, 1, sizeof in, stdin);
    z_stream s; memset(&s, 0, sizeof s);
    if (inflateInit(&s) != Z_OK) return 1;
    s.next_in = in; s.avail_in = (uInt)n; s.next_out = out; s.avail_out = sizeof out;
    int r = inflate(&s, Z_FINISH);
    inflateEnd(&s);
    fwrite(out, 1, sizeof out - s.avail_out, stdout);
    return r == Z_STREAM_END ? 0 : 2;
}
