/* LZ4 frame format (lz4frame.h): compresses stdin into a frame, decodes it back
   with the incremental decoder and checks the result. */
#include <stdio.h>
#include <string.h>
#include <lz4frame.h>
int main(void) {
    static char in[65536], frame[LZ4F_HEADER_SIZE_MAX + 2 * 65536], back[65536];
    size_t n = fread(in, 1, sizeof in, stdin);
    LZ4F_preferences_t prefs; memset(&prefs, 0, sizeof prefs);
    prefs.frameInfo.contentChecksumFlag = LZ4F_contentChecksumEnabled;
    size_t c = LZ4F_compressFrame(frame, LZ4F_compressFrameBound(n, &prefs), in, n, &prefs);
    if (LZ4F_isError(c)) { fprintf(stderr, "%s\n", LZ4F_getErrorName(c)); return 1; }
    LZ4F_dctx *d;
    if (LZ4F_isError(LZ4F_createDecompressionContext(&d, LZ4F_VERSION))) return 1;
    size_t srcSize = c, dstSize = sizeof back;
    size_t r = LZ4F_decompress(d, back, &dstSize, frame, &srcSize, NULL);
    LZ4F_freeDecompressionContext(d);
    if (LZ4F_isError(r) || dstSize != n || memcmp(in, back, n)) return 2;
    fwrite(frame, 1, c, stdout);
    return 0;
}
