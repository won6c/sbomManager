/* Precompiles shell globs (pcre2_pattern_convert where available) and writes
   the serialized compiled patterns to stdout; matching happens elsewhere. */
#define PCRE2_CODE_UNIT_WIDTH 8
#include <stdio.h>
#include <stdlib.h>
#include <pcre2.h>
int main(int argc, char **argv) {
    pcre2_code *codes[16]; int n = 0, err; PCRE2_SIZE off;
    for (int i = 1; i < argc && n < 16; i++) {
        PCRE2_SPTR pat = (PCRE2_SPTR)argv[i];
#if PCRE2_MAJOR > 10 || PCRE2_MINOR >= 30
        PCRE2_UCHAR *conv = NULL; PCRE2_SIZE clen;
        if (pcre2_pattern_convert(pat, PCRE2_ZERO_TERMINATED, PCRE2_CONVERT_GLOB,
                                  &conv, &clen, NULL) != 0) return 2;
        pat = conv;
#endif
        codes[n] = pcre2_compile(pat, PCRE2_ZERO_TERMINATED, 0, &err, &off, NULL);
#if PCRE2_MAJOR > 10 || PCRE2_MINOR >= 30
        pcre2_converted_pattern_free(conv);
#endif
        if (!codes[n]) return 2;
        n++;
    }
    if (n == 0) return 1;
    uint8_t *bytes; PCRE2_SIZE size;
    if (pcre2_serialize_encode((const pcre2_code **)codes, n, &bytes, &size, NULL) < 0) return 3;
    fwrite(bytes, 1, size, stdout);
    pcre2_serialize_free(bytes);
    for (int i = 0; i < n; i++) pcre2_code_free(codes[i]);
    return 0;
}
