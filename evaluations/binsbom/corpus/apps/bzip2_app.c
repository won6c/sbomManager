/* Negative control (added after thresholds were set): libbz2. */
#include <stdio.h>
#include <bzlib.h>
int main(void) {
    char in[4096], out[8192], back[4096]; unsigned int n = fread(in, 1, sizeof in, stdin), m = sizeof out, k = sizeof back;
    BZ2_bzBuffToBuffCompress(out, &m, in, n, 9, 0, 0);
    BZ2_bzBuffToBuffDecompress(back, &k, out, m, 0, 0);
    printf("%u %u\n", m, k);
    return 0;
}
