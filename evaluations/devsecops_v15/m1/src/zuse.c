/* calls zlib; CASE (a string, set with -D) makes every output's bytes distinct */
#include <stdio.h>
#include <zlib.h>
int main(void) { puts(CASE); return (int)compressBound(10) + (int)zlibVersion()[0]; }
