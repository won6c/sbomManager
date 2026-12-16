/* the only zlib call is in a function nothing references: --gc-sections removes it
   (same shape as the development fixture gc.c) */
#include <stdio.h>
#include <zlib.h>
const char *never_called(void) { return zlibVersion(); }
int main(void) { puts(CASE); return 0; }
