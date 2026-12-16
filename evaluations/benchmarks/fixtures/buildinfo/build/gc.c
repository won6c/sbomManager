#include <stdio.h>
#include <zlib.h>
/* referenced at link time (so the archive member is extracted), unreachable from main */
const char *never_called(void) { return zlibVersion(); }
int main(void) { puts("gc"); return 0; }
