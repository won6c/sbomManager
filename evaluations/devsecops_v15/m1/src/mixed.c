#include <stdio.h>
#include <zlib.h>
int foo_add(int a, int b);
int main(void) { puts(CASE); return foo_add(1, 2) + (int)zlibVersion()[0]; }
