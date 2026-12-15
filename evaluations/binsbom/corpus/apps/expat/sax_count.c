/* Element/text statistics with the plain SAX interface: XML_Parse in chunks. */
#include <stdio.h>
#include <expat.h>
struct st { int depth, maxdepth, elems, attrs; long text; };
static void XMLCALL start(void *u, const XML_Char *name, const XML_Char **atts) {
    struct st *s = u; (void)name;
    s->elems++; if (++s->depth > s->maxdepth) s->maxdepth = s->depth;
    for (; atts[0]; atts += 2) s->attrs++;
}
static void XMLCALL end(void *u, const XML_Char *name) { (void)name; ((struct st *)u)->depth--; }
static void XMLCALL text(void *u, const XML_Char *t, int len) { (void)t; ((struct st *)u)->text += len; }
int main(void) {
    struct st s = {0}; char buf[4096]; size_t n;
    XML_Parser p = XML_ParserCreate(NULL);
    if (!p) return 1;
    XML_SetUserData(p, &s);
    XML_SetElementHandler(p, start, end);
    XML_SetCharacterDataHandler(p, text);
    do {
        n = fread(buf, 1, sizeof buf, stdin);
        if (XML_Parse(p, buf, (int)n, n == 0) == XML_STATUS_ERROR) {
            fprintf(stderr, "line %lu: %s\n", (unsigned long)XML_GetCurrentLineNumber(p),
                    XML_ErrorString(XML_GetErrorCode(p)));
            XML_ParserFree(p); return 1;
        }
    } while (n);
    printf("%d elements, %d attributes, depth %d, %ld text bytes\n", s.elems, s.attrs, s.maxdepth, s.text);
    XML_ParserFree(p);
    return 0;
}
