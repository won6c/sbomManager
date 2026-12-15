/* Record streamer: parses into Expat's own buffer (XML_GetBuffer /
   XML_ParseBuffer) and suspends after every <record> so the caller can
   process it, then resumes (XML_StopParser / XML_ResumeParser). */
#include <stdio.h>
#include <string.h>
#include <expat.h>
struct ctx { XML_Parser p; int records; int in_rec; };
static void XMLCALL start(void *u, const XML_Char *name, const XML_Char **atts) {
    struct ctx *c = u; (void)atts;
    if (strcmp(name, "record") == 0) c->in_rec = 1;
}
static void XMLCALL end(void *u, const XML_Char *name) {
    struct ctx *c = u;
    if (c->in_rec && strcmp(name, "record") == 0) {
        c->in_rec = 0; c->records++;
        XML_StopParser(c->p, XML_TRUE); /* hand the record to the caller */
    }
}
int main(void) {
    struct ctx c = {0};
    c.p = XML_ParserCreate("UTF-8");
    if (!c.p) return 1;
    XML_SetUserData(c.p, &c);
    XML_SetElementHandler(c.p, start, end);
    for (;;) {
        void *buf = XML_GetBuffer(c.p, 1024);
        if (!buf) return 1;
        int n = (int)fread(buf, 1, 1024, stdin);
        enum XML_Status st = XML_ParseBuffer(c.p, n, n == 0);
        XML_ParsingStatus ps;
        for (;;) {
            if (st == XML_STATUS_ERROR) {
                fprintf(stderr, "error: %s\n", XML_ErrorString(XML_GetErrorCode(c.p)));
                XML_ParserFree(c.p); return 1;
            }
            XML_GetParsingStatus(c.p, &ps);
            if (ps.parsing != XML_SUSPENDED) break;
            printf("record %d done\n", c.records);
            st = XML_ResumeParser(c.p);
        }
        if (ps.parsing == XML_FINISHED || n == 0) break;
    }
    printf("%d records\n", c.records);
    XML_ParserFree(c.p);
    return 0;
}
