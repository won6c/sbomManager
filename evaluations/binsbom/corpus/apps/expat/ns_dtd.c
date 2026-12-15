/* Namespace-aware document loader that resolves external entities from
   files and reports DTD element content models. */
#include <stdio.h>
#include <expat.h>
static void XMLCALL start(void *u, const XML_Char *name, const XML_Char **atts) {
    (void)u; (void)atts; printf("start {%s}\n", name); /* "uri|local" */
}
static void XMLCALL nsdecl(void *u, const XML_Char *prefix, const XML_Char *uri) {
    (void)u; printf("xmlns:%s=%s\n", prefix ? prefix : "", uri ? uri : "");
}
static void XMLCALL eldecl(void *u, const XML_Char *name, XML_Content *model) {
    XML_Parser p = u;
    printf("element %s: type %d, %u children\n", name, (int)model->type, model->numchildren);
    XML_FreeContentModel(p, model);
}
static int XMLCALL extent(XML_Parser p, const XML_Char *context, const XML_Char *base,
                          const XML_Char *systemId, const XML_Char *publicId) {
    (void)base; (void)publicId;
    FILE *f = systemId ? fopen(systemId, "rb") : NULL;
    if (!f) return XML_STATUS_OK; /* unresolved: skip */
    XML_Parser ext = XML_ExternalEntityParserCreate(p, context, NULL);
    if (!ext) { fclose(f); return XML_STATUS_ERROR; }
    char buf[2048]; size_t n; int ok = XML_STATUS_OK;
    do {
        n = fread(buf, 1, sizeof buf, f);
        if (XML_Parse(ext, buf, (int)n, n == 0) == XML_STATUS_ERROR) { ok = XML_STATUS_ERROR; break; }
    } while (n);
    XML_ParserFree(ext); fclose(f);
    return ok;
}
int main(void) {
    char buf[4096]; size_t n;
    XML_Parser p = XML_ParserCreateNS(NULL, '|');
    if (!p) return 1;
    XML_UseParserAsHandlerArg(p);
    XML_SetElementHandler(p, start, NULL);
    XML_SetStartNamespaceDeclHandler(p, nsdecl);
    XML_SetElementDeclHandler(p, eldecl);
    XML_SetParamEntityParsing(p, XML_PARAM_ENTITY_PARSING_UNLESS_STANDALONE);
    XML_SetExternalEntityRefHandler(p, extent);
    do {
        n = fread(buf, 1, sizeof buf, stdin);
        if (XML_Parse(p, buf, (int)n, n == 0) == XML_STATUS_ERROR) {
            fprintf(stderr, "%s\n", XML_ErrorString(XML_GetErrorCode(p))); XML_ParserFree(p); return 1;
        }
    } while (n);
    XML_ParserFree(p);
    return 0;
}
