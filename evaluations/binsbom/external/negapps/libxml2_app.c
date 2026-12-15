#include <stdio.h>
#include <libxml/parser.h>
#include <libxml/tree.h>
int main(int c, char **v) {
    xmlDocPtr d = xmlReadFile(c > 1 ? v[1] : "in.xml", NULL, 0);
    if (!d) return 1;
    xmlNodePtr r = xmlDocGetRootElement(d);
    for (xmlNodePtr n = r ? r->children : NULL; n; n = n->next)
        if (n->type == XML_ELEMENT_NODE) printf("%s\n", n->name);
    xmlFreeDoc(d); xmlCleanupParser(); return 0;
}
