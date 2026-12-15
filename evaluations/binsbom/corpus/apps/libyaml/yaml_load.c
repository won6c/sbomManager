/* Loads each YAML document from stdin into a node tree (yaml_parser_load)
   and dumps it back out normalised (yaml_emitter_dump). */
#include <stdio.h>
#include <yaml.h>
int main(void) {
    yaml_parser_t p; yaml_emitter_t e; yaml_document_t doc; int docs = 0;
    if (!yaml_parser_initialize(&p) || !yaml_emitter_initialize(&e)) return 2;
    yaml_parser_set_input_file(&p, stdin);
    yaml_emitter_set_output_file(&e, stdout);
    yaml_emitter_set_canonical(&e, 1);
    yaml_emitter_open(&e);
    for (;;) {
        if (!yaml_parser_load(&p, &doc)) { fprintf(stderr, "load error\n"); return 1; }
        if (!yaml_document_get_root_node(&doc)) { yaml_document_delete(&doc); break; }
        docs++;
        if (!yaml_emitter_dump(&e, &doc)) return 1;   /* dump deletes doc */
    }
    yaml_emitter_close(&e);
    yaml_emitter_delete(&e);
    yaml_parser_delete(&p);
    fprintf(stderr, "%d documents\n", docs);
    return 0;
}
