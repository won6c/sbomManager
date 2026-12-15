/* Validates YAML on stdin with the event parser (yaml_parser_parse);
   reports the first error. No loader, no emitter. */
#include <stdio.h>
#include <yaml.h>
int main(void) {
    yaml_parser_t p; yaml_event_t ev; int done = 0, n = 0;
    if (!yaml_parser_initialize(&p)) return 2;
    yaml_parser_set_input_file(&p, stdin);
    while (!done) {
        if (!yaml_parser_parse(&p, &ev)) {
            fprintf(stderr, "error: %s at line %lu\n", p.problem ? p.problem : "?",
                    (unsigned long)p.problem_mark.line + 1);
            yaml_parser_delete(&p);
            return 1;
        }
        done = (ev.type == YAML_STREAM_END_EVENT);
        n++;
        yaml_event_delete(&ev);
    }
    yaml_parser_delete(&p);
    printf("ok, %d events\n", n);
    return 0;
}
