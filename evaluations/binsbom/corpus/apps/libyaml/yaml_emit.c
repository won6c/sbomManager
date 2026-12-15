/* Turns "key=value" lines from stdin into a YAML mapping with the emitter
   only; never parses YAML. */
#include <stdio.h>
#include <string.h>
#include <yaml.h>
static int emit(yaml_emitter_t *e, yaml_event_t *ev) { return yaml_emitter_emit(e, ev); }
int main(void) {
    yaml_emitter_t e; yaml_event_t ev; char line[1024];
    if (!yaml_emitter_initialize(&e)) return 2;
    yaml_emitter_set_output_file(&e, stdout);
    yaml_emitter_set_unicode(&e, 1);
    yaml_stream_start_event_initialize(&ev, YAML_UTF8_ENCODING); emit(&e, &ev);
    yaml_document_start_event_initialize(&ev, NULL, NULL, NULL, 0); emit(&e, &ev);
    yaml_mapping_start_event_initialize(&ev, NULL, (yaml_char_t *)YAML_MAP_TAG, 1, YAML_BLOCK_MAPPING_STYLE);
    emit(&e, &ev);
    while (fgets(line, sizeof line, stdin)) {
        char *eq = strchr(line, '='); if (!eq) continue;
        *eq = 0; char *val = eq + 1; val[strcspn(val, "\r\n")] = 0;
        yaml_scalar_event_initialize(&ev, NULL, (yaml_char_t *)YAML_STR_TAG, (yaml_char_t *)line,
                                     (int)strlen(line), 1, 1, YAML_PLAIN_SCALAR_STYLE);
        if (!emit(&e, &ev)) break;
        yaml_scalar_event_initialize(&ev, NULL, (yaml_char_t *)YAML_STR_TAG, (yaml_char_t *)val,
                                     (int)strlen(val), 1, 1, YAML_ANY_SCALAR_STYLE);
        if (!emit(&e, &ev)) break;
    }
    yaml_mapping_end_event_initialize(&ev); emit(&e, &ev);
    yaml_document_end_event_initialize(&ev, 1); emit(&e, &ev);
    yaml_stream_end_event_initialize(&ev); emit(&e, &ev);
    yaml_emitter_delete(&e);
    return 0;
}
