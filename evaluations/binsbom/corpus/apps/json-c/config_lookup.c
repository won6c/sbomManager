/* Reads a JSON config from stdin and prints a few settings (parser path). */
#include <stdio.h>
#include <json-c/json.h>
int main(void) {
    static char buf[65536];
    size_t n = fread(buf, 1, sizeof buf - 1, stdin);
    buf[n] = 0;
    struct json_tokener *tok = json_tokener_new();
    struct json_object *cfg = json_tokener_parse_ex(tok, buf, (int)n);
    if (!cfg) { fprintf(stderr, "parse error %d\n", (int)json_tokener_get_error(tok)); return 1; }
    const char *keys[] = {"name", "port", "debug", "servers"};
    for (unsigned i = 0; i < sizeof keys / sizeof *keys; i++) {
        struct json_object *v;
        if (json_object_object_get_ex(cfg, keys[i], &v))
            printf("%s = %s\n", keys[i], json_object_get_string(v));
    }
    json_object_put(cfg);
    json_tokener_free(tok);
    return 0;
}
