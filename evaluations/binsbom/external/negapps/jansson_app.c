#include <stdio.h>
#include <jansson.h>
int main(int c, char **v) {
    json_error_t e; json_t *j = json_load_file(c > 1 ? v[1] : "in.json", 0, &e);
    if (!j) { fprintf(stderr, "%s\n", e.text); return 1; }
    const char *k; json_t *x;
    json_object_foreach(j, k, x) printf("%s\n", k);
    char *s = json_dumps(j, JSON_INDENT(2)); puts(s); free(s); json_decref(j); return 0;
}
