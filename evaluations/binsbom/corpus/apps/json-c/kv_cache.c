/* Uses json-c's hash table directly as a string cache (linkhash only). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <json-c/json.h>
static void free_entry(struct lh_entry *e) { free((void *)e->k); free((void *)e->v); }
int main(void) {
#if defined(JSON_C_VERSION_NUM) && JSON_C_VERSION_NUM >= ((0 << 16) | (13 << 8))
    struct lh_table *t = lh_kchar_table_new(64, free_entry);
#else
    struct lh_table *t = lh_kchar_table_new(64, "cache", free_entry);
#endif
    char line[512];
    while (fgets(line, sizeof line, stdin)) {
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = 0; line[strcspn(eq + 1, "\n") + (eq + 1 - line)] = 0;
        void *old;
        if (lh_table_lookup_ex(t, line, &old)) lh_table_delete(t, line);
        lh_table_insert(t, strdup(line), strdup(eq + 1));
    }
    void *v;
    if (lh_table_lookup_ex(t, "home", &v)) printf("home=%s\n", (char *)v);
    printf("%d entries\n", t->count);
    lh_table_free(t);
    return 0;
}
