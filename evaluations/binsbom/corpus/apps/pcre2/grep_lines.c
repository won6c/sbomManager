/* grep-like filter: backtracking matcher (pcre2_match) over stdin lines.
   No DFA matcher, no pattern conversion, no serialization. */
#define PCRE2_CODE_UNIT_WIDTH 8
#include <stdio.h>
#include <string.h>
#include <pcre2.h>
int main(int argc, char **argv) {
    char line[4096], ver[64];
    int err; PCRE2_SIZE off;
    if (argc > 1 && strcmp(argv[1], "-V") == 0) {
        pcre2_config(PCRE2_CONFIG_VERSION, ver);
        printf("PCRE2 %s\n", ver);
        return 0;
    }
    pcre2_code *re = pcre2_compile((PCRE2_SPTR)(argc > 1 ? argv[1] : "^\\w+"),
                                   PCRE2_ZERO_TERMINATED, PCRE2_UTF | PCRE2_CASELESS, &err, &off, NULL);
    if (!re) return 2;
    pcre2_match_data *md = pcre2_match_data_create_from_pattern(re, NULL);
    int hits = 0;
    while (fgets(line, sizeof line, stdin)) {
        int rc = pcre2_match(re, (PCRE2_SPTR)line, strlen(line), 0, 0, md, NULL);
        if (rc > 0) {
            PCRE2_SIZE *ov = pcre2_get_ovector_pointer(md);
            printf("%.*s\n", (int)(ov[1] - ov[0]), line + ov[0]);
            hits++;
        }
    }
    pcre2_match_data_free(md);
    pcre2_code_free(re);
    return hits ? 0 : 1;
}
