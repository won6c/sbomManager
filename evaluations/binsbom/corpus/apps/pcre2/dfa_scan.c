/* Counts every alternative match per line with the DFA matcher
   (pcre2_dfa_match) only; never calls the backtracking pcre2_match. */
#define PCRE2_CODE_UNIT_WIDTH 8
#include <stdio.h>
#include <string.h>
#include <pcre2.h>
int main(int argc, char **argv) {
    char line[4096];
    int err, ws[1000]; PCRE2_SIZE off;
    pcre2_code *re = pcre2_compile((PCRE2_SPTR)(argc > 1 ? argv[1] : "(GET|POST) /[^ ]*"),
                                   PCRE2_ZERO_TERMINATED, 0, &err, &off, NULL);
    if (!re) return 2;
    pcre2_match_data *md = pcre2_match_data_create(32, NULL);
    pcre2_match_context *mc = pcre2_match_context_create(NULL);
    pcre2_set_match_limit(mc, 100000);
    long total = 0;
    while (fgets(line, sizeof line, stdin)) {
        int rc = pcre2_dfa_match(re, (PCRE2_SPTR)line, strlen(line), 0, 0, md, mc,
                                 ws, sizeof ws / sizeof ws[0]);
        if (rc == 0) rc = 16;
        if (rc > 0) total += rc;
    }
    printf("%ld\n", total);
    pcre2_match_context_free(mc);
    pcre2_match_data_free(md);
    pcre2_code_free(re);
    return 0;
}
