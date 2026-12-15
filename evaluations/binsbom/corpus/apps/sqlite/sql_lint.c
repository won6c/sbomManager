/* SQL migration linter: splits a script into complete statements with
   sqlite3_complete() and flags destructive ones with sqlite3_strglob().
   Never opens a database (tokenizer/string helpers only). */
#include <stdio.h>
#include <string.h>
#include <sqlite3.h>
static const char *deny[] = {"DROP *", "drop *", "DELETE FROM *", "delete from *", "*PRAGMA writable_schema*"};
int main(void) {
    static char buf[1 << 16];
    size_t used = 0; int c, n = 0, bad = 0;
    while ((c = getchar()) != EOF && used + 1 < sizeof buf) {
        buf[used++] = (char)c; buf[used] = 0;
        if (c == ';' && sqlite3_complete(buf)) {
            char *s = buf; while (*s == ' ' || *s == '\n' || *s == '\t' || *s == '\r') s++;
            n++;
            for (size_t i = 0; i < sizeof deny / sizeof *deny; i++)
                if (sqlite3_strglob(deny[i], s) == 0) { printf("stmt %d: denied (%s)\n", n, deny[i]); bad++; break; }
            if (sqlite3_strnicmp(s, "BEGIN", 5) == 0) printf("stmt %d: explicit transaction\n", n);
            used = 0; buf[0] = 0;
        }
    }
    if (used && !sqlite3_complete(buf)) printf("trailing incomplete statement\n");
    printf("%d statements, %d denied (sqlite %s)\n", n, bad, sqlite3_libversion());
    return bad != 0;
}
