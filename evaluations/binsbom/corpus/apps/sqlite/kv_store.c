/* Key/value store on SQLite: prepared statements, bind/step/column. */
#include <stdio.h>
#include <string.h>
#include <sqlite3.h>
int main(int argc, char **argv) {
    sqlite3 *db; sqlite3_stmt *put, *get; char line[512];
    if (sqlite3_open(argc > 1 ? argv[1] : ":memory:", &db) != SQLITE_OK) return 1;
    char *err = 0;
    if (sqlite3_exec(db, "CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT, n INTEGER DEFAULT 0)", 0, 0, &err)) {
        fprintf(stderr, "%s\n", err); sqlite3_free(err); return 1;
    }
    sqlite3_prepare_v2(db, "INSERT INTO kv(k,v) VALUES(?1,?2) ON CONFLICT(k) DO UPDATE SET v=excluded.v, n=n+1", -1, &put, 0);
    sqlite3_prepare_v2(db, "SELECT v, n FROM kv WHERE k=?1", -1, &get, 0);
    while (fgets(line, sizeof line, stdin)) {
        line[strcspn(line, "\n")] = 0;
        char *eq = strchr(line, '=');
        if (eq) {
            *eq = 0;
            sqlite3_bind_text(put, 1, line, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(put, 2, eq + 1, -1, SQLITE_TRANSIENT);
            if (sqlite3_step(put) != SQLITE_DONE) fprintf(stderr, "put: %s\n", sqlite3_errmsg(db));
            sqlite3_reset(put);
        } else {
            sqlite3_bind_text(get, 1, line, -1, SQLITE_STATIC);
            if (sqlite3_step(get) == SQLITE_ROW)
                printf("%s (%d updates)\n", (const char *)sqlite3_column_text(get, 0), sqlite3_column_int(get, 1));
            else {
                char *q = sqlite3_mprintf("%Q not found", line);
                puts(q); sqlite3_free(q);
            }
            sqlite3_reset(get);
        }
    }
    sqlite3_finalize(put); sqlite3_finalize(get);
    sqlite3_close(db);
    return 0;
}
