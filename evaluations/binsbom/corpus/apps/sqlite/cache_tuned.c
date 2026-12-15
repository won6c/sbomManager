/* In-memory cache tuned for an embedded target: custom lookaside via
   sqlite3_db_config, JSON/aggregate queries, and a snapshot to disk with
   the online backup API. */
#include <stdio.h>
#include <sqlite3.h>
static char lookaside[64 * 256];
static int row(void *arg, int n, char **v, char **col) {
    (void)arg;
    for (int i = 0; i < n; i++) printf("%s=%s%s", col[i], v[i] ? v[i] : "NULL", i + 1 < n ? " " : "\n");
    return 0;
}
int main(int argc, char **argv) {
    sqlite3 *db, *disk; char *err = 0; int cur, hi;
    if (sqlite3_open_v2(":memory:", &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, 0)) return 1;
    sqlite3_db_config(db, SQLITE_DBCONFIG_LOOKASIDE, lookaside, 256, 64);
    sqlite3_busy_timeout(db, 200);
    const char *sql =
        "CREATE TABLE ev(id INTEGER PRIMARY KEY, src TEXT, body TEXT);"
        "INSERT INTO ev(src, body) VALUES('ecu', '{\"a\":1,\"b\":[1,2]}'), ('tcu', '{\"a\":5}'), ('ecu', '{\"a\":3}');"
        "SELECT src, count(*), sum(json_extract(body,'$.a')) FROM ev GROUP BY src HAVING count(*) > 0;"
        "SELECT json_set(body, '$.seen', 1) FROM ev WHERE id = 1;";
    if (sqlite3_exec(db, sql, row, 0, &err)) { fprintf(stderr, "%s\n", err); sqlite3_free(err); }
    if (argc > 1 && sqlite3_open(argv[1], &disk) == SQLITE_OK) {
        sqlite3_backup *b = sqlite3_backup_init(disk, "main", db, "main");
        if (b) { while (sqlite3_backup_step(b, 16) == SQLITE_OK) {} sqlite3_backup_finish(b); }
        sqlite3_close(disk);
    }
    sqlite3_db_status(db, SQLITE_DBSTATUS_LOOKASIDE_USED, &cur, &hi, 0);
    printf("lookaside used %d (max %d)\n", cur, hi);
    sqlite3_close(db);
    return 0;
}
