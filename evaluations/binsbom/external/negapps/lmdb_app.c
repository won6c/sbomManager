#include <stdio.h>
#include <string.h>
#include <lmdb.h>
int main(int c, char **v) {
    MDB_env *env; MDB_txn *t; MDB_dbi d; MDB_val k = {3, "key"}, x = {5, "value"};
    if (mdb_env_create(&env) || mdb_env_open(env, c > 1 ? v[1] : ".", MDB_NOSUBDIR, 0644)) return 1;
    mdb_txn_begin(env, NULL, 0, &t); mdb_dbi_open(t, NULL, 0, &d);
    mdb_put(t, d, &k, &x, 0); mdb_txn_commit(t);
    mdb_txn_begin(env, NULL, MDB_RDONLY, &t);
    if (!mdb_get(t, d, &k, &x)) printf("%.*s\n", (int)x.mv_size, (char *)x.mv_data);
    mdb_txn_abort(t); mdb_env_close(env); return 0;
}
