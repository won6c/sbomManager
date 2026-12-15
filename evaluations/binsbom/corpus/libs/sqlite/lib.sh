# SQLite: the sqlite3.c amalgamation from the sqlite-autoconf release tarball,
# compiled alone with the default compile options (no shell.c, no -DSQLITE_ENABLE_*).
VERSIONS="3.34.0 3.39.1 3.39.2 3.43.1 3.49.0 3.50.4"
APPS="sql_lint kv_store cache_tuned"
# release -> sqlite.org/<year>/ directory and the 7-digit tarball number (3.39.1 -> 3390100)
sqlite_num() { echo "$1" | awk -F. '{printf "%d%02d%02d00", $1, $2, $3}'; }
sqlite_year() {
  case $1 in 3.34.0) echo 2020;; 3.39.*) echo 2022;; 3.43.*) echo 2023;; 3.49.*|3.50.*) echo 2025;; esac
}
fetch() {
  for v in $VERSIONS; do
    n=$(sqlite_num $v)
    get sqlite-autoconf-$n.tar.gz https://sqlite.org/$(sqlite_year $v)/sqlite-autoconf-$n.tar.gz
  done
}
# No configure step is needed: the amalgamation is self-contained. One
# translation unit; -ffunction-sections still gives one section per function.
build_lib() {
  src=/src/sqlite-autoconf-$(sqlite_num $4)
  compile_all "$2" "$3" "$5/obj" "-I$src" $src/sqlite3.c
  ar rcs "$5/lib.a" "$5"/obj/*.o && rm -rf "$5/obj"
  APP_INC="-I$src"
}
