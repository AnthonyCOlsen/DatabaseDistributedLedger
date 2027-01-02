// One request, one native UDDL runtime, no SQL writes. Linux and Windows x64, little endian.
// Exit 2 = refused, 3 = budget, 4 = unavailable. 5 = interrupted, 6 = busy, 7 = query failed.
// Partial output is never returned.
#if defined(_WIN32)
#if !defined(UDDL_MCP_WIN_COMPONENT_ONLY)
#error Use the pinned Windows package entry point
#endif
#define WIN32_LEAN_AND_MEAN
#include "win_module.inc"
#else
#define _GNU_SOURCE
#include <dlfcn.h>
#endif
#include <sqlite3.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define FUNCTIONS(F) \
 F(open_v2) F(close) F(shutdown) F(db_readonly) F(limit) F(set_authorizer) F(progress_handler) \
 F(prepare_v3) F(stmt_readonly) F(bind_parameter_count) F(bind_parameter_name) \
 F(bind_null) F(bind_int64) F(bind_double) F(bind_text) F(bind_blob) \
 F(column_count) F(column_name) F(column_decltype) F(column_type) \
 F(column_int64) F(column_double) F(column_text) F(column_blob) F(column_bytes) \
 F(step) F(errcode) F(extended_errcode) F(errmsg) F(finalize)
#if defined(_WIN32)
#include "win_bindings.inc"
#define DECLARE(fn) static McpSql_##fn q_##fn;
#else
#define DECLARE(fn) static __typeof__(&sqlite3_##fn) q_##fn;
#endif
FUNCTIONS(DECLARE)

#include "query_policy.inc"
#include "binary_stdio.inc"

static size_t input_remaining = 32768;
static int read_exact(void *p, size_t n) {
    if (n > input_remaining || fread(p, 1, n, stdin) != n) return 0;
    input_remaining -= n;
    return 1;
}
static size_t remaining = 131072;
static int emit(const void *p, size_t n) {
    if (n > remaining || (n && (!p || fwrite(p, 1, n, stdout) != n))) return 0;
    remaining -= n;
    return 1;
}
static int number(int32_t n) { return emit(&n, 4); }
static int bytes(const void *p, int n) {
    return n >= 0 && n <= 65536 && number(n) && emit(p, (size_t)n);
}

static int bind_sql_parameter(sqlite3_stmt *s, int i) {
    int32_t type, n;
    sqlite3_int64 integer;
    double real;
    char data[8192];
    if (!read_exact(&type, 4) || q_bind_parameter_name(s, i)) return 0;
    switch (type) {
    case SQLITE_NULL: return q_bind_null(s, i) == SQLITE_OK;
    case SQLITE_INTEGER: return read_exact(&integer, 8) && q_bind_int64(s, i, integer) == SQLITE_OK;
    case SQLITE_FLOAT: return read_exact(&real, 8) && q_bind_double(s, i, real) == SQLITE_OK;
    case SQLITE_TEXT: case SQLITE_BLOB:
        if (!read_exact(&n, 4) || n < 0 || n > 8192 || !read_exact(data, n)) return 0;
        return (type == SQLITE_TEXT ? q_bind_text(s, i, data, n, SQLITE_TRANSIENT)
                                    : q_bind_blob(s, i, data, n, SQLITE_TRANSIENT)) == SQLITE_OK;
    default: return 0;
    }
}

static int statement_failure(int rc, sqlite3 *db, const QueryState *state) {
    int extended = rc == SQLITE_AUTH ? q_extended_errcode(db) : rc;
    return query_failure(rc, extended, rc == SQLITE_AUTH ? q_errmsg(db) : NULL, state);
}

static int output(sqlite3 *db, sqlite3_stmt *s, const QueryState *state) {
    int columns = q_column_count(s);
    if (columns < 1 || columns > 32 || !number(columns)) return 2;
    for (int i = 0; i < columns; ++i) {
        const char *name = q_column_name(s, i), *decl = q_column_decltype(s, i);
        if (!name || !bytes(name, (int)strlen(name)) ||
            !(decl ? bytes(decl, (int)strlen(decl)) : number(-1))) return 3;
    }
    for (int row = 0; ; ++row) {
        int rc = q_step(s);
        if (rc == SQLITE_DONE) return number(0) ? 0 : 3;
        if (rc != SQLITE_ROW) return statement_failure(rc, db, state);
        if (row == 100) return number(2) ? 0 : 3;
        if (!number(1)) return 3;
        for (int i = 0; i < columns; ++i) {
            int type = q_column_type(s, i);
            if (!number(type)) return 3;
            if (type == SQLITE_INTEGER) {
                sqlite3_int64 x = q_column_int64(s, i);
                if (!emit(&x, 8)) return 3;
            } else if (type == SQLITE_FLOAT) {
                double x = q_column_double(s, i);
                if (!emit(&x, 8)) return 3;
            } else if (type == SQLITE_BLOB || type == SQLITE_TEXT) {
                const void *p = type == SQLITE_BLOB ? q_column_blob(s, i) : q_column_text(s, i);
                int n = q_column_bytes(s, i);
                if ((!p && (type == SQLITE_TEXT || n)) || q_errcode(db) == SQLITE_NOMEM) return 4;
                if (!bytes(p, n)) return 3;
            } else if (type != SQLITE_NULL) return 4;
        }
    }
}

static int query(sqlite3 *db, sqlite3_stmt **stmt, QueryState *state) {
    int32_t n, count;
    char sql[8193];
    if (!read_exact(&n, 4) || n < 1 || n > 8192 || !read_exact(sql, n) ||
        memchr(sql, 0, n)) return 2;
    sql[n] = 0;
    q_limit(db, SQLITE_LIMIT_SQL_LENGTH, 8192);
    q_limit(db, SQLITE_LIMIT_LENGTH, 65536);
    q_limit(db, SQLITE_LIMIT_COLUMN, 32);
    q_limit(db, SQLITE_LIMIT_VARIABLE_NUMBER, 32);
    q_limit(db, SQLITE_LIMIT_EXPR_DEPTH, 50);
    q_limit(db, SQLITE_LIMIT_COMPOUND_SELECT, 4);
    q_limit(db, SQLITE_LIMIT_VDBE_OP, 20000);
    if (q_set_authorizer(db, authorize, state) != SQLITE_OK) return 4;
    q_progress_handler(db, 1000, progress, state);
    const char *tail = NULL;
    int rc = q_prepare_v3(db, sql, n, SQLITE_PREPARE_NO_VTAB | SQLITE_PREPARE_DONT_LOG, stmt, &tail);
    if (rc != SQLITE_OK) return statement_failure(rc, db, state);
    if (!*stmt || !tail || !q_stmt_readonly(*stmt)) return 2;
    while (*tail && strchr(" \t\r\n", *tail)) ++tail;
    if (*tail || !read_exact(&count, 4) || count < 0 || count > 32 ||
        count != q_bind_parameter_count(*stmt)) return 2;
    for (int i = 1; i <= count; ++i) if (!bind_sql_parameter(*stmt, i)) return 2;
    if (getchar() != EOF || ferror(stdin)) return 2;
    return output(db, *stmt, state);
}

static int run_readonly(const char *database) {
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    QueryState state = { .remaining = 2000 };
    int rc = q_open_v2(database, &db, SQLITE_OPEN_READONLY, NULL);
    int result = rc == SQLITE_OK ? 4 : native_failure(rc, &state);
    if (rc == SQLITE_OK && q_db_readonly(db, "main") == 1)
        result = query(db, &stmt, &state);
    if (stmt && q_finalize(stmt) != SQLITE_OK && !result) result = 4;
#ifdef UDDL_MCP_PINNED_RESULT
    if (!result && !uddlPinnedResult()) result = 4;
#endif
    // This one-request process owns the runtime. Retire its writer after close.
    if (db && q_close(db) != SQLITE_OK) result = 4;
    else if (q_shutdown() != SQLITE_OK && !result) result = 4;
#ifdef UDDL_MCP_PINNED_RESULT
    return result; /* The dedicated result stream is already closed on success. */
#else
    return fflush(stdout) == 0 ? result : 4;
#endif
}

#if defined(_WIN32)
/* The one-request owner must supply
** the pinned, identity-checked module and canonical operator-selected UTF-8
** database path. It must retain the module through process exit, including
** when SQLite cannot confirm close or shutdown. No Windows main here. */
static int uddlWinBoundRead(const UddlWinModule *pinned, const char *database) {
    UddlWinApi api;
    if (!database || !*database || !uddlMcpBinaryStdio() ||
        !uddlBindWinApi(pinned, &api)) return 4;
#define INSTALL(fn) q_##fn = api.q_##fn;
    FUNCTIONS(INSTALL)
#undef INSTALL
    uddlClearWinApi(&api);
    int result = run_readonly(database);
#define DETACH(fn) q_##fn = NULL;
    FUNCTIONS(DETACH)
#undef DETACH
    return result;
}
#else
int main(int argc, char **argv) {
    if (argc != 3 || argv[1][0] != '/' || argv[2][0] != '/') return 4;
    if (!uddlMcpBinaryStdio()) return 4;
    void *lib = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!lib) return 4;
#define LOAD(fn) q_##fn = dlsym(lib, "sqlite3_" #fn); if (!q_##fn) return 4;
    FUNCTIONS(LOAD)
    Dl_info location;
    if (!dladdr((void *)q_open_v2, &location) || strcmp(location.dli_fname, argv[1])) return 4;
    return run_readonly(argv[2]);
}
#endif
