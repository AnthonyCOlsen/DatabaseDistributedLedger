// One request, one native UDDL runtime, no SQL writes. Linux x64, little endian.
// Exit 2 = refused, 3 = budget, 4 = unavailable. 5 = interrupted, 6 = busy, 7 = query failed.
// Partial output is never returned.
#define _GNU_SOURCE
#include <dlfcn.h>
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
#define DECLARE(fn) static __typeof__(&sqlite3_##fn) q_##fn;
FUNCTIONS(DECLARE)

typedef struct {
    int remaining;
    int limited;
    int refused;
} QueryState;

static int native_failure(int rc, const QueryState *state) {
    int primary = rc & 255;
    if (primary == SQLITE_INTERRUPT) return state->limited ? 3 : 5;
    if (state->refused) return 2;
    if (primary == SQLITE_TOOBIG) return 3;
    if (primary == SQLITE_BUSY || primary == SQLITE_LOCKED) return 6;
    if (primary == SQLITE_ERROR) return 7;
    return 4;
}

static int prepare_failure(int rc, int extended, const char *message, const QueryState *state) {
    // The fork's resolver can refuse a function before our authorizer runs.
    static const char expected[] = "UDDL: SQL functions are unsupported";
    if (rc == SQLITE_AUTH && extended == SQLITE_AUTH && message &&
        strncmp(message, expected, sizeof expected) == 0) return 2;
    return native_failure(rc, state);
}

static int progress(void *arg) {
    QueryState *state = arg;
    if (--state->remaining <= 0) state->limited = 1;
    return state->limited;
}

static int authorize(void *ctx, int action, const char *a, const char *b,
                     const char *db, const char *origin) {
    if (origin) goto deny;
    switch (action) {
    case SQLITE_SELECT: return SQLITE_OK;
    case SQLITE_READ:
        if (db && !strcmp(db, "main") && a && strncasecmp(a, "sqlite_", 7))
            return SQLITE_OK;
        break;
    case SQLITE_FUNCTION:
        if (b && (!strcasecmp(b, "count") || !strcasecmp(b, "length") ||
                  !strcasecmp(b, "typeof") || !strcasecmp(b, "min") ||
                  !strcasecmp(b, "max"))) return SQLITE_OK;
    }
deny:
    ((QueryState *)ctx)->refused = 1;
    return SQLITE_DENY;
}

static int read_exact(void *p, size_t n) { return fread(p, 1, n, stdin) == n; }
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

static int bind(sqlite3_stmt *s, int i) {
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
        if (rc != SQLITE_ROW) return native_failure(rc, state);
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
    if (!read_exact(&n, 4) || n < 6 || n > 8192 || !read_exact(sql, n) ||
        memchr(sql, 0, n) || strncasecmp(sql, "SELECT", 6)) return 2;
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
    if (rc != SQLITE_OK) {
        int extended = rc == SQLITE_AUTH ? q_extended_errcode(db) : rc;
        return prepare_failure(rc, extended, rc == SQLITE_AUTH ? q_errmsg(db) : NULL, state);
    }
    if (!*stmt || !tail || !q_stmt_readonly(*stmt)) return 2;
    while (*tail && strchr(" \t\r\n", *tail)) ++tail;
    if (*tail || !read_exact(&count, 4) || count < 0 || count > 32 ||
        count != q_bind_parameter_count(*stmt)) return 2;
    for (int i = 1; i <= count; ++i) if (!bind(*stmt, i)) return 2;
    if (getchar() != EOF || ferror(stdin)) return 2;
    return output(db, *stmt, state);
}

int main(int argc, char **argv) {
    if (argc != 3 || argv[1][0] != '/' || argv[2][0] != '/') return 4;
    void *lib = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!lib) return 4;
#define LOAD(fn) q_##fn = dlsym(lib, "sqlite3_" #fn); if (!q_##fn) return 4;
    FUNCTIONS(LOAD)
    Dl_info location;
    if (!dladdr((void *)q_open_v2, &location) || strcmp(location.dli_fname, argv[1])) return 4;
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    QueryState state = { .remaining = 2000 };
    int rc = q_open_v2(argv[2], &db, SQLITE_OPEN_READONLY, NULL);
    int result = rc == SQLITE_OK ? 4 : native_failure(rc, &state);
    if (rc == SQLITE_OK && q_db_readonly(db, "main") == 1)
        result = query(db, &stmt, &state);
    if (stmt && q_finalize(stmt) != SQLITE_OK && !result) result = 4;
    // This one-request process owns the runtime. Retire its writer after close.
    if (db && q_close(db) != SQLITE_OK) result = 4;
    else if (q_shutdown() != SQLITE_OK && !result) result = 4;
    return fflush(stdout) == 0 ? result : 4;
}
