/* Private Win64 link component. Include after win_module.inc, sqlite3.h
** and the existing read.c FUNCTIONS list. No helper entry point.
** Caller owns a verified, open UddlWinModule and its package pin for the
** full binding lifetime. Clear the API after all SQLite use, before unload. */
#if !defined(UDDL_MCP_WIN_COMPONENT_ONLY) || !defined(_WIN64) || !defined(_M_X64)
#error This component is restricted to the isolated Win64 x64 build check
#endif
#include <string.h>

typedef int (*McpSql_open_v2)(const char *, sqlite3 **, int, const char *);
typedef int (*McpSql_close)(sqlite3 *);
typedef int (*McpSql_shutdown)(void);
typedef int (*McpSql_db_readonly)(sqlite3 *, const char *);
typedef int (*McpSql_limit)(sqlite3 *, int, int);
typedef int (*McpSql_set_authorizer)(sqlite3 *,
    int (*)(void *, int, const char *, const char *, const char *, const char *), void *);
typedef void (*McpSql_progress_handler)(sqlite3 *, int, int (*)(void *), void *);
typedef int (*McpSql_prepare_v3)(sqlite3 *, const char *, int, unsigned int,
                                 sqlite3_stmt **, const char **);
typedef int (*McpSql_stmt_readonly)(sqlite3_stmt *);
typedef int (*McpSql_bind_parameter_count)(sqlite3_stmt *);
typedef const char *(*McpSql_bind_parameter_name)(sqlite3_stmt *, int);
typedef int (*McpSql_bind_null)(sqlite3_stmt *, int);
typedef int (*McpSql_bind_int64)(sqlite3_stmt *, int, sqlite3_int64);
typedef int (*McpSql_bind_double)(sqlite3_stmt *, int, double);
typedef int (*McpSql_bind_text)(sqlite3_stmt *, int, const char *, int, void (*)(void *));
typedef int (*McpSql_bind_blob)(sqlite3_stmt *, int, const void *, int, void (*)(void *));
typedef int (*McpSql_column_count)(sqlite3_stmt *);
typedef const char *(*McpSql_column_name)(sqlite3_stmt *, int);
typedef const char *(*McpSql_column_decltype)(sqlite3_stmt *, int);
typedef int (*McpSql_column_type)(sqlite3_stmt *, int);
typedef sqlite3_int64 (*McpSql_column_int64)(sqlite3_stmt *, int);
typedef double (*McpSql_column_double)(sqlite3_stmt *, int);
typedef const unsigned char *(*McpSql_column_text)(sqlite3_stmt *, int);
typedef const void *(*McpSql_column_blob)(sqlite3_stmt *, int);
typedef int (*McpSql_column_bytes)(sqlite3_stmt *, int);
typedef int (*McpSql_step)(sqlite3_stmt *);
typedef int (*McpSql_errcode)(sqlite3 *);
typedef int (*McpSql_extended_errcode)(sqlite3 *);
typedef const char *(*McpSql_errmsg)(sqlite3 *);
typedef int (*McpSql_finalize)(sqlite3_stmt *);

#define MCP_VERIFY(fn) \
    _Static_assert(_Generic(&sqlite3_##fn, McpSql_##fn: 1, default: 0), \
                   "unexpected sqlite3_" #fn " signature"); \
    _Static_assert(sizeof(McpSql_##fn)==sizeof(FARPROC), "unexpected pointer width");
FUNCTIONS(MCP_VERIFY)
#undef MCP_VERIFY

typedef struct {
#define MCP_FIELD(fn) McpSql_##fn q_##fn;
    FUNCTIONS(MCP_FIELD)
#undef MCP_FIELD
} UddlWinApi;

static void uddlClearWinApi(UddlWinApi *api){
    const UddlWinApi empty = {0};
    *api = empty;
}

/* All-or-nothing for a private, unused output table. No secondary resolver.
** Win64 x64 uses the same pointer representation for each function type. */
static BOOL uddlBindWinApi(const UddlWinModule *lib, UddlWinApi *api){
    UddlWinApi pending = {0};
    FARPROC proc;
    if (!api) return FALSE;
    uddlClearWinApi(api);
    if (!lib || !lib->module || !lib->file || lib->file==INVALID_HANDLE_VALUE)
        return FALSE;
#define MCP_RESOLVE(fn) \
    proc = uddlWinModuleExport(lib, "sqlite3_" #fn); \
    if (!proc) return FALSE; \
    memcpy(&pending.q_##fn, &proc, sizeof(proc));
    FUNCTIONS(MCP_RESOLVE)
#undef MCP_RESOLVE
    *api = pending;
    return TRUE;
}
