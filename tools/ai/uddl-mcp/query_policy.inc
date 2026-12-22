/* Private request policy shared by the native helper and its synthetic test.
** The operating-system loader and runtime admission remain in read.c. */
#include <sqlite3.h>
#include <string.h>
#if defined(_WIN32)
#define uddl_mcp_strcasecmp _stricmp
#define uddl_mcp_strncasecmp _strnicmp
#else
#include <strings.h>
#define uddl_mcp_strcasecmp strcasecmp
#define uddl_mcp_strncasecmp strncasecmp
#endif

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
        if (db && !strcmp(db, "main") && a && uddl_mcp_strncasecmp(a, "sqlite_", 7))
            return SQLITE_OK;
        break;
    case SQLITE_FUNCTION:
        if (b && (!uddl_mcp_strcasecmp(b, "count") || !uddl_mcp_strcasecmp(b, "length") ||
                  !uddl_mcp_strcasecmp(b, "typeof") || !uddl_mcp_strcasecmp(b, "min") ||
                  !uddl_mcp_strcasecmp(b, "max"))) return SQLITE_OK;
    }
deny:
    ((QueryState *)ctx)->refused = 1;
    return SQLITE_DENY;
}
