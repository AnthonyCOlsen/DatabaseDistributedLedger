/* Test translation unit. The pinned snapshot and client sources stay intact.
 * Record only the first writer OPEN on its calling thread. The callback never
 * performs I/O, calls SQLite, retains text, or changes a return value. */
#include <sqlite3.h>
#include <string.h>
#include <stdio.h>

static __declspec(thread) int sampled, active, observed;
static __declspec(thread) const char *category;

static void trace_open(void *unused, int rc, const char *msg) {
    (void)unused;
    if (!active || !msg || strncmp(msg, "UDDL: ", 6) != 0) return;
    if (category) {
        category = "MULTIPLE";
        observed = 0;
        return;
    }
    observed = rc > 0 && rc <= 65535 ? rc : 0;
    if (!strcmp(msg, "UDDL: NATIVE_CALL_INVALID")) category = "NATIVE_CALL_INVALID";
    else if (!strcmp(msg, "UDDL: NATIVE_ADAPTER_FAILURE")) category = "NATIVE_ADAPTER_FAILURE";
    else if (!strcmp(msg, "UDDL: READ_BARRIER_UNAVAILABLE")) category = "READ_BARRIER_UNAVAILABLE";
    else if (!strcmp(msg, "UDDL: PROJECTION_FENCE_UNAVAILABLE")) category = "PROJECTION_FENCE_UNAVAILABLE";
    else if (!strcmp(msg, "UDDL: REPLAY_FAILED")) category = "REPLAY_FAILED";
    else if (!strcmp(msg, "UDDL: REPLAY_IN_PROGRESS")) category = "REPLAY_IN_PROGRESS";
    else if (!strcmp(msg, "UDDL: SERVICE_RESPONSE_INVALID")) category = "SERVICE_RESPONSE_INVALID";
    else if (!strcmp(msg, "UDDL: EVENT_LOG_PERSISTENCE_FAILED")) category = "EVENT_LOG_PERSISTENCE_FAILED";
    else category = "OTHER";
}

static int observed_open(const char *path, sqlite3 **db, int flags, const char *vfs) {
    if (sampled) return sqlite3_open_v2(path, db, flags, vfs);
    sampled = 1;
    if (flags != (SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE))
        return sqlite3_open_v2(path, db, flags, vfs);
    int configured = sqlite3_config(SQLITE_CONFIG_LOG, trace_open, (void *)0);
    active = configured == SQLITE_OK;
    int rc = sqlite3_open_v2(path, db, flags, vfs);
    active = 0;
    if (rc != SQLITE_OK)
        fprintf(stderr, "bridge %d %s\n", observed,
                configured != SQLITE_OK ? "CONFIG_FAILED" : category ? category : "NONE");
    return rc;
}

/* Only test call sites use the observer. Each forwards exactly once. */
#define sqlite3_open_v2 observed_open
#include <snapshot.c>
