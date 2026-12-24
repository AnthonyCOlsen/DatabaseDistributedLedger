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
/* The pinned reader has exactly one pinned -> snapshots interval.
 * Mark only existing calls. No additional SQLite queries or callbacks. */
#include <windows.h>
static __declspec(thread) int in_snapshot, ordinal;
static __declspec(thread) ULONGLONG pinned_tick;
static int snapshot_signal(const char *s) {
    if (!strcmp(s, "pinned")) {
        pinned_tick = GetTickCount64();
        in_snapshot = 1;
    }
    if (!strcmp(s, "snapshots")) in_snapshot = 0;
    return puts(s);
}

static void snapshot_begin(const char *op) {
    if (in_snapshot) fprintf(stderr, "snap %d %s\n", ++ordinal, op);
}

static const char *busy_reason(const char *msg) {
    if (!msg) return "UNKNOWN";
    if (!strcmp(msg, "UDDL: READ_BARRIER_UNAVAILABLE")) return "READ_BARRIER_UNAVAILABLE";
    if (!strcmp(msg, "UDDL: REPLAY_IN_PROGRESS")) return "REPLAY_IN_PROGRESS";
    if (!strcmp(msg, "UDDL: PROJECTION_LEASE_UNRESOLVED")) return "PROJECTION_LEASE_UNRESOLVED";
    if (!strcmp(msg, "UDDL: PROJECTION_CHECKPOINT_CHANGED: finalize statements and prepare again"))
        return "PROJECTION_CHECKPOINT_CHANGED";
    if (!strcmp(msg, "UDDL: qualified projection read-generation admission is unavailable"))
        return "GENERATION_UNAVAILABLE";
    if (!strcmp(msg, "database is locked")) return "DATABASE_LOCKED";
    return "UNKNOWN";
}

static int snapshot_end(int rc, sqlite3_stmt *stmt) {
    if (in_snapshot) {
        ULONGLONG now = GetTickCount64();
        const char *reason = "UNKNOWN";
        /* Inspect only a BUSY step on the still-live statement. */
        if (stmt && (rc & 255) == SQLITE_BUSY) {
            sqlite3 *db = sqlite3_db_handle(stmt);
            if (db) reason = busy_reason(sqlite3_errmsg(db));
        }
        int ms = now >= pinned_tick && now - pinned_tick <= 999999 ? (int)(now - pinned_tick) : -1;
        fprintf(stderr, "snaprc %d %d %s %d\n", ordinal, rc, reason, ms);
    }
    return rc;
}

static int snapshot_step(sqlite3_stmt *stmt) {
    snapshot_begin("STEP");
    return snapshot_end(sqlite3_step(stmt), stmt);
}

#define SNAP_CALL(op, call) (snapshot_begin(op), snapshot_end(call, NULL))
#define puts snapshot_signal
#define sqlite3_open_v2(...) SNAP_CALL("OPEN", observed_open(__VA_ARGS__))
#define sqlite3_prepare_v2(...) SNAP_CALL("PREPARE", sqlite3_prepare_v2(__VA_ARGS__))
#define sqlite3_step snapshot_step
#define sqlite3_finalize(...) SNAP_CALL("FINALIZE", sqlite3_finalize(__VA_ARGS__))
#define sqlite3_close(...) SNAP_CALL("CLOSE", sqlite3_close(__VA_ARGS__))
#include <snapshot.c>
