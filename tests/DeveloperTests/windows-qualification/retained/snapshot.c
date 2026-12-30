/* Test-only driver for an already authenticated synthetic Windows target.
 * Reuse the same ordinary SQL and three typed values as the installed fixture. */
#define main linux_fixture_main
#if defined(_MSC_VER) && !defined(__clang__)
#define _Thread_local __declspec(thread)
#endif
#include "../../installed/client.c"
#undef main
#include <windows.h>
#include <wchar.h>

static void row(sqlite3_stmt *s, int index) {
    int i = index % 3;
    CHECK(sqlite3_step(s) == SQLITE_ROW);
    CHECK(sqlite3_column_type(s, 0) == SQLITE_INTEGER);
    CHECK(sqlite3_column_int64(s, 0) == (index < 3 ? 0 : 100) + i + 1);
    CHECK(sqlite3_column_type(s, 1) == SQLITE_TEXT);
    CHECK(sqlite3_column_bytes(s, 1) == (int)strlen(labels[i]));
    CHECK(memcmp(sqlite3_column_text(s, 1), labels[i], strlen(labels[i])) == 0);
    CHECK(sqlite3_column_type(s, 2) == SQLITE_BLOB && sqlite3_column_bytes(s, 2) == 3);
    CHECK(memcmp(sqlite3_column_blob(s, 2), values[i], 3) == 0);
}

static void finish(sqlite3_stmt *s, int first, int count) {
    for (int i = first; i < count; ++i) row(s, i);
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
}

/* CPython's Windows perf_counter and QPC share the system counter.
 * Send the first sample after OPEN so stdout never delays that boundary. */
static int first_open(const char *path, sqlite3 **db, int flags) {
    LARGE_INTEGER frequency, start;
    CHECK(QueryPerformanceFrequency(&frequency) && frequency.QuadPart > 0);
    CHECK(QueryPerformanceCounter(&start));
    int rc = sqlite3_open_v2(path, db, flags, NULL);
    printf("open-clock %lld %lld\n", start.QuadPart, frequency.QuadPart);
    return rc;
}

static sqlite3 *readonly_db(const char *path) {
    sqlite3 *db = NULL;
    int rc = sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL);
    result(db, rc, SQLITE_OK, NULL);
    CHECK(sqlite3_db_readonly(db, "main") == 1);
    return db;
}

static sqlite3 *fresh(const char *path) {
    sqlite3 *db = readonly_db(path);
    finish(prepare(db), 0, 6);
    return db;
}

static void observe(const char *path) {
    sqlite3 *reader = NULL;
    int rc = first_open(path, &reader, SQLITE_OPEN_READONLY);
    result(reader, rc, SQLITE_OK, NULL);
    CHECK(sqlite3_db_readonly(reader, "main") == 1);
    sqlite3_stmt *snapshot = prepare(reader);
    row(snapshot, 0);

    /* READWRITE selects the private evaluator. READONLY is a different,
       deliberately lifetime-pinned physical snapshot. */
    sqlite3 *idle = open_mode(path, 0, 0, 0);
    sqlite3 *cursor = open_mode(path, 0, 0, 0);
    sqlite3 *transaction = open_mode(path, 0, 0, 0);
    finish(prepare(idle), 0, 3);
    CHECK(sqlite3_get_autocommit(idle) && !sqlite3_next_stmt(idle, NULL));
    sqlite3_stmt *held = prepare(cursor);
    row(held, 0);
    sql(transaction, "BEGIN");
    finish(prepare(transaction), 0, 3);
    CHECK(!sqlite3_get_autocommit(transaction));
    puts("pinned");
    expect("appended\n");
    sqlite3 *newer = fresh(path);
    CHECK(sqlite3_close(newer) == SQLITE_OK);
    finish(snapshot, 1, 3);
    CHECK(sqlite3_close(reader) == SQLITE_OK);
    /* Separate unstepped statement. No active cursor during replay. */
    reader = open_db(path, 0);
    sqlite3_stmt *old = prepare(reader);
    puts("snapshots");
    expect("refresh\n");
    /* Signal only after the ordinary writer's second signed batch and
       same-generation checkpoint are verified. No retry of a stale read. */
    finish(prepare(idle), 0, 6);
    finish(held, 1, 3);
    CHECK(sqlite3_get_autocommit(cursor) && !sqlite3_next_stmt(cursor, NULL));
    finish(prepare(cursor), 0, 6);
    finish(prepare(transaction), 0, 3);
    CHECK(!sqlite3_get_autocommit(transaction));
    sql(transaction, "COMMIT");
    CHECK(sqlite3_get_autocommit(transaction) && !sqlite3_next_stmt(transaction, NULL));
    finish(prepare(transaction), 0, 6);
    CHECK(sqlite3_close(idle) == SQLITE_OK);
    CHECK(sqlite3_close(cursor) == SQLITE_OK);
    CHECK(sqlite3_close(transaction) == SQLITE_OK);
    puts("refreshed");
    expect("retire\n");
    sqlite3_stmt *refused = NULL;
    rc = sqlite3_prepare_v2(reader, "SELECT i FROM samples", -1, &refused, NULL);
    result(reader, rc, SQLITE_ABORT, "REPLAY_CONNECTION_RETIRED");
    CHECK(!refused);
    puts("retired");
    expect("reopen\n");
    rc = sqlite3_step(old);
    result(reader, rc, SQLITE_ABORT, "REPLAY_CONNECTION_RETIRED");
    rc = sqlite3_finalize(old);
    CHECK(rc == SQLITE_OK || rc == SQLITE_ABORT);
    CHECK(sqlite3_close(reader) == SQLITE_OK);
    sqlite3 *reopened = fresh(path);
    puts("reopened");
    expect("close\n");
    CHECK(sqlite3_close(reopened) == SQLITE_OK);
    puts("closed");
}

int wmain(int argc, wchar_t **argv) {
    CHECK(argc == 4);
    wchar_t module[32768];
    HMODULE loaded = GetModuleHandleW(L"sqlite3.dll");
    CHECK(loaded != NULL);
    DWORD n = GetModuleFileNameW(loaded, module, 32768);
    CHECK(n && n < 32768 && _wcsicmp(module, argv[3]) == 0);
    char path[32768];
    CHECK(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, argv[1], -1,
                              path, (int)sizeof path, NULL, NULL) > 0);
    setvbuf(stdout, NULL, _IONBF, 0);
    if (!wcscmp(argv[2], L"writer")) {
        sqlite3 *owner = NULL;
        int rc = first_open(path, &owner, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE);
        if (rc == SQLITE_CANTOPEN && owner && sqlite3_extended_errcode(owner) == rc &&
            strstr(sqlite3_errmsg(owner), "UDDL: PROJECTOR_UNAVAILABLE.")) {
            CHECK(sqlite3_close(owner) == SQLITE_OK);
            puts("startup 14/14 PROJECTOR_UNAVAILABLE");
            CHECK(sqlite3_shutdown() == SQLITE_OK);
            return 2;
        }
        if (rc == SQLITE_BUSY) {
            result(owner, rc, SQLITE_BUSY, "REPLAY_IN_PROGRESS");
            CHECK(sqlite3_close(owner) == SQLITE_OK);
            owner = NULL;
        } else {
            result(owner, rc, SQLITE_OK, NULL);
        }
        if (!owner) {
            puts("reconstruct");
            expect("ready\n");
            owner = open_db(path, 0);
        }
        puts("opened");
        expect("seed\n");
        CHECK(sqlite3_close(owner) == SQLITE_OK);
        seed(path);
        expect("append\n");
        sqlite3 *writer = open_db(path, 0);
        base_value = 100;
        inserts(writer);
        rc = sqlite3_exec(writer, "COMMIT", NULL, NULL, NULL);
        if (rc != SQLITE_OK) {
            /* Freeze evidence before cleanup. Only the controller performs lookup. */
            sqlite3_uddl_request_v2 q = control(writer, SQLITE_UDDL_REQUEST_SNAPSHOT, NULL);
            CHECK(q.base.flags & SQLITE_UDDL_POSSIBLE_SUBMISSION);
            printf("uncertain %d ", rc);
            for (int i = 0; i < 16; ++i) printf("%02x", (unsigned)q.base.requestId[i]);
            puts("");
            CHECK(sqlite3_close(writer) == SQLITE_OK);
            CHECK(sqlite3_shutdown() == SQLITE_OK);
            return 1;
        }
        CHECK(sqlite3_get_autocommit(writer));
        CHECK(sqlite3_close(writer) == SQLITE_OK);
        puts("committed");
        expect("finish\n");
        puts("finished");
    } else {
        CHECK(!wcscmp(argv[2], L"reader"));
        observe(path);
    }
    CHECK(sqlite3_shutdown() == SQLITE_OK);
    return 0;
}
