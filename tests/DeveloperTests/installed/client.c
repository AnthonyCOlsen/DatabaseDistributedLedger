/* Native side of the installed Linux test. One process keeps the application
 * context alive even when the initial OPEN needs reconstruction. */
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __linux__
#include <time.h>
#endif

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "client.c:%d: %s\n", __LINE__, #expr); exit(1); \
} } while (0)

static void expect(const char *command) {
    char line[32];
    CHECK(fgets(line, sizeof line, stdin) && strcmp(line, command) == 0);
}

static void result(sqlite3 *db, int rc, int wanted, const char *token) {
    int extended = db ? sqlite3_extended_errcode(db) : -1;
    const char *message = db ? sqlite3_errmsg(db) : "";
    fprintf(stderr, "native %d/%d %s\n", rc, extended, message);
    CHECK(rc == wanted && extended == wanted);
    if (token) CHECK(strstr(message, token));
}

static sqlite3 *open_mode(const char *path, int allow_busy, int create, int initial) {
    sqlite3 *db = NULL;
    int rc = sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE | (create ? SQLITE_OPEN_CREATE : 0), NULL);
    if (initial && rc == SQLITE_CANTOPEN) {
        result(db, rc, SQLITE_CANTOPEN, "PROJECTOR_UNAVAILABLE");
        CHECK(strstr(sqlite3_errmsg(db), "Close the failed handle"));
        CHECK(strstr(sqlite3_errmsg(db), "open a fresh connection"));
        CHECK(strstr(sqlite3_errmsg(db), "projection is ready"));
        CHECK(sqlite3_close(db) == SQLITE_OK);
        return NULL;
    }
    if (allow_busy && rc == SQLITE_BUSY) {
        result(db, rc, SQLITE_BUSY, "REPLAY_IN_PROGRESS");
        CHECK(sqlite3_close(db) == SQLITE_OK);
        return NULL;
    }
    result(db, rc, SQLITE_OK, NULL);
    return db;
}

static sqlite3 *open_db(const char *path, int allow_busy) {
    return open_mode(path, allow_busy, 1, 0);
}

static void sql(sqlite3 *db, const char *text) {
    int rc = sqlite3_exec(db, text, NULL, NULL, NULL);
    if (rc != SQLITE_OK) result(db, rc, SQLITE_OK, NULL);
}

static const char *labels[] = {"red", "green", "blue"};
static const unsigned char values[][3] = {{0, 1, 255}, {2, 0, 3}, {4, 5, 0}};

static _Thread_local int base_value;

static void inserts(sqlite3 *db) {
    sql(db, "BEGIN");
    for (int i = 0; i < 3; ++i) {
        sqlite3_stmt *write = NULL;
        CHECK(sqlite3_prepare_v2(db, "INSERT INTO samples(i,t,v) VALUES(?,?,?)",
                                 -1, &write, NULL) == SQLITE_OK);
        CHECK(sqlite3_bind_int(write, 1, base_value + i + 1) == SQLITE_OK);
        CHECK(sqlite3_bind_text(write, 2, labels[i], -1, SQLITE_STATIC) == SQLITE_OK);
        CHECK(sqlite3_bind_blob(write, 3, values[i], 3, SQLITE_STATIC) == SQLITE_OK);
        CHECK(sqlite3_step(write) == SQLITE_DONE);
        CHECK(sqlite3_finalize(write) == SQLITE_OK);
    }
}

static void populate(sqlite3 *db) {
    inserts(db);
    sql(db, "COMMIT");
    CHECK(sqlite3_get_autocommit(db));
}

static sqlite3_stmt *prepare(sqlite3 *db) {
    sqlite3_stmt *query = NULL;
    int rc = sqlite3_prepare_v2(db, "SELECT i,t,v FROM samples ORDER BY i",
                                -1, &query, NULL);
#ifdef UDDL_TEST_PAIR_DIAGNOSTIC
    if (rc != SQLITE_OK) pair_prepare_failure(db, rc);
#endif
    CHECK(rc == SQLITE_OK);
    return query;
}

static void read_expected(sqlite3 *db, int first, const char *label) {
    sqlite3_stmt *s = prepare(db);
    for (int i = 0; i < 3; ++i) {
        const char *text = i == 0 ? label : labels[i];
        CHECK(sqlite3_step(s) == SQLITE_ROW);
        CHECK(sqlite3_column_type(s, 0) == SQLITE_INTEGER &&
              sqlite3_column_int64(s, 0) == (i == 0 ? first : base_value + i + 1));
        CHECK(sqlite3_column_type(s, 1) == SQLITE_TEXT);
        CHECK(sqlite3_column_bytes(s, 1) == (int)strlen(text));
        CHECK(memcmp(sqlite3_column_text(s, 1), text, strlen(text)) == 0);
        CHECK(sqlite3_column_type(s, 2) == SQLITE_BLOB && sqlite3_column_bytes(s, 2) == 3);
        CHECK(memcmp(sqlite3_column_blob(s, 2), values[i], 3) == 0);
    }
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
}

static void read_rows(sqlite3 *db) {
    read_expected(db, base_value + 1, labels[0]);
}

static void seed(const char *path) {
    sqlite3 *writer = open_db(path, 0);
    sql(writer, "BEGIN");
    sql(writer, "CREATE TABLE samples(i INTEGER,t TEXT,v BLOB)");
    sql(writer, "COMMIT");
    puts("schema");
    expect("insert\n");
    CHECK(sqlite3_close(writer) == SQLITE_OK);
    writer = open_db(path, 0);
    populate(writer);
    CHECK(sqlite3_close(writer) == SQLITE_OK);
    puts("inserted");
}

/* Ordinary held replay only. Never inspect a zombie connection. */
static int busy_calls, released;
static char retained[] = "red";

static int pager_busy(void *context, int count) {
    (void)context;
    (void)count;
    ++busy_calls;
    return 0;
}

static void release_binding(void *value) {
    CHECK(value == retained);
    ++released;
}

static void retired_prepare(sqlite3 *db, const char *token) {
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, "SELECT i FROM samples", -1, &stmt, NULL);
    result(db, rc, SQLITE_ABORT, token);
    CHECK(stmt == NULL);
}

static void replay(const char *path, sqlite3 *reader, int interrupt) {
    expect("read\n");
    read_rows(reader);
    sqlite3 *tx = NULL;
    sqlite3_stmt *done = NULL, *deferred = NULL;
    sqlite3_int64 observed[3] = {0};
    if (!interrupt) {
        done = prepare(reader);
        for (int i = 0; i < 3; ++i) {
            CHECK(sqlite3_step(done) == SQLITE_ROW);
            CHECK(sqlite3_column_type(done, 0) == SQLITE_INTEGER);
            observed[i] = sqlite3_column_int64(done, 0);
        }
        CHECK(sqlite3_step(done) == SQLITE_DONE);
        CHECK(sqlite3_busy_handler(reader, pager_busy, NULL) == SQLITE_OK);
        tx = open_db(path, 0);
        CHECK(sqlite3_prepare_v2(tx, "SELECT i FROM samples WHERE t=?1",
                                 -1, &deferred, NULL) == SQLITE_OK);
        CHECK(sqlite3_bind_text(deferred, 1, retained, 3, release_binding) == SQLITE_OK);
        sql(tx, "BEGIN");
        sql(tx, "INSERT INTO samples(i,t,v) VALUES(41,'pending',X'010203')");
        CHECK(sqlite3_changes(tx) == 1 && !sqlite3_get_autocommit(tx));
    }
    sqlite3_stmt *old = prepare(reader); /* Deliberately never stepped before replay. */
    puts("prepared");
    /* Observe retirement on this connection so the WAL subscription can
     * drain. Keep the original statement unstepped through replacement. */
    expect("retire\n");
    retired_prepare(reader, "REPLAY_CONNECTION_RETIRED");
    if (!interrupt) {
        /* Drain provisional work before the controller can wait for HELD. */
        retired_prepare(tx, "REPLAY_TRANSACTION_INVALIDATED");
        int ac = sqlite3_get_autocommit(tx);
        fprintf(stderr, "unsubmitted AC 0 -> %d\n", ac);
        CHECK(ac == 1);
        int closed = sqlite3_close(tx);
        CHECK(closed == SQLITE_BUSY && sqlite3_get_autocommit(tx) && !released);
        CHECK(sqlite3_close_v2(tx) == SQLITE_OK);
        tx = NULL;
        CHECK(!released);
        CHECK(sqlite3_finalize(deferred) == SQLITE_OK && released == 1);
        for (int i = 0; i < 3; ++i) CHECK(observed[i] == i + 1);
        CHECK(sqlite3_reset(done) == SQLITE_OK);
        int steps = sqlite3_stmt_status(done, SQLITE_STMTSTATUS_VM_STEP, 0);
        int recompiles = sqlite3_stmt_status(done, SQLITE_STMTSTATUS_REPREPARE, 0);
        result(reader, sqlite3_step(done), SQLITE_ABORT, "REPLAY_CONNECTION_RETIRED");
        CHECK(steps == sqlite3_stmt_status(done, SQLITE_STMTSTATUS_VM_STEP, 0));
        CHECK(recompiles == sqlite3_stmt_status(done, SQLITE_STMTSTATUS_REPREPARE, 0));
        int final = sqlite3_finalize(done);
        CHECK(final == SQLITE_OK || final == SQLITE_ABORT);
        fprintf(stderr, "close BUSY, close_v2 deferred, DONE reset refused, cleanup %d\n", final);
    }
    puts("retired");
    expect("probe\n");
    if (!interrupt) {
        retired_prepare(reader, "REPLAY_CONNECTION_RETIRED");
        CHECK(busy_calls == 0);
        fprintf(stderr, "held retired PREPARE, pager callbacks %d\n", busy_calls);
    }
    CHECK(open_db(path, 1) == NULL);
    puts("busy");
    if (interrupt) {
        expect("abandon\n");
        int closed = sqlite3_finalize(old);
        CHECK(closed == SQLITE_OK || closed == SQLITE_ABORT);
        CHECK(sqlite3_close(reader) == SQLITE_OK);
        puts("abandoned");
        return;
    }

    expect("recovered\n");
    int rc = sqlite3_step(old);
    result(reader, rc, SQLITE_ABORT, "REPLAY_CONNECTION_RETIRED");
    rc = sqlite3_finalize(old);
    CHECK(rc == SQLITE_OK || rc == SQLITE_ABORT);
    CHECK(sqlite3_close(reader) == SQLITE_OK);
    sqlite3 *fresh = open_db(path, 0);
    read_rows(fresh);
    CHECK(sqlite3_close(fresh) == SQLITE_OK);
    puts("verified");
}

static sqlite3_uddl_request_v2 control(sqlite3 *db, int operation, const unsigned char *id) {
    sqlite3_uddl_request_v2 q = {0};
    q.base.nByte = sizeof(q);
    q.base.iVersion = 2;
    q.base.eOperation = operation;
    if (id) memcpy(q.base.requestId, id, 16);
    int rc = sqlite3_file_control(db, "main", SQLITE_FCNTL_UDDL_REQUEST, &q);
    fprintf(stderr, "control %d rc %d native %d service %d next %d flags %u AC %d local %d known %u stored %u\n",
            operation, rc, q.base.rcNative, q.base.rcService, q.base.eNext, q.base.flags,
            q.autoCommit, q.localState, q.diagnosticKnown, q.diagnosticStored);
    CHECK(rc == SQLITE_OK && q.handleUsable && q.autoCommit == sqlite3_get_autocommit(db));
    if (id) CHECK(!memcmp(q.base.requestId, id, 16));
    return q;
}

/* The controller confirms signed projection after each checkpoint. Keep
 * the same handle across all three publications and the final typed read. */
#ifdef __linux__
static long long monotonic_ns(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) return -1;
    return (long long)t.tv_sec * 1000000000LL + t.tv_nsec;
}
#endif

static void continued_publication(sqlite3 *db, const char *path) {
    static const unsigned char empty[16] = {0};
    expect("seed\n");
    sql(db, "BEGIN");
    sql(db, "CREATE TABLE samples(i INTEGER,t TEXT,v BLOB)");
    sql(db, "COMMIT");
    sqlite3_uddl_request_v2 schema = control(db, SQLITE_UDDL_REQUEST_SNAPSHOT, NULL);
    CHECK(schema.autoCommit && (schema.base.flags & SQLITE_UDDL_PUBLICATION_COMPLETE));
    CHECK(memcmp(schema.base.requestId, empty, 16));
    puts("schema");
#ifdef __linux__
    char command[32];
    CHECK(fgets(command, sizeof command, stdin));
    int timed = strcmp(command, "timed-insert\n") == 0;
    long long begin = -1, commit = -1, returned = -1;
    if (timed) {
        begin = monotonic_ns();
        inserts(db);
        commit = monotonic_ns();
        sql(db, "COMMIT");
        returned = monotonic_ns();
        CHECK(sqlite3_get_autocommit(db));
    } else {
        CHECK(strcmp(command, "insert\n") == 0);
        populate(db);
    }
#else
    expect("insert\n");
    populate(db);
#endif
    sqlite3_uddl_request_v2 rows = control(db, SQLITE_UDDL_REQUEST_SNAPSHOT, NULL);
    CHECK(rows.autoCommit && (rows.base.flags & SQLITE_UDDL_PUBLICATION_COMPLETE));
    CHECK(memcmp(rows.base.requestId, empty, 16));
    CHECK(memcmp(schema.base.requestId, rows.base.requestId, 16));
    puts("inserted");
#ifdef __linux__
    if (timed) {
        printf("commit-timing ");
        for (int i = 0; i < 16; ++i) printf("%02x", (unsigned)rows.base.requestId[i]);
        printf(" %lld %lld %lld\n", begin, commit, returned);
    }
#endif
    expect("read\n");
    read_rows(db);
    sqlite3_uddl_request_v2 prior = control(db, SQLITE_UDDL_REQUEST_SNAPSHOT, rows.base.requestId);
    CHECK((prior.base.flags & SQLITE_UDDL_PUBLICATION_COMPLETE) && prior.diagnosticStored == 1);
    inserts(db);
    sql(db, "ROLLBACK");
    CHECK(sqlite3_get_autocommit(db));
    control(db, SQLITE_UDDL_REQUEST_SNAPSHOT, rows.base.requestId);
    read_rows(db);
    sqlite3 *fresh = open_db(path, 0);
    read_rows(fresh);
    CHECK(sqlite3_close(fresh) == SQLITE_OK);
    puts("verified");

    expect("update\n");
    CHECK(sqlite3_get_autocommit(db));
    sql(db, "UPDATE samples SET t='amber' WHERE i=1");
    sqlite3_uddl_request_v2 update = control(db, SQLITE_UDDL_REQUEST_SNAPSHOT, NULL);
    CHECK(update.autoCommit && (update.base.flags & SQLITE_UDDL_PUBLICATION_COMPLETE));
    CHECK(memcmp(update.base.requestId, empty, 16));
    CHECK(memcmp(update.base.requestId, schema.base.requestId, 16));
    CHECK(memcmp(update.base.requestId, rows.base.requestId, 16));
    puts("updated");
    expect("final\n");
    read_expected(db, 1, "amber");
    fresh = open_db(path, 0);
    read_expected(fresh, 1, "amber");
    CHECK(sqlite3_close(fresh) == SQLITE_OK);
}

static void uncertain(sqlite3 *db, const unsigned char *id) {
    sqlite3_uddl_request_v2 q = control(db, SQLITE_UDDL_REQUEST_SNAPSHOT, id);
    CHECK(!q.autoCommit && q.localState == 1 && q.base.eNext == SQLITE_UDDL_NEXT_LOOKUP);
    CHECK(q.base.flags == (SQLITE_UDDL_NATIVE_RESULT_KNOWN | SQLITE_UDDL_POSSIBLE_SUBMISSION));
    CHECK(q.base.rcNative == SQLITE_OK || q.base.rcNative == SQLITE_DONE);
    CHECK(q.base.rcService == SQLITE_ERROR && !strcmp(q.base.diagnostic, "SERVICE_RESPONSE_UNAVAILABLE"));
}

static void custody(const char *path, sqlite3 *peer) {
    expect("schema\n");
    sqlite3 *setup = open_db(path, 0);
    sql(setup, "BEGIN");
    sql(setup, "CREATE TABLE samples(i INTEGER,t TEXT,v BLOB)");
    sql(setup, "COMMIT");
    CHECK(sqlite3_get_autocommit(setup));
    CHECK(sqlite3_close(setup) == SQLITE_OK);
    puts("schema");
    expect("write\n");
    sqlite3 *writer = open_db(path, 0);
    sqlite3_stmt *old = prepare(peer);
    inserts(writer);
    sqlite3_stmt *commit = NULL;
    CHECK(sqlite3_prepare_v2(writer, "COMMIT", -1, &commit, NULL) == SQLITE_OK);
    int rc = sqlite3_step(commit);
    CHECK(rc == SQLITE_ERROR && sqlite3_extended_errcode(writer) == rc);
    sqlite3_uddl_request_v2 q = control(writer, SQLITE_UDDL_REQUEST_SNAPSHOT, NULL);
    unsigned char id[16];
    memcpy(id, q.base.requestId, sizeof(id));
    uncertain(writer, id);
    CHECK(sqlite3_reset(commit) == rc && sqlite3_finalize(commit) == SQLITE_OK);
    uncertain(writer, id);
    printf("lost ");
    for (int i = 0; i < 16; ++i) printf("%02x", (unsigned)id[i]);
    puts("");
    expect("retire\n");
    sqlite3_stmt *probe = NULL;
    /* A live frozen request takes precedence over the generation diagnostic. */
    rc = sqlite3_prepare_v2(writer, "SELECT i FROM samples", -1, &probe, NULL);
    result(writer, rc, SQLITE_BUSY, "resolve the original frozen request");
    CHECK(!probe);
    uncertain(writer, id);
    CHECK(sqlite3_close(writer) == SQLITE_OK);
    rc = sqlite3_prepare_v2(peer, "SELECT i FROM samples", -1, &probe, NULL);
    result(peer, rc, SQLITE_ABORT, "REPLAY_CONNECTION_RETIRED");
    CHECK(!probe && sqlite3_get_autocommit(peer));
    puts("retired");
    expect("replaced\n");
    rc = sqlite3_step(old);
    result(peer, rc, SQLITE_ABORT, "REPLAY_CONNECTION_RETIRED");
    rc = sqlite3_finalize(old);
    CHECK(rc == SQLITE_OK || rc == SQLITE_ABORT);
    CHECK(sqlite3_close(peer) == SQLITE_OK);
    puts("replaced");
    expect("verify\n");
    sqlite3 *fresh = open_db(path, 0);
    read_rows(fresh);
    CHECK(sqlite3_get_autocommit(fresh));
    q = control(fresh, SQLITE_UDDL_REQUEST_LOOKUP, id);
    CHECK(q.autoCommit && q.base.eNext == SQLITE_UDDL_NEXT_NONE);
    CHECK(q.base.flags == (SQLITE_UDDL_NATIVE_RESULT_KNOWN | SQLITE_UDDL_POSSIBLE_SUBMISSION |
          SQLITE_UDDL_PREPARATION_CONFIRMED | SQLITE_UDDL_ACCEPTANCE_CONFIRMED |
          SQLITE_UDDL_PUBLICATION_COMPLETE | SQLITE_UDDL_FRESH_OBSERVATION));
    CHECK(q.base.rcNative == SQLITE_OK || q.base.rcNative == SQLITE_DONE);
    sqlite3_uddl_request_v2 diagnostics = control(fresh, SQLITE_UDDL_REQUEST_DIAGNOSTICS, id);
    CHECK((diagnostics.diagnosticKnown & 1u) && (diagnostics.diagnosticStored & 1u));
    CHECK(diagnostics.rcOriginal == q.base.rcNative && diagnostics.rcDiagnostics == SQLITE_OK);
    CHECK(sqlite3_close(fresh) == SQLITE_OK);
    puts("verified");
}

int main(int argc, char **argv) {
    CHECK(argc == 3);
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (strcmp(argv[2], "unsafe") == 0) {
        CHECK(!open_mode(argv[1], 0, 0, 1));
        puts("refused");
        expect("retry\n");
        CHECK(!open_mode(argv[1], 0, 0, 1));
        puts("refused");
        expect("close\n");
        CHECK(sqlite3_shutdown() == SQLITE_OK);
        puts("closed");
        return 0;
    }
    if (strcmp(argv[2], "failed-replay") == 0) {
        /* Keep the application projector alive while the held manual request
         * finishes. Never retry OPEN or ask it to create a database. */
        CHECK(open_mode(argv[1], 1, 0, 1) == NULL);
        puts("blocked");
        expect("close\n");
        CHECK(sqlite3_shutdown() == SQLITE_OK);
        return 0;
    }
    int custody_cut = !strcmp(argv[2], "custody-possible") || !strcmp(argv[2], "custody-prepared")
                      || !strcmp(argv[2], "custody-partial");
    int interrupt = strcmp(argv[2], "replay-interrupted") == 0;
    int wal_cut = strcmp(argv[2], "wal-before") == 0 || strcmp(argv[2], "wal-after") == 0;
    int recover = strcmp(argv[2], "recover") == 0;
    int missing = strcmp(argv[2], "missing") == 0;
    int catchup = strcmp(argv[2], "catchup") == 0;
    int late = strcmp(argv[2], "late") == 0;
    int history = missing || catchup || late;
    int create = !recover && !history;
    sqlite3 *db = open_mode(argv[1], 1, create, interrupt || custody_cut || wal_cut || recover || history);
    if (!db) {
        puts("reconstruct");
        expect("ready\n");
        db = open_mode(argv[1], 0, create, 0);
    }
    /* No successful empty placeholder or stale generation on reconstruction.
     * For ordinary suffix catch-up, wait for the verified checkpoint first. */
    if (missing) read_expected(db, -1, "old");
    if (late) read_rows(db);
    puts("opened");
    if (history) {
        expect("verify\n");
        if (catchup) read_expected(db, 0, "red");
        CHECK(sqlite3_close(db) == SQLITE_OK);
        puts("verified");
    } else if (recover) {
        expect("verify\n");
        read_rows(db);
        CHECK(sqlite3_close(db) == SQLITE_OK);
        puts("verified");
    } else if (custody_cut) {
        custody(argv[1], db);
    } else if (wal_cut) {
        expect("seed\n");
        seed(argv[1]);
        expect("abandon\n");
        CHECK(sqlite3_close(db) == SQLITE_OK);
        puts("abandoned");
    } else if (strcmp(argv[2], "publication") == 0) {
        continued_publication(db, argv[1]);
        CHECK(sqlite3_close(db) == SQLITE_OK);
        puts("parity");
    } else if (interrupt || strcmp(argv[2], "replay") == 0) {
        expect("seed\n");
        seed(argv[1]);
        replay(argv[1], db, interrupt);
    } else {
        expect("close\n");
        CHECK(sqlite3_close(db) == SQLITE_OK);
    }
    CHECK(sqlite3_shutdown() == SQLITE_OK);
    return 0;
}
