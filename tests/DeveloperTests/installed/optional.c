/* Additional entry point for two independent targets in one application. */
#include <sqlite3.h>
#define UDDL_TEST_PAIR_DIAGNOSTIC
static void pair_prepare_failure(sqlite3 *db, int rc);
#define main original_main
#include "client.c"
#undef main
#include <pthread.h>

static sqlite3 *dbs[2];
static pthread_barrier_t barrier;

/* Only the final subscriber verify_pair on the controlling thread sets a phase. */
static _Thread_local enum { PAIR_NONE, PAIR_REPLAY, PAIR_RESTART } pair_phase;
static _Thread_local int typed_pass;

static const char *pair_reason(const char *message) {
    static const struct { const char *message, *reason; } known[] = {
        {"UDDL: REPLAY_CONNECTION_RETIRED", "REPLAY_CONNECTION_RETIRED"},
        {"UDDL: REPLAY_TRANSACTION_INVALIDATED", "REPLAY_TRANSACTION_INVALIDATED"},
        {"UDDL: REPLAY_IN_PROGRESS", "REPLAY_IN_PROGRESS"},
        {"UDDL: PROJECTION_LEASE_UNRESOLVED", "PROJECTION_LEASE_UNRESOLVED"},
        {"UDDL: PROJECTION_CHECKPOINT_CHANGED: finalize statements and prepare again", "CHECKPOINT_CHANGED"},
        {"UDDL: PROJECTION_REFRESH_FAILED: close and reopen", "REFRESH_FAILED"},
        {"UDDL: resolve the original frozen request before new evaluation", "REQUEST_PENDING"},
        {"UDDL: EVENT_LOG_PERSISTENCE_FAILED", "EVENT_LOG_PERSISTENCE_FAILED"},
        {"database is locked", "BUSY"},
        {"database table is locked", "LOCKED"}
    };
    const char *reason = "OTHER";
    for (size_t i = 0; message && i < sizeof known / sizeof known[0]; ++i)
        if (strcmp(message, known[i].message) == 0) reason = known[i].reason;
    return reason;
}

static void pair_prepare_failure(sqlite3 *db, int rc) {
    if (pair_phase == PAIR_NONE) return;
    int extended = sqlite3_extended_errcode(db);
    const char *message = sqlite3_errmsg(db);
    const char *reason = pair_reason(message);
    int north = db == dbs[0], south = db == dbs[1];
    fprintf(stderr, "PAIR_PREPARE target=%s handle=%s phase=%s pass=%s rc=%d primary=%d extended=%d reason=%s\n",
            north ? "North" : south ? "South" : "unknown",
            !(north || south) ? "unknown" : pair_phase == PAIR_RESTART ? "restart-fresh" :
                north ? "replay-fresh" : "retained-reader",
            pair_phase == PAIR_RESTART ? "restart" : "replay", typed_pass ? "typed" : "cursor",
            rc, rc & 0xff, extended, reason);
}

static void *write_group(void *arg) {
    sqlite3 *db = arg;
    base_value = db == dbs[0] ? 0 : 100;
    int rc = pthread_barrier_wait(&barrier);
    CHECK(rc == 0 || rc == PTHREAD_BARRIER_SERIAL_THREAD);
    populate(db);
    return NULL;
}

static void south_failure(sqlite3 *db, int ordinal, int rc, int extended, const char *kind) {
    const char *handle = pair_phase == PAIR_RESTART ? "restart-fresh" :
                         db == dbs[1] ? "retained-reader" : "advance-fresh";
    const char *reason = rc == SQLITE_DONE || rc == SQLITE_ROW ? "NONE" :
                         pair_reason(sqlite3_errmsg(db));
    fprintf(stderr, "SOUTH_SIX handle=%s ordinal=%d kind=%s rc=%d primary=%d extended=%d reason=%s\n",
            handle, ordinal, kind, rc, rc & 0xff, extended, reason);
}

static void south_six(sqlite3 *db) {
    sqlite3_stmt *s = prepare(db);
    for (int i = 0; i < 6; ++i) {
        int j = i % 3;
        int rc = sqlite3_step(s);
        int extended = sqlite3_extended_errcode(db);
        if (rc != SQLITE_ROW)
            south_failure(db, i+1, rc, extended, rc == SQLITE_DONE ? "EARLY_DONE" : "ROW_STEP");
        CHECK(rc == SQLITE_ROW);
        /* Preserve the step codes before any column access. Stop at the first mismatch. */
        const char *kind = NULL;
        if (sqlite3_column_type(s, 0) != SQLITE_INTEGER) kind = "INTEGER_TYPE";
        else if (sqlite3_column_int64(s, 0) != i + 101) kind = "INTEGER_VALUE";
        else if (sqlite3_column_type(s, 1) != SQLITE_TEXT) kind = "TEXT_TYPE";
        else if (sqlite3_column_bytes(s, 1) != (int)strlen(labels[j])) kind = "TEXT_SIZE";
        else if (memcmp(sqlite3_column_text(s, 1), labels[j], strlen(labels[j]))) kind = "TEXT_VALUE";
        else if (sqlite3_column_type(s, 2) != SQLITE_BLOB) kind = "BLOB_TYPE";
        else if (sqlite3_column_bytes(s, 2) != 3) kind = "BLOB_SIZE";
        else if (memcmp(sqlite3_column_blob(s, 2), values[j], 3)) kind = "BLOB_VALUE";
        if (kind) south_failure(db, i+1, rc, extended, kind);
        CHECK(kind == NULL);
    }
    int rc = sqlite3_step(s);
    if (rc != SQLITE_DONE)
        south_failure(db, 7, rc, sqlite3_extended_errcode(db), rc == SQLITE_ROW ? "EXTRA_ROW" : "DONE_STEP");
    CHECK(rc == SQLITE_DONE);
    rc = sqlite3_finalize(s);
    if (rc != SQLITE_OK)
        south_failure(db, 7, rc, sqlite3_extended_errcode(db), "FINALIZE");
    CHECK(rc == SQLITE_OK);
}

static void verify_pair(int advanced) {
    typed_pass = 0;
    /* Both statements hold a real cursor at the same time. */
    sqlite3_stmt *held[2];
    for (int i=0; i<2; ++i) {
        held[i] = prepare(dbs[i]);
        CHECK(sqlite3_step(held[i]) == SQLITE_ROW);
        CHECK(sqlite3_column_type(held[i],0) == SQLITE_INTEGER);
        CHECK(sqlite3_column_int64(held[i],0) == 100*i + 1);
    }
    for (int i=0; i<2; ++i) CHECK(sqlite3_finalize(held[i]) == SQLITE_OK);
    typed_pass = 1;
    for (int i=0; i<2; ++i) {
        base_value = 100 * i;
        if (i == 1 && advanced) south_six(dbs[i]);
        else read_rows(dbs[i]);
    }
}

int main(int argc, char **argv) {
    int shared = argc == 3 && (!strcmp(argv[2],"seed") || !strcmp(argv[2],"reopen"));
    CHECK(shared || argc == 4);
    setvbuf(stdout, NULL, _IOLBF, 0);
    for (int i=0; i<(shared ? 1 : 2); ++i) {
        expect("open\n");
        int first = sqlite3_open_v2(argv[i+1], &dbs[i], SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL);
        if (first != SQLITE_OK) {
            if (first == SQLITE_CANTOPEN) {
                result(dbs[i], first, SQLITE_CANTOPEN, "PROJECTOR_UNAVAILABLE");
                const char *message = sqlite3_errmsg(dbs[i]);
                CHECK(strstr(message, "Close the failed handle"));
                CHECK(strstr(message, "open a fresh connection"));
                CHECK(strstr(message, "projection is ready"));
            } else
                result(dbs[i], first, SQLITE_BUSY, "REPLAY_IN_PROGRESS");
            CHECK(sqlite3_close(dbs[i]) == SQLITE_OK);
            puts("reconstruct");
            expect("ready\n");
            dbs[i] = open_db(argv[i+1], 0);
        }
        puts("opened");
    }
    if (shared) {
        if (!strcmp(argv[2],"seed")) {
            expect("seed\n");
            seed(argv[1]);
        }
        expect("read\n");
        sqlite3 *reader = NULL;
        int rc = sqlite3_open_v2(argv[1], &reader, SQLITE_OPEN_READONLY, NULL);
        result(reader, rc, SQLITE_OK, NULL);
        CHECK(sqlite3_db_readonly(reader, "main") == 1);
        read_rows(reader);
        CHECK(sqlite3_close(reader) == SQLITE_OK);
        puts("verified");
        expect("close\n");
        CHECK(sqlite3_close(dbs[0]) == SQLITE_OK);
        CHECK(sqlite3_shutdown() == SQLITE_OK);
        return 0;
    }
    int subscribers = !strcmp(argv[3],"subscribe") || !strcmp(argv[3],"retained");
    if (!strcmp(argv[3], "seed") || !strcmp(argv[3], "subscribe")) {
        expect("schema\n");
        for (int i=0; i<2; ++i) {
            sql(dbs[i], "BEGIN");
            sql(dbs[i], "CREATE TABLE samples(i INTEGER,t TEXT,v BLOB)");
            sql(dbs[i], "COMMIT");
            CHECK(sqlite3_close(dbs[i]) == SQLITE_OK);
        }
        puts("schema");
        expect("insert\n");
        pthread_t workers[2];
        CHECK(pthread_barrier_init(&barrier, NULL, 2) == 0);
        for (int i=0; i<2; ++i) dbs[i] = open_db(argv[i+1],0);
        for (int i=0; i<2; ++i) CHECK(pthread_create(&workers[i],NULL,write_group,dbs[i]) == 0);
        for (int i=0; i<2; ++i) CHECK(pthread_join(workers[i],NULL) == 0);
        CHECK(pthread_barrier_destroy(&barrier) == 0);
        for (int i=0; i<2; ++i) CHECK(sqlite3_close(dbs[i]) == SQLITE_OK);
        puts("inserted");
        expect("pin\n");
        for (int i=0; i<2; ++i) dbs[i] = open_db(argv[i+1],0);
        verify_pair(0);
        sqlite3_stmt *old = prepare(dbs[0]);
        sqlite3 *pin = NULL;
        int rc = sqlite3_open_v2(argv[1],&pin,SQLITE_OPEN_READONLY,NULL);
        result(pin,rc,SQLITE_OK,NULL);
        CHECK(sqlite3_db_readonly(pin,"main")==1);
        base_value = 0;
        read_rows(pin);
        puts("pinned");
        expect("blocked\n");
        sqlite3_stmt *rejected = NULL;
        rc = sqlite3_prepare_v2(dbs[0], "SELECT i FROM samples", -1, &rejected, NULL);
        result(dbs[0],rc,SQLITE_ABORT,"REPLAY_CONNECTION_RETIRED");
        CHECK(!rejected && !open_db(argv[1],1));
        base_value = 100;
        read_rows(dbs[1]);
        sqlite3 *fresh = open_db(argv[2],0);
        read_rows(fresh);
        CHECK(sqlite3_close(fresh) == SQLITE_OK);
        puts("isolated");
        if (subscribers) {
            expect("advance\n");
            base_value = 103;
            /* Keep the pinned South handle out of the frozen write request. */
            sqlite3 *writer = open_db(argv[2],0);
            CHECK(writer != dbs[1]);
            populate(writer);
            CHECK(sqlite3_close(writer) == SQLITE_OK);
            puts("committed");
            expect("six\n");
            fresh = open_db(argv[2],0);
            south_six(fresh);
            CHECK(sqlite3_close(fresh) == SQLITE_OK);
            CHECK(!open_db(argv[1],1));
            puts("advanced");
        }
        expect("release\n");
        CHECK(sqlite3_close(pin) == SQLITE_OK);
        puts("released");
        expect("reopened\n");
        rc = sqlite3_step(old);
        result(dbs[0],rc,SQLITE_ABORT,"REPLAY_CONNECTION_RETIRED");
        rc = sqlite3_finalize(old);
        CHECK(rc == SQLITE_ABORT || rc == SQLITE_OK);
        CHECK(sqlite3_close(dbs[0]) == SQLITE_OK);
        dbs[0] = open_db(argv[1],0);
    } else {
        CHECK(subscribers || !strcmp(argv[3],"reopen"));
        expect("read\n");
    }
    if (subscribers) pair_phase = !strcmp(argv[3], "retained") ? PAIR_RESTART : PAIR_REPLAY;
    verify_pair(subscribers);
    pair_phase = PAIR_NONE;
    puts("verified");
    expect("close\n");
    for (int i=0; i<2; ++i) CHECK(sqlite3_close(dbs[i]) == SQLITE_OK);
    CHECK(sqlite3_shutdown() == SQLITE_OK);
    return 0;
}
