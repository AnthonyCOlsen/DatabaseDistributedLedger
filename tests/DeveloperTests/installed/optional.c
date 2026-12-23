/* Additional entry point for two independent targets in one application. */
#define main original_main
#include "client.c"
#undef main
#include <pthread.h>

static sqlite3 *dbs[2];
static pthread_barrier_t barrier;

static void *write_group(void *arg) {
    sqlite3 *db = arg;
    base_value = db == dbs[0] ? 0 : 100;
    int rc = pthread_barrier_wait(&barrier);
    CHECK(rc == 0 || rc == PTHREAD_BARRIER_SERIAL_THREAD);
    populate(db);
    return NULL;
}

static void verify_pair(void) {
    /* Both statements hold a real cursor at the same time. */
    sqlite3_stmt *held[2];
    for (int i=0; i<2; ++i) {
        held[i] = prepare(dbs[i]);
        CHECK(sqlite3_step(held[i]) == SQLITE_ROW);
        CHECK(sqlite3_column_type(held[i],0) == SQLITE_INTEGER);
        CHECK(sqlite3_column_int64(held[i],0) == 100*i + 1);
    }
    for (int i=0; i<2; ++i) CHECK(sqlite3_finalize(held[i]) == SQLITE_OK);
    for (int i=0; i<2; ++i) {
        base_value = 100 * i;
        read_rows(dbs[i]);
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
    if (strcmp(argv[3], "seed") == 0) {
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
        verify_pair();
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
        CHECK(strcmp(argv[3],"reopen") == 0);
        expect("read\n");
    }
    verify_pair();
    puts("verified");
    expect("close\n");
    for (int i=0; i<2; ++i) CHECK(sqlite3_close(dbs[i]) == SQLITE_OK);
    CHECK(sqlite3_shutdown() == SQLITE_OK);
    return 0;
}
