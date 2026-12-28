/* Native side of the installed Linux test. One process keeps the application
 * context alive even when the initial OPEN needs reconstruction. */
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static void populate(sqlite3 *db) {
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
    sql(db, "COMMIT");
    CHECK(sqlite3_get_autocommit(db));
}

static sqlite3_stmt *prepare(sqlite3 *db) {
    sqlite3_stmt *query = NULL;
    CHECK(sqlite3_prepare_v2(db, "SELECT i,t,v FROM samples ORDER BY i",
                             -1, &query, NULL) == SQLITE_OK);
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

static void replay(const char *path, sqlite3 *reader, int interrupt) {
    expect("read\n");
    read_rows(reader);
    sqlite3_stmt *old = prepare(reader); /* Deliberately never stepped before replay. */
    puts("prepared");
    /* Observe retirement on this connection so the WAL subscription can
     * drain. Keep the original statement unstepped through replacement. */
    expect("retire\n");
    sqlite3_stmt *rejected = NULL;
    int refused = sqlite3_prepare_v2(reader, "SELECT i FROM samples", -1, &rejected, NULL);
    result(reader, refused, SQLITE_ABORT, "REPLAY_CONNECTION_RETIRED");
    CHECK(rejected == NULL);
    puts("retired");
    expect("probe\n");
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

int main(int argc, char **argv) {
    CHECK(argc == 3);
    setvbuf(stdout, NULL, _IOLBF, 0);
    int interrupt = strcmp(argv[2], "replay-interrupted") == 0;
    int recover = strcmp(argv[2], "recover") == 0;
    int missing = strcmp(argv[2], "missing") == 0;
    int catchup = strcmp(argv[2], "catchup") == 0;
    int late = strcmp(argv[2], "late") == 0;
    int history = missing || catchup || late;
    int create = !recover && !history;
    sqlite3 *db = open_mode(argv[1], 1, create, interrupt || recover || history);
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
    } else if (interrupt || strcmp(argv[2], "replay") == 0 || strcmp(argv[2], "publication") == 0) {
        expect("seed\n");
        seed(argv[1]);
        if (interrupt || strcmp(argv[2], "replay") == 0) {
            replay(argv[1], db, interrupt);
        } else {
            expect("read\n");
            sqlite3 *fresh = open_db(argv[1], 0);
            read_rows(fresh);
            CHECK(sqlite3_close(fresh) == SQLITE_OK);
            CHECK(sqlite3_close(db) == SQLITE_OK);
            puts("verified");
        }
    } else {
        expect("close\n");
        CHECK(sqlite3_close(db) == SQLITE_OK);
    }
    CHECK(sqlite3_shutdown() == SQLITE_OK);
    return 0;
}
