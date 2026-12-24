/* Opt-in installed publication extension. Keep the original application
 * connected throughout, including every independent fresh read. */
#define main original_main
#include "client.c"
#undef main

static void fresh_rows(const char *path, int count) {
    sqlite3 *db = open_db(path, 0);
    sqlite3_stmt *s = prepare(db);
    for (int i = 0; i < count; ++i) {
        int j = i % 3;
        CHECK(sqlite3_step(s) == SQLITE_ROW);
        CHECK(sqlite3_column_type(s, 0) == SQLITE_INTEGER && sqlite3_column_int64(s, 0) == i + 1);
        CHECK(sqlite3_column_type(s, 1) == SQLITE_TEXT &&
              sqlite3_column_bytes(s, 1) == (int)strlen(labels[j]) &&
              !memcmp(sqlite3_column_text(s, 1), labels[j], strlen(labels[j])));
        CHECK(sqlite3_column_type(s, 2) == SQLITE_BLOB && sqlite3_column_bytes(s, 2) == 3 &&
              !memcmp(sqlite3_column_blob(s, 2), values[j], 3));
    }
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
    puts("verified");
}

static void insert_one(sqlite3 *db, int n, int j) {
    sqlite3_stmt *s = NULL;
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO samples(i,t,v) VALUES(?,?,?)", -1, &s, NULL) == SQLITE_OK);
    CHECK(sqlite3_bind_int(s, 1, n) == SQLITE_OK);
    CHECK(sqlite3_bind_text(s, 2, labels[j], -1, SQLITE_STATIC) == SQLITE_OK);
    CHECK(sqlite3_bind_blob(s, 3, values[j], 3, SQLITE_STATIC) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
}

int main(int argc, char **argv) {
    CHECK(argc == 3 && !strcmp(argv[2], "publication"));
    const char *path = argv[1];
    setvbuf(stdout, NULL, _IOLBF, 0);
    sqlite3 *owner = open_db(path, 1);
    if (!owner) {
        puts("reconstruct");
        expect("ready\n");
        owner = open_db(path, 0);
    }
    puts("opened");
    expect("seed\n");
    seed(path);
    expect("read\n");
    fresh_rows(path, 3);
    expect("rollback\n");
    sqlite3 *db = open_db(path, 0);
    sql(db, "BEGIN");
    insert_one(db, 99, 0);
    sql(db, "ROLLBACK");
    CHECK(sqlite3_get_autocommit(db));
    CHECK(sqlite3_close(db) == SQLITE_OK);
    fresh_rows(path, 3);
    for (int prior = 3; prior <= 6; prior += 3) {
        expect("stage\n");
        db = open_db(path, 0);
        sql(db, "BEGIN");
        sql(db, "SAVEPOINT staged");
        if (prior == 3) {
            insert_one(db, 98, 1);
            sql(db, "ROLLBACK TO staged");
        }
        insert_one(db, prior + 1, 0);
        sql(db, "RELEASE staged");
        CHECK(!sqlite3_get_autocommit(db));
        insert_one(db, prior + 2, 1);
        insert_one(db, prior + 3, 2);
        puts("staged");
        expect("commit\n");
        sql(db, "COMMIT");
        CHECK(sqlite3_get_autocommit(db));
        CHECK(sqlite3_close(db) == SQLITE_OK);
        puts("committed");
        expect("pending\n");
        fresh_rows(path, prior);
        expect("visible\n");
        fresh_rows(path, prior + 3);
    }
    expect("increased\n");
    fresh_rows(path, 9);
    /* The final status observation still needs the connected application. */
    expect("close\n");
    CHECK(sqlite3_close(owner) == SQLITE_OK);
    CHECK(sqlite3_shutdown() == SQLITE_OK);
    puts("closed");
    return 0;
}
