// Compile only as a standalone synthetic control. No SQLite library or database.
#include <stdio.h>
#include "../query_policy.inc"
#define CHECK(expr) do { if (!(expr)) return __LINE__; } while (0)

int main(void) {
    QueryState active = { .remaining = 2 };
    const char *msg = "UDDL: SQL functions are unsupported";
    CHECK(query_failure(SQLITE_AUTH, SQLITE_AUTH, msg, &active) == 2);
    CHECK(query_failure(SQLITE_AUTH, SQLITE_AUTH, NULL, &active) == 4);
    CHECK(query_failure(SQLITE_AUTH, SQLITE_AUTH, "access denied", &active) == 4);
    CHECK(query_failure(SQLITE_AUTH, SQLITE_AUTH, "UDDL: SQL functions", &active) == 4);
    CHECK(query_failure(SQLITE_AUTH, SQLITE_AUTH, "UDDL: SQL functions are unsupported!", &active) == 4);
    CHECK(query_failure(SQLITE_AUTH, SQLITE_AUTH | (1 << 8), msg, &active) == 4);
    CHECK(query_failure(SQLITE_ERROR, SQLITE_ERROR, msg, &active) == 7);
    CHECK(!progress(&active));
    CHECK(native_failure(SQLITE_INTERRUPT, &active) == 5);
    CHECK(native_failure(SQLITE_INTERRUPT | (1 << 8), &active) == 5);
    CHECK(native_failure(SQLITE_BUSY_SNAPSHOT, &active) == 6);
    CHECK(native_failure(SQLITE_BUSY, &active) == 6);
    CHECK(native_failure(SQLITE_LOCKED, &active) == 6);
    CHECK(native_failure(SQLITE_AUTH, &active) == 4);
    CHECK(native_failure(SQLITE_CANTOPEN, &active) == 4);
    CHECK(native_failure(SQLITE_ERROR, &active) == 7);
    CHECK(native_failure(SQLITE_TOOBIG, &active) == 3);
    CHECK(progress(&active));
    CHECK(native_failure(SQLITE_INTERRUPT, &active) == 3);

    QueryState denied = { .remaining = 2000 };
    CHECK(authorize(&denied, SQLITE_SELECT, NULL, NULL, NULL, NULL) == SQLITE_OK);
    CHECK(!denied.refused);
    CHECK(authorize(&denied, SQLITE_FUNCTION, NULL, "engine_defined", NULL, NULL) == SQLITE_OK);
    CHECK(authorize(&denied, SQLITE_READ, "samples", "i", "main", NULL) == SQLITE_OK);
    CHECK(!denied.refused);
    CHECK(authorize(&denied, SQLITE_FUNCTION, NULL, NULL, NULL, NULL) == SQLITE_DENY);
    CHECK(authorize(&denied, SQLITE_FUNCTION, NULL, "f", NULL, "view") == SQLITE_DENY);
    CHECK(authorize(&denied, SQLITE_READ, "SQLite_schema", "x", "main", NULL) == SQLITE_DENY);
    CHECK(authorize(&denied, SQLITE_READ, "samples", "x", "other", NULL) == SQLITE_DENY);
    CHECK(authorize(&denied, SQLITE_UPDATE, "samples", "x", "main", NULL) == SQLITE_DENY);
    CHECK(authorize(&denied, SQLITE_ATTACH, NULL, NULL, NULL, NULL) == SQLITE_DENY);
    CHECK(authorize(&denied, SQLITE_PRAGMA, NULL, NULL, NULL, NULL) == SQLITE_DENY);
    CHECK(native_failure(SQLITE_ERROR, &denied) == 2);
    CHECK(native_failure(SQLITE_AUTH, &denied) == 2);
    puts("PASS native diagnostic controls");
    return 0;
}
