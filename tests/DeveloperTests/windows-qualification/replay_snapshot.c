/* Separate test-only client. The ordinary installed snapshot build stays intact. */
#if !defined(UDDL_REPLAY_TEST) || !defined(UDDL_WIN_REGISTERED_WAL)
#error Build only with the registered Windows replay test package
#endif
#define wmain snapshot_driver_main
#include "snapshot.c"
#undef wmain

int wmain(int argc, wchar_t **argv) {
    CHECK(argc == 4);
    int recovery = !wcscmp(argv[2], L"recover");
    int control = !wcscmp(argv[2], L"control");
    CHECK(recovery || control || !wcscmp(argv[2], L"hold"));
    wchar_t module[32768];
    HMODULE loaded = GetModuleHandleW(L"sqlite3.dll");
    CHECK(loaded != NULL);
    DWORD n = GetModuleFileNameW(loaded, module, 32768);
    CHECK(n && n < 32768 && !_wcsicmp(module, argv[3]));
    char path[32768];
    CHECK(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, argv[1], -1,
                              path, (int)sizeof path, NULL, NULL) > 0);
    setvbuf(stdout, NULL, _IONBF, 0);

    /* No CREATE, including on restart. Keep the authenticated application
       context alive while the supervisor checks the original request. */
    sqlite3 *db = NULL;
    int rc = first_open(path, &db, SQLITE_OPEN_READWRITE);
    if ((!control && rc == SQLITE_BUSY) || (!recovery && rc == SQLITE_CANTOPEN)) {
        if (rc == SQLITE_BUSY) {
            result(db, rc, SQLITE_BUSY, "REPLAY_IN_PROGRESS");
        } else {
            /* The initial hold and separate control reader may await projector readiness.
               Keep the application worker and the original OPEN clock alive. */
            result(db, rc, SQLITE_CANTOPEN, "PROJECTOR_UNAVAILABLE");
            CHECK(strcmp(sqlite3_errmsg(db), "UDDL: PROJECTOR_UNAVAILABLE. Close the failed handle and "
                         "open a fresh connection when the projection is ready.") == 0);
        }
        CHECK(sqlite3_close(db) == SQLITE_OK);
        puts("reconstruct");
        expect("ready\n");
        db = open_mode(path, 0, 0, 0);
    } else {
        result(db, rc, SQLITE_OK, NULL);
    }
    puts("opened");
    expect("verify\n");
    finish(prepare(db), 0, 6);
    if (!recovery && !control) {
        sqlite3_stmt *old = prepare(db);
        puts("prepared");
        expect("retire\n");
        sqlite3_stmt *refused = NULL;
        rc = sqlite3_prepare_v2(db, "SELECT i FROM samples", -1, &refused, NULL);
        result(db, rc, SQLITE_ABORT, "REPLAY_CONNECTION_RETIRED");
        CHECK(!refused);
        puts("retired");
        expect("probe\n");
        sqlite3 *probe = NULL;
        rc = sqlite3_open_v2(path, &probe, SQLITE_OPEN_READWRITE, NULL);
        result(probe, rc, SQLITE_BUSY, "REPLAY_IN_PROGRESS");
        CHECK(sqlite3_close(probe) == SQLITE_OK);
        puts("busy");
        expect("abandon\n");
        rc = sqlite3_finalize(old);
        CHECK(rc == SQLITE_OK || rc == SQLITE_ABORT);
    } else {
        puts("verified");
        expect("close\n");
    }
    CHECK(sqlite3_close(db) == SQLITE_OK);
    CHECK(sqlite3_shutdown() == SQLITE_OK);
    puts("closed");
    return 0;
}
