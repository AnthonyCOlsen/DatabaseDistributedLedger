/* Private draft. Only /I<harness c77e39e9> supplies the test sources.
 * Do not search the product checkout for the client. See HANDOFF.md.
 * Controller sends open only after proving absence. No mutation dispatch. */
#define wmain unused_snapshot_entry
#include <tests/DeveloperTests/windows-qualification/snapshot.c>
#undef wmain

static int replay_token(const char *m) {
    const char *tag = "REPLAY_IN_PROGRESS";
    const char *p = strstr(m, tag);
    if (!p) return 0;
    const char *q = p + strlen(tag);
    return (p == m || p[-1] == ' ' || p[-1] == ':') &&
           (*q == 0 || *q == '.' || *q == ' ');
}

int wmain(int argc, wchar_t **argv) {
    CHECK(argc == 4 && !wcscmp(argv[2], L"reconstruct-six"));
    wchar_t module[32768];
    HMODULE loaded = GetModuleHandleW(L"sqlite3.dll");
    CHECK(loaded != NULL);
    DWORD n = GetModuleFileNameW(loaded, module, 32768);
    CHECK(n && n < 32768 && _wcsicmp(module, argv[3]) == 0);
    char path[32768];
    CHECK(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, argv[1], -1,
                              path, (int)sizeof path, NULL, NULL) > 0);
    setvbuf(stdout, NULL, _IONBF, 0);
    puts("reconstruct-six waiting");
    expect("open\n");
    DWORD attrs = GetFileAttributesW(argv[1]);
    DWORD problem = GetLastError();
    if (attrs != INVALID_FILE_ATTRIBUTES || problem != ERROR_FILE_NOT_FOUND) {
        puts(attrs != INVALID_FILE_ATTRIBUTES ? "present before open" : "absence unresolved");
        return 3;
    }
    sqlite3 *db = NULL;
    /* Same known-path flags as the stock writer. Never seed or retry a write. */
    int rc = first_open(path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE);
    if (rc == SQLITE_CANTOPEN && db && sqlite3_extended_errcode(db) == rc &&
        strstr(sqlite3_errmsg(db), "UDDL: PROJECTOR_UNAVAILABLE.")) {
        CHECK(sqlite3_close(db) == SQLITE_OK);
        CHECK(sqlite3_shutdown() == SQLITE_OK);
        puts("reconstruct 14/14 PROJECTOR_UNAVAILABLE");
        return 2;
    }
    if (rc == SQLITE_BUSY) {
        int extended = db ? sqlite3_extended_errcode(db) : -1;
        int replay = db && replay_token(sqlite3_errmsg(db));
        int closed = db ? sqlite3_close(db) : SQLITE_OK;
        CHECK(closed == SQLITE_OK && extended == SQLITE_BUSY && replay);
        puts("reconstruct 5/5 REPLAY_IN_PROGRESS");
    } else if (rc == SQLITE_OK && db) {
        CHECK(sqlite3_extended_errcode(db) == SQLITE_OK);
        /* A successful initial handle must already see the complete data. */
        finish(prepare(db), 0, 6);
        CHECK(sqlite3_close(db) == SQLITE_OK);
        puts("reconstruct 0/0 six");
    } else {
        int extended = db ? sqlite3_extended_errcode(db) : -1;
        fprintf(stderr, "native %d/%d OPEN\n", rc, extended);
        if (db) CHECK(sqlite3_close(db) == SQLITE_OK);
        CHECK(sqlite3_shutdown() == SQLITE_OK);
        return 2;
    }
    /* Await independent same-target validated readiness inside the same budget. */
    expect("ready\n");
    sqlite3 *reader = readonly_db(path);
    sqlite3_stmt *s = prepare(reader);
    const char *names[] = {"i", "t", "v"};
    const char *types[] = {"INTEGER", "TEXT", "BLOB"};
    CHECK(sqlite3_column_count(s) == 3);
    for (int i = 0; i < 3; i++) {
        const char *name = sqlite3_column_name(s, i);
        const char *decl = sqlite3_column_decltype(s, i);
        CHECK(name && !strcmp(name, names[i]) && decl && !_stricmp(decl, types[i]));
    }
    finish(s, 0, 6);
    puts("fresh six");
    expect("close\n");
    CHECK(sqlite3_close(reader) == SQLITE_OK);
    CHECK(sqlite3_shutdown() == SQLITE_OK);
    puts("closed");
    return 0;
}
