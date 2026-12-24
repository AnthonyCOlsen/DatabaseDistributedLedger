/* TEST ONLY. Exact pinned ABC translation unit plus separate control target.
 * Compile this wrapper instead of OpenTrace.c with the same pinned headers. */
#define wmain abc_main
#include "OpenTrace.c"
#undef wmain

static void def_row(sqlite3_stmt *s, int index) {
    int i = index % 3;
    CHECK(sqlite3_step(s) == SQLITE_ROW);
    CHECK(sqlite3_column_type(s, 0) == SQLITE_INTEGER);
    CHECK(sqlite3_column_int64(s, 0) == 200 + i + 1);
    CHECK(sqlite3_column_type(s, 1) == SQLITE_TEXT);
    CHECK(sqlite3_column_bytes(s, 1) == (int)strlen(labels[i]));
    CHECK(memcmp(sqlite3_column_text(s, 1), labels[i], strlen(labels[i])) == 0);
    CHECK(sqlite3_column_type(s, 2) == SQLITE_BLOB && sqlite3_column_bytes(s, 2) == 3);
    CHECK(memcmp(sqlite3_column_blob(s, 2), values[i], 3) == 0);
}

static void def_finish(sqlite3_stmt *s, int first, int count) {
    for (int i = first; i < count; ++i) def_row(s, i);
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
}


static void control(const char *path) {
    sqlite3 *reader = NULL;
    int rc = first_open(path, &reader, SQLITE_OPEN_READONLY);
    result(reader, rc, SQLITE_OK, NULL);
    CHECK(sqlite3_db_readonly(reader, "main") == 1);
    sqlite3_stmt *cursor = prepare(reader);
    def_row(cursor, 0);
    puts("control-pinned");
    expect("verify\n");
    def_finish(cursor, 1, 3);
    CHECK(sqlite3_close(reader) == SQLITE_OK);
    sqlite3 *after = readonly_db(path);
    def_finish(prepare(after), 0, 3);
    puts("control-fresh");
    expect("close\n");
    CHECK(sqlite3_close(after) == SQLITE_OK);
    puts("closed");
}

int wmain(int argc, wchar_t **argv) {
    CHECK(argc == 4);
    const wchar_t *tail = wcsrchr(argv[1], L'\\');
    CHECK(tail != NULL);
    if (!wcscmp(tail+1, L"ABC.DLDB")) return abc_main(argc, argv);
    CHECK(!wcscmp(tail+1, L"DEF.DLDB"));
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
        base_value = 200;
        seed(path);
        expect("finish\n");
        puts("finished");
    } else {
        CHECK(!wcscmp(argv[2], L"reader"));
        control(path);
    }
    CHECK(sqlite3_shutdown() == SQLITE_OK);
    return 0;
}
