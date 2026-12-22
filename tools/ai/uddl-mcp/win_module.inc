/* Private, build-only Windows module component. Caller must already have
** verified the operator-selected canonical non-link package path and pin.
** This does not supply package selection, digest verification or admission. */
#include <windows.h>
#include <wchar.h>
#include <string.h>

typedef struct {
    HANDLE file;
    HMODULE module;
} UddlWinModule;

static void uddlCloseWinModule(UddlWinModule *lib){
    if (lib->module) FreeLibrary(lib->module);
    if (lib->file != INVALID_HANDLE_VALUE) CloseHandle(lib->file);
    lib->module = NULL;
    lib->file = INVALID_HANDLE_VALUE;
}

static BOOL uddlOpenWinModule(const WCHAR *path, UddlWinModule *lib){
    WCHAR canonical[32768], loaded[32768];
    HANDLE observed = INVALID_HANDLE_VALUE;
    FILE_ID_INFO expected, actual;
    FILE_ATTRIBUTE_TAG_INFO tag;
    DWORD n;
    lib->file = INVALID_HANDLE_VALUE;
    lib->module = NULL;
    if (!path || !((path[0]>=L'A' && path[0]<=L'Z') ||
                   (path[0]>=L'a' && path[0]<=L'z')) ||
        path[1]!=L':' || path[2]!=L'\\') return FALSE;
    n = GetFullPathNameW(path, ARRAYSIZE(canonical), canonical, NULL);
    if (!n || n>=ARRAYSIZE(canonical) || wcscmp(canonical,path)) return FALSE;
    lib->file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                            OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (lib->file==INVALID_HANDLE_VALUE || GetFileType(lib->file)!=FILE_TYPE_DISK ||
        !GetFileInformationByHandleEx(lib->file,FileAttributeTagInfo,&tag,sizeof(tag)) ||
        (tag.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)) ||
        !GetFileInformationByHandleEx(lib->file,FileIdInfo,&expected,sizeof(expected))) goto fail;
#if defined(UDDL_MCP_WIN_PACKAGE_ONLY)
    if (!uddlMatchesPackagePin(lib->file)) goto fail;
#endif
    lib->module = LoadLibraryExW(path, NULL,
          LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!lib->module) goto fail;
    n = GetModuleFileNameW(lib->module, loaded, ARRAYSIZE(loaded));
    if (!n || n>=ARRAYSIZE(loaded) || wcscmp(loaded,path)) goto fail;
    observed = CreateFileW(loaded, GENERIC_READ, FILE_SHARE_READ, NULL,
                           OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (observed==INVALID_HANDLE_VALUE ||
        !GetFileInformationByHandleEx(observed,FileIdInfo,&actual,sizeof(actual)) ||
        expected.VolumeSerialNumber!=actual.VolumeSerialNumber ||
        memcmp(&expected.FileId,&actual.FileId,sizeof(expected.FileId))) goto fail;
    CloseHandle(observed);
    return TRUE;
fail:
    if (observed!=INVALID_HANDLE_VALUE) CloseHandle(observed);
    uddlCloseWinModule(lib);
    return FALSE;
}

static FARPROC uddlWinModuleExport(const UddlWinModule *lib, const char *name){
    HMODULE owner = NULL;
    FARPROC proc = GetProcAddress(lib->module,name);
    if (!proc || !GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                    GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                    (LPCWSTR)proc, &owner) || owner!=lib->module) return NULL;
    return proc;
}
