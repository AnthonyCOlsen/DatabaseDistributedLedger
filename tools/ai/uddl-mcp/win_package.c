/* Isolated x64 package review. Windows request dispatch is disabled.
** The operator must still protect and validate the canonical paths and
** their parents. Pin the file before loading it and keep its handle open. */
#define WIN32_LEAN_AND_MEAN
#define UDDL_MCP_WIN_COMPONENT_ONLY 1
#define UDDL_MCP_WIN_PACKAGE_ONLY 1
#include <windows.h>
#include <bcrypt.h>
#include <string.h>
#include "package_pin.h"
_Static_assert(sizeof(expectedLibrarySha256)==32, "package SHA-256 pin");

static BOOL uddlMatchesPackagePin(HANDLE file){
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    BYTE buffer[16384], digest[32];
    DWORD got;
    LARGE_INTEGER size, zero = {0};
    BOOL match = FALSE;
    if (!GetFileSizeEx(file, &size) || size.QuadPart != expectedLibraryBytes ||
        !SetFilePointerEx(file, zero, NULL, FILE_BEGIN) ||
        !BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM,
                                                    NULL, 0))) return FALSE;
    if (!BCRYPT_SUCCESS(BCryptCreateHash(algorithm, &hash, NULL, 0, NULL, 0, 0)))
        goto done;
    while (size.QuadPart > 0){
        DWORD want = size.QuadPart < (LONGLONG)sizeof(buffer)
                   ? (DWORD)size.QuadPart : (DWORD)sizeof(buffer);
        if (!ReadFile(file, buffer, want, &got, NULL) || !got ||
            !BCRYPT_SUCCESS(BCryptHashData(hash, buffer, got, 0))) goto done;
        size.QuadPart -= got;
    }
    if (ReadFile(file, buffer, 1, &got, NULL) && !got &&
        BCRYPT_SUCCESS(BCryptFinishHash(hash, digest, sizeof(digest), 0)) &&
        !memcmp(digest, expectedLibrarySha256, sizeof(digest)) &&
        SetFilePointerEx(file, zero, NULL, FILE_BEGIN)) match = TRUE;
done:
    if (hash) BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(algorithm, 0);
    return match;
}

#include "read.c"

/* Compile-only interface for a future single-request process. The module
** and pin handle stay valid until process exit, including failure to close
** a SQLite handle. Never use this in a persistent or concurrent caller. */
static int uddlPackagedRead(const WCHAR *library, const char *database){
    UddlWinModule pinned;
    if (!uddlOpenWinModule(library, &pinned)) return 4;
    return uddlWinBoundRead(&pinned, database);
}

/* Mirror the managed local-file checks without acquiring a database handle.
** The operator owns and protects the selected files and directory tree.
** Actual database admission remains with the UDDL fork. */
static BOOL uddlCanonicalInput(const WCHAR *path, BOOL database){
    WCHAR full[32768], *leaf = NULL;
    DWORD n;
    if (!path || !((path[0]>=L'A' && path[0]<=L'Z') ||
                   (path[0]>=L'a' && path[0]<=L'z')) ||
        path[1]!=L':' || path[2]!=L'\\' || wcschr(path+2,L':')) return FALSE;
    n = GetFullPathNameW(path, ARRAYSIZE(full), full, &leaf);
    if (!n || n>=ARRAYSIZE(full) || !leaf || wcscmp(full,path)) return FALSE;
    if (database){
        size_t count = wcslen(leaf);
        if (count < 5 || wcscmp(leaf+count-5,L".DLDB")) return FALSE;
    } else if (wcscmp(leaf,L"sqlite3.dll")) return FALSE;

    WCHAR *part = full+3;
    for (;;){
        WCHAR *slash = wcschr(part,L'\\');
        if (slash) *slash = L'\0';
        size_t len = wcslen(part);
        if (!len || part[len-1]==L'.' || part[len-1]==L' ') return FALSE;
        DWORD attrs = GetFileAttributesW(full);
        if (attrs==INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT))
            return FALSE;
        if (!slash) return !(attrs & FILE_ATTRIBUTE_DIRECTORY);
        if (!(attrs & FILE_ATTRIBUTE_DIRECTORY)) return FALSE;
        *slash = L'\\';
        part = slash+1;
    }
}

/* Exactly two operator-supplied path arguments. Query bytes travel only on
** the binary pipe. The existing helper reads one frame and requires EOF. */
static int uddlWindowsRequest(int argc, WCHAR **argv){
    if (argc!=3 || !argv || !uddlCanonicalInput(argv[1],FALSE) ||
        !uddlCanonicalInput(argv[2],TRUE)) return 4;
    int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, argv[2], -1,
                                   NULL, 0, NULL, NULL);
    if (size<=1 || size>3*32768) return 4;
    char *database = HeapAlloc(GetProcessHeap(), 0, (SIZE_T)size);
    if (!database) return 4;
    int result = 4;
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, argv[2], -1,
                            database, size, NULL, NULL)==size)
        result = uddlPackagedRead(argv[1], database);
    HeapFree(GetProcessHeap(), 0, database);
    return result;
}

/* The build and its environment cannot enable dispatch. */
static BOOL uddlWindowsDispatchEnabled(void){ return FALSE; }

int wmain(int argc, WCHAR **argv){
    if (!uddlWindowsDispatchEnabled()) return 4;
    return uddlWindowsRequest(argc,argv);
}
