/* Private one-query entry. The original read-only adapter remains unchanged.
** The launcher provides a dedicated, already-owned identity read end. */
#define UDDL_MCP_PINNED_RESULT 1
static int uddlPinnedResult(void);
#define wmain ordinaryReadEntry
#include "win_package.c"
#undef wmain

static HANDLE control;

/* Flush to the owner's private buffer after finalization, before sqlite3_close.
** Only the measured owner can acknowledge the still-pinned candidate. */
static int uddlPinnedResult(void){
    BYTE ack = 0;
    DWORD got = 0;
    return !fclose(stdout) && ReadFile(control, &ack, 1, &got, NULL)
        && got==1 && ack==0x50;
}

int wmain(int argc, WCHAR **argv){
    BYTE prefix[16], release = 0;
    DWORD have = 0, got = 0;
    while (have < sizeof(prefix)){
        if (!ReadFile(GetStdHandle(STD_INPUT_HANDLE), prefix+have,
                      (DWORD)sizeof(prefix)-have, &got, NULL) || !got) return 4;
        have += got;
    }
    if (memcmp(prefix, "UDDLHLP1", 8)) return 4;
    memcpy(&control, prefix+8, sizeof(control));
    if (!control || control==INVALID_HANDLE_VALUE || GetFileType(control)!=FILE_TYPE_PIPE)
        return 4;
    /* The dedicated managed OPEN must consume the remaining bootstrap from
    ** inherited stdin before any SQL frame is sent. No command-line proof. */
    int rc = uddlWindowsRequest(argc, argv);
    if (rc) return rc;
    /* Keep both proof channels open until the owner decides on the buffered
    ** result. This byte grants no read authority and cannot renew a lease. */
    if (!ReadFile(control, &release, 1, &got, NULL) || got!=1 || release!=0x51)
        return 4;
    return 0;
}
