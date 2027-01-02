/* Dedicated Linux entry. Keep control traffic separate from SQL and reports. */
#define UDDL_MCP_PINNED_RESULT 1
static int uddlPinnedResult(void);
#define main ordinaryReadEntry
#include "read.c"
#undef main
#include <errno.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

/* Managed async I/O may have put this socket in nonblocking mode. */
static int controlByte(unsigned char expected){
    struct pollfd p = { .fd = 3, .events = POLLIN };
    unsigned char b;
    for (;;) {
        int rc = poll(&p, 1, -1);
        if (rc < 0 && errno == EINTR) continue;
        if (rc != 1 || !(p.revents & POLLIN)) return 0;
        ssize_t n = read(3, &b, 1);
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        return n == 1 && b == expected;
    }
}

static int uddlPinnedResult(void){
    return !fflush(stdout) && !shutdown(STDOUT_FILENO, SHUT_WR) && controlByte(0x50);
}

int main(int argc, char **argv){
    unsigned char prefix[16];
    size_t have = 0;
    while (have < sizeof(prefix)){
        ssize_t n = read(STDIN_FILENO, prefix + have, sizeof(prefix) - have);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return 4;
        have += (size_t)n;
    }
    if (memcmp(prefix, "UDDLHLP1\003\0\0\0\0\0\0\0", 16)) return 4;
    int rc = ordinaryReadEntry(argc, argv);
    if (rc) return rc;
    return controlByte(0x51) ? 0 : 4;
}
