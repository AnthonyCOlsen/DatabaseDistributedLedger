/* Keep the native helper's binary request and response framing on Windows. */
#include <stdio.h>
#if defined(_WIN32)
#include <fcntl.h>
#include <io.h>
#endif

static int uddlMcpBinaryStdio(void){
#if defined(_WIN32)
    return _setmode(_fileno(stdin), _O_BINARY) != -1 &&
           _setmode(_fileno(stdout), _O_BINARY) != -1;
#else
    return 1;
#endif
}
