#ifdef _WIN32
#include "internal.h"
#include <windows.h>
#include <bcrypt.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

int pq_mkstemp(char *path) {
    static const char alphabet[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    size_t length = strlen(path); if (length < 6 || strcmp(path + length - 6, "XXXXXX") != 0) { errno = EINVAL; return -1; }
    for (unsigned attempt = 0; attempt < 100; attempt++) {
        unsigned char random[6]; if (BCryptGenRandom(NULL, random, sizeof(random), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) { errno = EIO; return -1; }
        for (size_t i = 0; i < 6; i++) path[length - 6 + i] = alphabet[random[i] % (sizeof(alphabet) - 1)];
        int fd = _open(path, _O_RDWR | _O_CREAT | _O_EXCL | _O_BINARY | _O_NOINHERIT, _S_IREAD | _S_IWRITE);
        if (fd >= 0) return fd;
        if (errno != EEXIST) return -1;
    }
    errno = EEXIST; return -1;
}

char *getpass(const char *prompt) {
    static char buffer[1025]; size_t used = 0; DWORD mode = 0; HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    BOOL console = input != INVALID_HANDLE_VALUE && GetConsoleMode(input, &mode); if (console) SetConsoleMode(input, mode & ~ENABLE_ECHO_INPUT);
    fputs(prompt, stderr); fflush(stderr);
    for (;;) { char c = 0; DWORD got = 0; if (!ReadFile(input, &c, 1, &got, NULL) || got == 0 || c == '\n') break; if (c != '\r' && used < sizeof(buffer) - 1) buffer[used++] = c; }
    if (console) SetConsoleMode(input, mode);
    fputc('\n', stderr); buffer[used] = 0; return used == 0 ? NULL : buffer;
}
#endif
