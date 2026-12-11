#ifndef PQSEAL_INTERNAL_H
#define PQSEAL_INTERNAL_H

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifndef O_BINARY
#define O_BINARY 0
#endif

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <sys/stat.h>
#define fdopen _fdopen
#define fileno _fileno
#define unlink _unlink
#define read _read
#define close _close
#define strdup _strdup
#define fsync _commit
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif
#ifndef PATH_MAX
#define PATH_MAX 32768
#endif
int pq_mkstemp(char *path);
#define mkstemp pq_mkstemp
static inline int pq_fchmod(int fd, int mode) { (void)fd; (void)mode; return 0; }
#define fchmod(fd, mode) pq_fchmod((fd), (int)(mode))
char *getpass(const char *prompt);
#endif

void pq_set_error(const char *fmt, ...);
void pq_put_u32(unsigned char *p, uint32_t v);
void pq_put_u64(unsigned char *p, uint64_t v);
uint32_t pq_get_u32(const unsigned char *p);
uint64_t pq_get_u64(const unsigned char *p);

int pq_read_small_file(const char *path, unsigned char **data, size_t *length, size_t maximum);
int pq_write_atomic(const char *path, const unsigned char *data, size_t length, unsigned mode);

typedef struct {
    FILE *file;
    char *temporary;
    const char *target;
} pq_output;

int pq_output_open(pq_output *out, const char *target);
int pq_output_publish(pq_output *out);
void pq_output_abort(pq_output *out);

#endif
