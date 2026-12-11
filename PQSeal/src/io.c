#define _POSIX_C_SOURCE 200809L
#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#ifdef _WIN32
#include <windows.h>
#endif
#include <unistd.h>

static _Thread_local char error_text[256];

void pq_set_error(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(error_text, sizeof(error_text), fmt, ap);
    va_end(ap);
}

const char *pqseal_last_error(void) {
    return error_text[0] != '\0' ? error_text : "no error";
}

void pq_put_u32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8); p[3] = (unsigned char)v;
}
void pq_put_u64(unsigned char *p, uint64_t v) {
    pq_put_u32(p, (uint32_t)(v >> 32)); pq_put_u32(p + 4, (uint32_t)v);
}
uint32_t pq_get_u32(const unsigned char *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
uint64_t pq_get_u64(const unsigned char *p) {
    return ((uint64_t)pq_get_u32(p) << 32) | pq_get_u32(p + 4);
}

static int regular_fd(int fd, const char *path, off_t *size) {
    struct stat st;
    if (fstat(fd, &st) != 0) { pq_set_error("stat %s: %s", path, strerror(errno)); return -1; }
    if (!S_ISREG(st.st_mode)) { pq_set_error("%s is not a regular file", path); return -1; }
    if (size != NULL) *size = st.st_size;
    return 0;
}

int pq_read_small_file(const char *path, unsigned char **data, size_t *length, size_t maximum) {
    *data = NULL; *length = 0;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_BINARY);
    if (fd < 0) { pq_set_error("open %s: %s", path, strerror(errno)); return -1; }
    off_t size = 0;
    if (regular_fd(fd, path, &size) != 0 || size < 0 || (uintmax_t)size > maximum || (uintmax_t)size > SIZE_MAX) {
        if (size >= 0 && (uintmax_t)size > maximum) pq_set_error("%s exceeds size limit", path);
        close(fd); return -1;
    }
    size_t n = (size_t)size;
    unsigned char *buf = malloc(n == 0 ? 1 : n);
    if (buf == NULL) { pq_set_error("out of memory"); close(fd); return -1; }
    size_t done = 0;
    while (done < n) {
        ssize_t got = read(fd, buf + done, n - done);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) { pq_set_error("read %s failed or file changed", path); free(buf); close(fd); return -1; }
        done += (size_t)got;
    }
    unsigned char extra;
    ssize_t got;
    do { got = read(fd, &extra, 1); } while (got < 0 && errno == EINTR);
    if (got != 0) { pq_set_error("%s changed while reading", path); free(buf); close(fd); return -1; }
    close(fd); *data = buf; *length = n; return 0;
}

int pq_write_atomic(const char *path, const unsigned char *data, size_t length, unsigned mode) {
    pq_output out;
    if (pq_output_open(&out, path) != 0) return -1;
    if (length != 0 && fwrite(data, 1, length, out.file) != length) {
        pq_set_error("write %s: %s", path, strerror(errno)); pq_output_abort(&out); return -1;
    }
    if (fflush(out.file) != 0 || fchmod(fileno(out.file), (mode_t)mode) != 0) {
        pq_set_error("finish %s: %s", path, strerror(errno)); pq_output_abort(&out); return -1;
    }
    return pq_output_publish(&out);
}

int pq_output_open(pq_output *out, const char *target) {
    out->file = NULL; out->temporary = NULL; out->target = target;
    size_t n = strlen(target);
    if (n == 0 || n > PATH_MAX - 32) { pq_set_error("invalid output path"); return -1; }
    out->temporary = malloc(n + 32);
    if (out->temporary == NULL) { pq_set_error("out of memory"); return -1; }
    (void)snprintf(out->temporary, n + 32, "%s.tmp.XXXXXX", target);
    int fd = mkstemp(out->temporary);
    if (fd < 0) { pq_set_error("create temporary output: %s", strerror(errno)); free(out->temporary); out->temporary = NULL; return -1; }
    (void)fchmod(fd, S_IRUSR | S_IWUSR);
    out->file = fdopen(fd, "wb");
    if (out->file == NULL) { int saved = errno; close(fd); unlink(out->temporary); free(out->temporary); pq_set_error("fdopen: %s", strerror(saved)); return -1; }
    return 0;
}

int pq_output_publish(pq_output *out) {
    if (out->file == NULL) return -1;
    int fd = fileno(out->file);
    int failed = 0, saved = 0;
    if (fflush(out->file) != 0) { failed = 1; saved = errno; }
    if (fsync(fd) != 0 && !failed) { failed = 1; saved = errno; }
    if (fclose(out->file) != 0 && !failed) { failed = 1; saved = errno; }
    out->file = NULL;
    if (failed) {
        pq_set_error("flush output: %s", strerror(saved)); unlink(out->temporary); free(out->temporary); return -1;
    }
#ifdef _WIN32
    if (!MoveFileExA(out->temporary, out->target, MOVEFILE_WRITE_THROUGH)) {
        pq_set_error("publish %s (existing outputs are never replaced): Windows error %lu", out->target, (unsigned long)GetLastError());
        unlink(out->temporary); free(out->temporary); out->temporary = NULL; return -1;
    }
    free(out->temporary); out->temporary = NULL; return 0;
#else
    if (link(out->temporary, out->target) != 0) {
        pq_set_error("publish %s (existing outputs are never replaced): %s", out->target, strerror(errno));
        unlink(out->temporary); free(out->temporary); return -1;
    }
    if (unlink(out->temporary) != 0) { pq_set_error("remove temporary name: %s", strerror(errno)); free(out->temporary); return -1; }
    free(out->temporary); out->temporary = NULL; return 0;
#endif
}

void pq_output_abort(pq_output *out) {
    if (out->file != NULL) { fclose(out->file); out->file = NULL; }
    if (out->temporary != NULL) { unlink(out->temporary); free(out->temporary); out->temporary = NULL; }
}
