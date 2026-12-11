#define _GNU_SOURCE
#include "pqseal.h"
#include "internal.h"

#include <openssl/crypto.h>
#include <getopt.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void usage(FILE *f) {
    fprintf(f,
        "PQSeal %s - hybrid post-quantum authenticated file encryption\n\n"
        "  pqseal keygen --out-prefix KEY [--passphrase-fd N]\n"
        "  pqseal seal --recipient KEY.pub INPUT OUTPUT\n"
        "  pqseal open --identity KEY.sec [--passphrase-fd N] INPUT OUTPUT\n\n"
        "Existing outputs are never overwritten. Without --passphrase-fd, passphrases\n"
        "are read interactively without echo. Never put passphrases in arguments.\n", PQSEAL_VERSION);
}

static char *read_fd_secret(int fd) {
    size_t cap = 128, n = 0;
    char *buf = malloc(cap);
    if (buf == NULL) return NULL;
    for (;;) {
        if (n == cap) {
            if (cap >= 1025) { pq_set_error("passphrase exceeds 1024 bytes"); OPENSSL_cleanse(buf, cap); free(buf); return NULL; }
            size_t next = cap * 2; if (next > 1025) next = 1025;
            char *p = realloc(buf, next); if (p == NULL) { OPENSSL_cleanse(buf, cap); free(buf); return NULL; }
            buf = p; cap = next;
        }
        ssize_t got = read(fd, buf + n, 1);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) { pq_set_error("read passphrase: %s", strerror(errno)); OPENSSL_cleanse(buf, cap); free(buf); return NULL; }
        if (got == 0 || buf[n] == '\n') break;
        n++;
    }
    if (n != 0 && buf[n - 1] == '\r') n--;
    buf[n] = 0; return buf;
}

static char *interactive_secret(int confirm) {
    char *a = getpass("Passphrase (12+ characters): ");
    if (a == NULL) return NULL;
    char *copy = strdup(a);
    if (copy == NULL) return NULL;
    if (confirm) {
        char *b = getpass("Confirm passphrase: ");
        int ok = b != NULL && strlen(copy) == strlen(b) && CRYPTO_memcmp(copy, b, strlen(copy)) == 0;
        OPENSSL_cleanse(a, strlen(a)); if (b != NULL) OPENSSL_cleanse(b, strlen(b));
        if (!ok) { OPENSSL_cleanse(copy, strlen(copy)); free(copy); pq_set_error("passphrases do not match"); return NULL; }
    }
    return copy;
}

static char *get_secret(const char *fd_text, int confirm) {
    if (fd_text == NULL) return interactive_secret(confirm);
    char *end = NULL; errno = 0; long fd = strtol(fd_text, &end, 10);
    if (errno != 0 || end == fd_text || *end != 0 || fd < 0 || fd > 1024) { pq_set_error("invalid passphrase file descriptor"); return NULL; }
    return read_fd_secret((int)fd);
}

int main(int argc, char **argv) {
    if (argc < 2) { usage(stderr); return 2; }
    if (strcmp(argv[1], "--version") == 0) { puts(PQSEAL_VERSION); return 0; }
    int rc = 1;
    char *pass = NULL;
    if (strcmp(argv[1], "keygen") == 0) {
        const char *prefix = NULL, *fd = NULL;
        static struct option opts[] = {{"out-prefix",required_argument,0,'o'},{"passphrase-fd",required_argument,0,'f'},{0,0,0,0}};
        int c; while ((c = getopt_long(argc - 1, argv + 1, "o:f:", opts, NULL)) != -1) { if (c == 'o') prefix = optarg; else if (c == 'f') fd = optarg; else { usage(stderr); return 2; } }
        if (prefix == NULL || optind != argc - 1) { usage(stderr); return 2; }
        size_t n = strlen(prefix); char *pub = malloc(n + 5), *sec = malloc(n + 5);
        if (pub == NULL || sec == NULL) { fprintf(stderr, "pqseal: out of memory\n"); free(pub); free(sec); return 1; }
        sprintf(pub, "%s.pub", prefix); sprintf(sec, "%s.sec", prefix);
        pass = get_secret(fd, 1);
        if (pass != NULL && pqseal_keygen(pub, sec, pass) == 0) { printf("public key: %s\nprivate key: %s\n", pub, sec); rc = 0; }
        free(pub); free(sec);
    } else if (strcmp(argv[1], "seal") == 0) {
        const char *recipient = NULL;
        static struct option opts[] = {{"recipient",required_argument,0,'r'},{0,0,0,0}};
        int c; while ((c = getopt_long(argc - 1, argv + 1, "r:", opts, NULL)) != -1) { if (c == 'r') recipient = optarg; else { usage(stderr); return 2; } }
        if (recipient == NULL || optind + 2 != argc - 1) { usage(stderr); return 2; }
        if (pqseal_encrypt_file(recipient, argv[optind + 1], argv[optind + 2]) == 0) rc = 0;
    } else if (strcmp(argv[1], "open") == 0) {
        const char *identity = NULL, *fd = NULL;
        static struct option opts[] = {{"identity",required_argument,0,'i'},{"passphrase-fd",required_argument,0,'f'},{0,0,0,0}};
        int c; while ((c = getopt_long(argc - 1, argv + 1, "i:f:", opts, NULL)) != -1) { if (c == 'i') identity = optarg; else if (c == 'f') fd = optarg; else { usage(stderr); return 2; } }
        if (identity == NULL || optind + 2 != argc - 1) { usage(stderr); return 2; }
        pass = get_secret(fd, 0);
        if (pass != NULL && pqseal_decrypt_file(identity, pass, argv[optind + 1], argv[optind + 2]) == 0) rc = 0;
    } else if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "help") == 0) { usage(stdout); return 0; }
    else { usage(stderr); return 2; }
    if (pass != NULL) { OPENSSL_cleanse(pass, strlen(pass)); free(pass); }
    if (rc != 0) fprintf(stderr, "pqseal: %s\n", pqseal_last_error());
    return rc;
}
