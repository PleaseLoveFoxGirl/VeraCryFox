#define _POSIX_C_SOURCE 200809L
#include "internal.h"
#include "pqseal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "unit failure at line %d: %s\n", __LINE__, #x); return 1; } } while (0)

int main(void) {
    unsigned char b[8];
    pq_put_u32(b, 0x01020304U);
    CHECK(b[0] == 1 && b[1] == 2 && b[2] == 3 && b[3] == 4);
    CHECK(pq_get_u32(b) == 0x01020304U);
    pq_put_u64(b, UINT64_C(0x0102030405060708));
    CHECK(pq_get_u64(b) == UINT64_C(0x0102030405060708));
    CHECK(PQSEAL_HEADER_SIZE == 1172U);
    CHECK(PQSEAL_PUBLIC_BLOB_SIZE == 1216U);
    CHECK(PQSEAL_PRIVATE_BLOB_SIZE == 2432U);

    char dir[] = "/tmp/pqseal-unit-XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    char path[512];
    CHECK(snprintf(path, sizeof(path), "%s/output", dir) > 0);
    const unsigned char first[] = "first";
    CHECK(pq_write_atomic(path, first, sizeof(first), 0600) == 0);
    const unsigned char second[] = "second";
    CHECK(pq_write_atomic(path, second, sizeof(second), 0600) != 0);
    unsigned char *readback = NULL; size_t n = 0;
    CHECK(pq_read_small_file(path, &readback, &n, 100) == 0);
    CHECK(n == sizeof(first) && memcmp(readback, first, n) == 0);
    free(readback);
    CHECK(unlink(path) == 0);
    CHECK(rmdir(dir) == 0);
    puts("unit: PASS");
    return 0;
}
