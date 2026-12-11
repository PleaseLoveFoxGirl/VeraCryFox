#define _POSIX_C_SOURCE 200809L
#include "pqseal.h"
#include "internal.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <oqs/oqs.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define PUBLIC_FILE_SIZE (8U + PQSEAL_PUBLIC_BLOB_SIZE)
#define SECRET_FILE_SIZE (8U + 12U + 16U + 12U + PQSEAL_PRIVATE_BLOB_SIZE + 16U)
#define SCRYPT_N 131072U
#define SCRYPT_R 8U
#define SCRYPT_P 1U
#define SCRYPT_MAXMEM (512U * 1024U * 1024U)

static const unsigned char container_magic[8] = {'P','Q','S','E','A','L','1',0};
static const unsigned char public_magic[8] = {'P','Q','P','U','B','0','0','1'};
static const unsigned char secret_magic[8] = {'P','Q','S','E','C','0','0','1'};

static int random_bytes(unsigned char *p, size_t n) {
    if (n > INT_MAX || RAND_bytes(p, (int)n) != 1) { pq_set_error("operating-system CSPRNG failed"); return -1; }
    return 0;
}

static int x25519_generate(unsigned char *secret, unsigned char *public_key) {
    int rc = -1;
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    size_t n = PQSEAL_X25519_SIZE;
    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_keygen(ctx, &key) <= 0 ||
        EVP_PKEY_get_raw_private_key(key, secret, &n) <= 0 || n != PQSEAL_X25519_SIZE) {
        pq_set_error("X25519 key generation failed"); goto done;
    }
    n = PQSEAL_X25519_SIZE;
    if (EVP_PKEY_get_raw_public_key(key, public_key, &n) <= 0 || n != PQSEAL_X25519_SIZE) {
        pq_set_error("X25519 public key extraction failed"); goto done;
    }
    rc = 0;
done:
    EVP_PKEY_free(key); EVP_PKEY_CTX_free(ctx); return rc;
}

static int x25519_shared(const unsigned char *secret, const unsigned char *peer_public, unsigned char *shared) {
    int rc = -1;
    EVP_PKEY *key = NULL, *peer = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    size_t n = PQSEAL_SHARED_SECRET_SIZE;
    key = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, secret, PQSEAL_X25519_SIZE);
    peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer_public, PQSEAL_X25519_SIZE);
    if (key == NULL || peer == NULL) { pq_set_error("invalid X25519 key"); goto done; }
    ctx = EVP_PKEY_CTX_new(key, NULL);
    if (ctx == NULL || EVP_PKEY_derive_init(ctx) <= 0 || EVP_PKEY_derive_set_peer(ctx, peer) <= 0 ||
        EVP_PKEY_derive(ctx, shared, &n) <= 0 || n != PQSEAL_SHARED_SECRET_SIZE) {
        pq_set_error("X25519 key agreement failed"); goto done;
    }
    rc = 0;
done:
    EVP_PKEY_CTX_free(ctx); EVP_PKEY_free(key); EVP_PKEY_free(peer); return rc;
}

static int derive_file_key(const unsigned char combined[64], const unsigned char header[PQSEAL_HEADER_SIZE], unsigned char key[32]) {
    int rc = -1;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    static const unsigned char domain[] = "PQSEAL1 X25519 ML-KEM-768 AES-256-GCM";
    if (ctx == NULL || EVP_PKEY_derive_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_hkdf_mode(ctx, EVP_PKEY_HKDEF_MODE_EXTRACT_AND_EXPAND) <= 0 ||
        EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) <= 0 ||
        EVP_PKEY_CTX_set1_hkdf_key(ctx, combined, 64) <= 0 ||
        EVP_PKEY_CTX_set1_hkdf_salt(ctx, header + 24, 16) <= 0 ||
        EVP_PKEY_CTX_add1_hkdf_info(ctx, domain, sizeof(domain) - 1) <= 0 ||
        EVP_PKEY_CTX_add1_hkdf_info(ctx, header, PQSEAL_HEADER_SIZE) <= 0) {
        pq_set_error("HKDF initialization failed"); goto done;
    }
    size_t n = 32;
    if (EVP_PKEY_derive(ctx, key, &n) <= 0 || n != 32) { pq_set_error("HKDF failed"); goto done; }
    rc = 0;
done:
    EVP_PKEY_CTX_free(ctx); return rc;
}

static int derive_password_key(const char *passphrase, const unsigned char header[48], unsigned char key[32]) {
    uint32_t n = pq_get_u32(header + 8), r = pq_get_u32(header + 12), p = pq_get_u32(header + 16);
    uint64_t memory = (uint64_t)n * r * 128U;
    if (n < 16384U || n > 1048576U || (n & (n - 1U)) != 0 || r == 0 || r > 32U || p == 0 || p > 16U || memory > SCRYPT_MAXMEM) {
        pq_set_error("unsafe or unsupported private-key KDF parameters"); return -1;
    }
    size_t plen = strlen(passphrase);
    if (plen < 12 || plen > 1024) { pq_set_error("passphrase must contain 12-1024 bytes"); return -1; }
    if (EVP_PBE_scrypt(passphrase, plen, header + 20, 16, n, r, p, SCRYPT_MAXMEM, key, 32) != 1) {
        pq_set_error("scrypt key derivation failed"); return -1;
    }
    return 0;
}

static int aes_chunk(int encrypt, const unsigned char key[32], const unsigned char nonce[12],
                     const unsigned char *aad, size_t aad_len, const unsigned char *input,
                     size_t length, unsigned char *output, unsigned char tag[16]) {
    int rc = -1, n = 0, total = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL || length > INT_MAX || aad_len > INT_MAX) { pq_set_error("invalid cipher input size"); goto done; }
    const EVP_CIPHER *cipher = EVP_aes_256_gcm();
    if (EVP_CipherInit_ex(ctx, cipher, NULL, NULL, NULL, encrypt) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1 ||
        EVP_CipherInit_ex(ctx, NULL, NULL, key, nonce, encrypt) != 1) goto cipher_error;
    if (aad_len != 0 && EVP_CipherUpdate(ctx, NULL, &n, aad, (int)aad_len) != 1) goto cipher_error;
    n = 0;
    if (length != 0 && EVP_CipherUpdate(ctx, output, &n, input, (int)length) != 1) goto cipher_error;
    total = n;
    if (!encrypt && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void *)tag) != 1) goto cipher_error;
    if (EVP_CipherFinal_ex(ctx, output + total, &n) != 1) { pq_set_error("authentication failed: wrong key or modified data"); goto done; }
    total += n;
    if ((size_t)total != length) { pq_set_error("internal cipher length mismatch"); goto done; }
    if (encrypt && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) != 1) goto cipher_error;
    rc = 0;
    goto done;
cipher_error:
    pq_set_error("AES-GCM operation failed");
done:
    EVP_CIPHER_CTX_free(ctx); return rc;
}

static int save_secret_key(const char *path, const unsigned char secret[PQSEAL_PRIVATE_BLOB_SIZE], const char *passphrase) {
    int rc = -1;
    unsigned char *file = calloc(1, SECRET_FILE_SIZE);
    unsigned char key[32] = {0};
    if (file == NULL) { pq_set_error("out of memory"); return -1; }
    memcpy(file, secret_magic, 8); pq_put_u32(file + 8, SCRYPT_N); pq_put_u32(file + 12, SCRYPT_R); pq_put_u32(file + 16, SCRYPT_P);
    if (random_bytes(file + 20, 16) != 0 || random_bytes(file + 36, 12) != 0 || derive_password_key(passphrase, file, key) != 0) goto done;
    if (aes_chunk(1, key, file + 36, file, 48, secret, PQSEAL_PRIVATE_BLOB_SIZE, file + 48, file + 48 + PQSEAL_PRIVATE_BLOB_SIZE) != 0) goto done;
    if (pq_write_atomic(path, file, SECRET_FILE_SIZE, 0600) != 0) goto done;
    rc = 0;
done:
    OPENSSL_cleanse(key, sizeof(key)); OPENSSL_cleanse(file, SECRET_FILE_SIZE); free(file); return rc;
}

static int load_secret_key(const char *path, const char *passphrase, unsigned char secret[PQSEAL_PRIVATE_BLOB_SIZE]) {
    int rc = -1;
    unsigned char *file = NULL, key[32] = {0}, plain[PQSEAL_PRIVATE_BLOB_SIZE];
    size_t n = 0;
    if (pq_read_small_file(path, &file, &n, SECRET_FILE_SIZE) != 0) return -1;
    if (n != SECRET_FILE_SIZE || memcmp(file, secret_magic, 8) != 0) { pq_set_error("invalid private-key container"); goto done; }
    if (derive_password_key(passphrase, file, key) != 0 ||
        aes_chunk(0, key, file + 36, file, 48, file + 48, PQSEAL_PRIVATE_BLOB_SIZE, plain, file + 48 + PQSEAL_PRIVATE_BLOB_SIZE) != 0) goto done;
    memcpy(secret, plain, PQSEAL_PRIVATE_BLOB_SIZE); rc = 0;
done:
    OPENSSL_cleanse(key, sizeof(key)); OPENSSL_cleanse(plain, sizeof(plain));
    if (file != NULL) { OPENSSL_cleanse(file, n); free(file); } return rc;
}

int pqseal_keygen(const char *public_path, const char *secret_path, const char *passphrase) {
    int rc = -1;
    unsigned char private_blob[PQSEAL_PRIVATE_BLOB_SIZE], public_blob[PQSEAL_PUBLIC_BLOB_SIZE];
    unsigned char public_file[PUBLIC_FILE_SIZE];
    OQS_KEM *kem = NULL;
    if (public_path == NULL || secret_path == NULL || passphrase == NULL) { pq_set_error("null argument"); return -1; }
    if (strlen(passphrase) < 12 || strlen(passphrase) > 1024) { pq_set_error("passphrase must contain 12-1024 bytes"); return -1; }
    kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (kem == NULL || kem->length_public_key != PQSEAL_KEM_PUBLIC_SIZE || kem->length_secret_key != PQSEAL_KEM_SECRET_SIZE ||
        kem->length_ciphertext != PQSEAL_KEM_CIPHERTEXT_SIZE || kem->length_shared_secret != PQSEAL_SHARED_SECRET_SIZE) {
        pq_set_error("liboqs does not provide the required ML-KEM-768 parameters"); goto done;
    }
    if (x25519_generate(private_blob, public_blob) != 0) goto done;
    if (OQS_KEM_keypair(kem, public_blob + 32, private_blob + 32) != OQS_SUCCESS) { pq_set_error("ML-KEM key generation failed"); goto done; }
    memcpy(public_file, public_magic, 8); memcpy(public_file + 8, public_blob, sizeof(public_blob));
    if (save_secret_key(secret_path, private_blob, passphrase) != 0) goto done;
    if (pq_write_atomic(public_path, public_file, sizeof(public_file), 0644) != 0) { unlink(secret_path); goto done; }
    rc = 0;
done:
    OQS_KEM_free(kem); OPENSSL_cleanse(private_blob, sizeof(private_blob)); OPENSSL_cleanse(public_blob, sizeof(public_blob)); return rc;
}

static int load_public_key(const char *path, unsigned char public_key[PQSEAL_PUBLIC_BLOB_SIZE]) {
    unsigned char *file = NULL; size_t n = 0; int rc = -1;
    if (pq_read_small_file(path, &file, &n, PUBLIC_FILE_SIZE) != 0) return -1;
    if (n != PUBLIC_FILE_SIZE || memcmp(file, public_magic, 8) != 0) { pq_set_error("invalid public-key file"); goto done; }
    memcpy(public_key, file + 8, PQSEAL_PUBLIC_BLOB_SIZE); rc = 0;
done:
    free(file); return rc;
}

static int open_regular_input(const char *path, FILE **file, uint64_t *size) {
    *file = NULL;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_BINARY);
    if (fd < 0) { pq_set_error("open %s: %s", path, strerror(errno)); return -1; }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) { pq_set_error("%s is not a readable regular file", path); close(fd); return -1; }
    *file = fdopen(fd, "rb");
    if (*file == NULL) { pq_set_error("fdopen %s: %s", path, strerror(errno)); close(fd); return -1; }
    *size = (uint64_t)st.st_size; return 0;
}

static void chunk_nonce(unsigned char nonce[12], uint64_t index) {
    uint32_t base = pq_get_u32(nonce + 8);
    pq_put_u32(nonce + 8, base ^ (uint32_t)index);
}
static size_t make_aad(unsigned char *aad, const unsigned char *header, uint64_t index, uint32_t length, unsigned char final) {
    memcpy(aad, header, PQSEAL_HEADER_SIZE); pq_put_u64(aad + PQSEAL_HEADER_SIZE, index);
    pq_put_u32(aad + PQSEAL_HEADER_SIZE + 8, length); aad[PQSEAL_HEADER_SIZE + 12] = final;
    return PQSEAL_HEADER_SIZE + 13;
}

int pqseal_encrypt_file(const char *public_path, const char *input_path, const char *output_path) {
    int rc = -1;
    unsigned char public_key[PQSEAL_PUBLIC_BLOB_SIZE], ephemeral_secret[32] = {0};
    unsigned char x_shared[32] = {0}, kem_shared[32] = {0}, combined[64] = {0}, key[32] = {0};
    unsigned char header[PQSEAL_HEADER_SIZE], *plain = NULL, *cipher = NULL, aad[PQSEAL_HEADER_SIZE + 13];
    FILE *input = NULL; pq_output output = {0}; OQS_KEM *kem = NULL;
    uint64_t input_size = 0;
    if (load_public_key(public_path, public_key) != 0) return -1;
    if (open_regular_input(input_path, &input, &input_size) != 0) return -1;
    if (input_size > ((uint64_t)UINT32_MAX + 1U) * PQSEAL_CHUNK_SIZE) { pq_set_error("input exceeds format limit"); goto done; }
    kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    plain = malloc(PQSEAL_CHUNK_SIZE); cipher = malloc(PQSEAL_CHUNK_SIZE);
    if (kem == NULL || plain == NULL || cipher == NULL) { pq_set_error("out of memory or unsupported KEM"); goto done; }
    memcpy(header, container_magic, 8); header[8] = 0; header[9] = 1; header[10] = 0; header[11] = 1;
    pq_put_u32(header + 12, PQSEAL_CHUNK_SIZE); pq_put_u64(header + 16, input_size);
    if (x25519_generate(ephemeral_secret, header + 52) != 0 || random_bytes(header + 24, 16) != 0 || random_bytes(header + 40, 12) != 0 ||
        OQS_KEM_encaps(kem, header + 84, kem_shared, public_key + 32) != OQS_SUCCESS || x25519_shared(ephemeral_secret, public_key, x_shared) != 0) {
        pq_set_error("hybrid encapsulation failed"); goto done;
    }
    memcpy(combined, x_shared, 32); memcpy(combined + 32, kem_shared, 32);
    if (derive_file_key(combined, header, key) != 0 || pq_output_open(&output, output_path) != 0) goto done;
    if (fwrite(header, 1, sizeof(header), output.file) != sizeof(header)) { pq_set_error("write container header failed"); goto done; }
    uint64_t remaining = input_size, index = 0;
    do {
        uint32_t amount = remaining > PQSEAL_CHUNK_SIZE ? PQSEAL_CHUNK_SIZE : (uint32_t)remaining;
        if (amount != 0 && fread(plain, 1, amount, input) != amount) { pq_set_error("input changed or read failed"); goto done; }
        unsigned char final = amount == remaining ? 1U : 0U;
        unsigned char nonce[12], tag[16]; memcpy(nonce, header + 40, 12); chunk_nonce(nonce, index);
        size_t aad_len = make_aad(aad, header, index, amount, final);
        if (aes_chunk(1, key, nonce, aad, aad_len, plain, amount, cipher, tag) != 0) goto done;
        if ((amount != 0 && fwrite(cipher, 1, amount, output.file) != amount) || fwrite(tag, 1, 16, output.file) != 16) { pq_set_error("write encrypted chunk failed"); goto done; }
        remaining -= amount; index++;
    } while (remaining != 0 || index == 0);
    unsigned char extra;
    if (fread(&extra, 1, 1, input) != 0) { pq_set_error("input grew while reading"); goto done; }
    if (pq_output_publish(&output) != 0) goto done;
    rc = 0;
done:
    if (input != NULL) fclose(input);
    pq_output_abort(&output);
    OQS_KEM_free(kem);
    OPENSSL_cleanse(ephemeral_secret, sizeof(ephemeral_secret)); OPENSSL_cleanse(x_shared, sizeof(x_shared));
    OPENSSL_cleanse(kem_shared, sizeof(kem_shared)); OPENSSL_cleanse(combined, sizeof(combined)); OPENSSL_cleanse(key, sizeof(key));
    if (plain != NULL) { OPENSSL_cleanse(plain, PQSEAL_CHUNK_SIZE); free(plain); } if (cipher != NULL) free(cipher); return rc;
}

int pqseal_decrypt_file(const char *secret_path, const char *passphrase, const char *input_path, const char *output_path) {
    int rc = -1;
    unsigned char private_blob[PQSEAL_PRIVATE_BLOB_SIZE], x_shared[32] = {0}, kem_shared[32] = {0}, combined[64] = {0}, key[32] = {0};
    unsigned char header[PQSEAL_HEADER_SIZE], *plain = NULL, *cipher = NULL, aad[PQSEAL_HEADER_SIZE + 13];
    FILE *input = NULL; pq_output output = {0}; OQS_KEM *kem = NULL;
    uint64_t file_size = 0;
    if (passphrase == NULL) { pq_set_error("null passphrase"); return -1; }
    if (load_secret_key(secret_path, passphrase, private_blob) != 0) return -1;
    if (open_regular_input(input_path, &input, &file_size) != 0 || file_size < PQSEAL_HEADER_SIZE + 16U || fread(header, 1, sizeof(header), input) != sizeof(header)) {
        pq_set_error("encrypted input is too short or unreadable"); goto done;
    }
    if (memcmp(header, container_magic, 8) != 0 || header[8] != 0 || header[9] != 1 || header[10] != 0 || header[11] != 1 || pq_get_u32(header + 12) != PQSEAL_CHUNK_SIZE) {
        pq_set_error("unsupported encrypted container"); goto done;
    }
    uint64_t total = pq_get_u64(header + 16);
    uint64_t chunks = total == 0 ? 1 : (total + PQSEAL_CHUNK_SIZE - 1) / PQSEAL_CHUNK_SIZE;
    if (chunks == 0 || chunks > (uint64_t)UINT32_MAX + 1U || total > UINT64_MAX - 16U * chunks || file_size != PQSEAL_HEADER_SIZE + total + 16U * chunks) {
        pq_set_error("container length is inconsistent or truncated"); goto done;
    }
    kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768); plain = malloc(PQSEAL_CHUNK_SIZE); cipher = malloc(PQSEAL_CHUNK_SIZE);
    if (kem == NULL || plain == NULL || cipher == NULL) { pq_set_error("out of memory or unsupported KEM"); goto done; }
    if (x25519_shared(private_blob, header + 52, x_shared) != 0 || OQS_KEM_decaps(kem, kem_shared, header + 84, private_blob + 32) != OQS_SUCCESS) {
        pq_set_error("hybrid decapsulation failed"); goto done;
    }
    memcpy(combined, x_shared, 32); memcpy(combined + 32, kem_shared, 32);
    if (derive_file_key(combined, header, key) != 0 || pq_output_open(&output, output_path) != 0) goto done;
    uint64_t remaining = total;
    for (uint64_t index = 0; index < chunks; index++) {
        uint32_t amount = remaining > PQSEAL_CHUNK_SIZE ? PQSEAL_CHUNK_SIZE : (uint32_t)remaining;
        unsigned char final = index + 1 == chunks ? 1U : 0U, nonce[12], tag[16];
        if ((amount != 0 && fread(cipher, 1, amount, input) != amount) || fread(tag, 1, 16, input) != 16) { pq_set_error("encrypted input is truncated"); goto done; }
        memcpy(nonce, header + 40, 12); chunk_nonce(nonce, index);
        size_t aad_len = make_aad(aad, header, index, amount, final);
        if (aes_chunk(0, key, nonce, aad, aad_len, cipher, amount, plain, tag) != 0) goto done;
        if (amount != 0 && fwrite(plain, 1, amount, output.file) != amount) { pq_set_error("write decrypted output failed"); goto done; }
        remaining -= amount;
    }
    unsigned char extra;
    if (fread(&extra, 1, 1, input) != 0) { pq_set_error("trailing encrypted data detected"); goto done; }
    if (pq_output_publish(&output) != 0) goto done;
    rc = 0;
done:
    if (input != NULL) fclose(input);
    pq_output_abort(&output);
    OQS_KEM_free(kem);
    OPENSSL_cleanse(private_blob, sizeof(private_blob)); OPENSSL_cleanse(x_shared, sizeof(x_shared));
    OPENSSL_cleanse(kem_shared, sizeof(kem_shared)); OPENSSL_cleanse(combined, sizeof(combined)); OPENSSL_cleanse(key, sizeof(key));
    if (plain != NULL) { OPENSSL_cleanse(plain, PQSEAL_CHUNK_SIZE); free(plain); } if (cipher != NULL) free(cipher); return rc;
}
