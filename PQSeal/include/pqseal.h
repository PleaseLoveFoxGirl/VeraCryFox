#ifndef PQSEAL_H
#define PQSEAL_H

#include <stddef.h>
#include <stdint.h>

#define PQSEAL_VERSION "0.1.0"
#define PQSEAL_CHUNK_SIZE 65536U
#define PQSEAL_X25519_SIZE 32U
#define PQSEAL_KEM_PUBLIC_SIZE 1184U
#define PQSEAL_KEM_SECRET_SIZE 2400U
#define PQSEAL_KEM_CIPHERTEXT_SIZE 1088U
#define PQSEAL_SHARED_SECRET_SIZE 32U
#define PQSEAL_PUBLIC_BLOB_SIZE (PQSEAL_X25519_SIZE + PQSEAL_KEM_PUBLIC_SIZE)
#define PQSEAL_PRIVATE_BLOB_SIZE (PQSEAL_X25519_SIZE + PQSEAL_KEM_SECRET_SIZE)
#define PQSEAL_HEADER_SIZE 1172U

const char *pqseal_last_error(void);
int pqseal_keygen(const char *public_path, const char *secret_path, const char *passphrase);
int pqseal_encrypt_file(const char *public_path, const char *input_path, const char *output_path);
int pqseal_decrypt_file(const char *secret_path, const char *passphrase, const char *input_path, const char *output_path);

#endif
