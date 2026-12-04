/*
 * pqckit: post-quantum cryptography with a small, secure-by-default C API.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Conventions
 *  - Every function returns a PQC_* status code. PQC_OK (0) means success.
 *  - Keys are NUL-terminated UTF-8 strings: "pqpk_..." (public) and "pqsk_..." (private).
 *  - Output buffers are allocated by pqckit. Release them with pqc_buffer_free(), which wipes
 *    them first. Every buffer is followed by a NUL byte not counted in len, so text outputs
 *    (keys, "pqct_..." ciphertexts, key info) can be used directly as C strings.
 *  - pqc_last_error() describes the last failure on the calling thread. It never contains keys.
 *  - Context pointers may be NULL when the length is 0.
 *  - All functions are thread-safe.
 */
#ifndef PQCKIT_H
#define PQCKIT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PQC_OK                          0
#define PQC_ERR_UNSUPPORTED_ALGORITHM   1
#define PQC_ERR_INVALID_KEY             2
#define PQC_ERR_WRONG_KEY_TYPE          3
#define PQC_ERR_INVALID_CIPHERTEXT      4
#define PQC_ERR_UNSUPPORTED_VERSION     5
#define PQC_ERR_DECRYPTION_FAILED       6
#define PQC_ERR_INVALID_INPUT           7
#define PQC_ERR_RANDOM_FAILURE          8
#define PQC_ERR_IO                      9
#define PQC_ERR_NULL_POINTER            10
#define PQC_ERR_INTERNAL                11

typedef struct PqcBuffer {
    uint8_t *data;
    size_t len;
} PqcBuffer;

void pqc_buffer_free(PqcBuffer *buffer);
const char *pqc_last_error(void);
const char *pqc_status_name(int32_t status);
const char *pqc_version(void);

/* Keys. algorithm may be NULL for the defaults (ML-KEM-768 and ML-DSA-65). */
int32_t pqc_generate_key_pair(const char *algorithm, PqcBuffer *public_key, PqcBuffer *private_key);
int32_t pqc_generate_signing_key_pair(const char *algorithm, PqcBuffer *public_key, PqcBuffer *private_key);
int32_t pqc_public_key_from_private(const char *private_key, PqcBuffer *public_key);
/* Writes "<public|private> <algorithm> <encryption|signing> <sha256 fingerprint>". */
int32_t pqc_key_info(const char *key, PqcBuffer *info);
/* format: "bytes" (versioned binary) or "raw" (standard encoding). */
int32_t pqc_export_key(const char *key, const char *format, PqcBuffer *exported);
/* format: "text", "bytes" or "raw". kind ("public"/"private") and algorithm are needed for "raw". */
int32_t pqc_import_key(const uint8_t *data, size_t data_len, const char *format,
                       const char *kind, const char *algorithm, PqcBuffer *key);

/* Public-key encryption (HPKE with ML-KEM or X-Wing, HKDF-SHA256, AES-256-GCM). */
int32_t pqc_encrypt(const uint8_t *data, size_t data_len, const char *public_key,
                    const uint8_t *context, size_t context_len, int32_t as_text, PqcBuffer *ciphertext);
/* Accepts binary or "pqct_..." text ciphertexts. */
int32_t pqc_decrypt(const uint8_t *ciphertext, size_t ciphertext_len, const char *private_key,
                    const uint8_t *context, size_t context_len, PqcBuffer *plaintext);
int32_t pqc_encrypt_file(const char *source, const char *destination, const char *public_key,
                         const uint8_t *context, size_t context_len);
/* The destination is only created if the whole file authenticates. */
int32_t pqc_decrypt_file(const char *source, const char *destination, const char *private_key,
                         const uint8_t *context, size_t context_len);

/* Signatures (ML-DSA, SLH-DSA). Context is at most 255 bytes. */
int32_t pqc_sign(const uint8_t *message, size_t message_len, const char *private_key,
                 const uint8_t *context, size_t context_len, PqcBuffer *signature);
/* Sets *valid to 1 or 0. Returns an error only for unusable keys or arguments. */
int32_t pqc_verify(const uint8_t *message, size_t message_len, const uint8_t *signature,
                   size_t signature_len, const char *public_key, const uint8_t *context,
                   size_t context_len, int32_t *valid);

/* Key establishment (replaces ECDH / X25519). */
int32_t pqc_encapsulate(const char *public_key, PqcBuffer *shared_secret, PqcBuffer *ciphertext);
int32_t pqc_decapsulate(const uint8_t *ciphertext, size_t ciphertext_len, const char *private_key,
                        PqcBuffer *shared_secret);

/* Symmetric helpers. */
int32_t pqc_derive_key(const uint8_t *secret, size_t secret_len, const uint8_t *salt, size_t salt_len,
                       const uint8_t *info, size_t info_len, size_t length, PqcBuffer *key);
int32_t pqc_symmetric_encrypt(const uint8_t *data, size_t data_len, const uint8_t *key, size_t key_len,
                              const uint8_t *aad, size_t aad_len, PqcBuffer *ciphertext);
int32_t pqc_symmetric_decrypt(const uint8_t *ciphertext, size_t ciphertext_len, const uint8_t *key,
                              size_t key_len, const uint8_t *aad, size_t aad_len, PqcBuffer *plaintext);
int32_t pqc_random_bytes(uint8_t *buffer, size_t len);
int32_t pqc_base64url_encode(const uint8_t *data, size_t data_len, PqcBuffer *text);
int32_t pqc_base64url_decode(const char *text, PqcBuffer *data);

#ifdef __cplusplus
}
#endif

#endif /* PQCKIT_H */
