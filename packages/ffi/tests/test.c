/* Exercises the C ABI. Build: see packages/ffi/README.md. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "pqckit.h"

#define CHECK(call) do { int32_t s_ = (call); if (s_ != PQC_OK) { \
    fprintf(stderr, "%s:%d %s failed: %s (%s)\n", __FILE__, __LINE__, #call, pqc_status_name(s_), pqc_last_error()); \
    return 1; } } while (0)

int main(void) {
    const char *message = "Hello, World!";
    PqcBuffer pub = {0}, priv = {0}, ct = {0}, pt = {0}, sig = {0}, info = {0};

    CHECK(pqc_generate_key_pair(NULL, &pub, &priv));
    assert(strncmp((const char *)pub.data, "pqpk_", 5) == 0);
    assert(strlen((const char *)priv.data) == priv.len);

    CHECK(pqc_encrypt((const uint8_t *)message, strlen(message), (const char *)pub.data, NULL, 0, 1, &ct));
    assert(strncmp((const char *)ct.data, "pqct_", 5) == 0);
    CHECK(pqc_decrypt(ct.data, ct.len, (const char *)priv.data, NULL, 0, &pt));
    assert(pt.len == strlen(message) && memcmp(pt.data, message, pt.len) == 0);
    pqc_buffer_free(&pt);

    /* Wrong context fails with a stable code and an empty output buffer. */
    int32_t status = pqc_decrypt(ct.data, ct.len, (const char *)priv.data, (const uint8_t *)"x", 1, &pt);
    assert(status == PQC_ERR_DECRYPTION_FAILED && pt.data == NULL && pt.len == 0);
    assert(strcmp(pqc_status_name(status), "DECRYPTION_FAILED") == 0);
    assert(strstr(pqc_last_error(), "decryption failed") != NULL);
    assert(strstr(pqc_last_error(), (const char *)priv.data + 5) == NULL);

    /* Key misuse and NULL arguments are rejected. */
    assert(pqc_encrypt((const uint8_t *)"x", 1, (const char *)priv.data, NULL, 0, 0, &ct) == PQC_ERR_WRONG_KEY_TYPE);
    assert(pqc_encrypt((const uint8_t *)"x", 1, NULL, NULL, 0, 0, &pt) == PQC_ERR_NULL_POINTER);
    assert(pqc_encrypt(NULL, 5, (const char *)pub.data, NULL, 0, 0, &pt) == PQC_ERR_NULL_POINTER);
    assert(pqc_generate_key_pair("RSA-2048", &info, &info) == PQC_ERR_UNSUPPORTED_ALGORITHM);

    CHECK(pqc_key_info((const char *)priv.data, &info));
    assert(strncmp((const char *)info.data, "private ML-KEM-768 encryption ", 30) == 0);
    pqc_buffer_free(&info);

    /* Shared secret. */
    PqcBuffer ss1 = {0}, kem_ct = {0}, ss2 = {0};
    CHECK(pqc_encapsulate((const char *)pub.data, &ss1, &kem_ct));
    CHECK(pqc_decapsulate(kem_ct.data, kem_ct.len, (const char *)priv.data, &ss2));
    assert(ss1.len == 32 && memcmp(ss1.data, ss2.data, 32) == 0);

    PqcBuffer key = {0}, sealed = {0}, opened = {0};
    CHECK(pqc_derive_key(ss1.data, ss1.len, NULL, 0, (const uint8_t *)"session", 7, 32, &key));
    CHECK(pqc_symmetric_encrypt((const uint8_t *)"ping", 4, key.data, key.len, NULL, 0, &sealed));
    CHECK(pqc_symmetric_decrypt(sealed.data, sealed.len, key.data, key.len, NULL, 0, &opened));
    assert(opened.len == 4 && memcmp(opened.data, "ping", 4) == 0);
    pqc_buffer_free(&ss1); pqc_buffer_free(&ss2); pqc_buffer_free(&kem_ct);
    pqc_buffer_free(&key); pqc_buffer_free(&sealed); pqc_buffer_free(&opened);

    /* Signatures. */
    PqcBuffer spub = {0}, spriv = {0};
    CHECK(pqc_generate_signing_key_pair(NULL, &spub, &spriv));
    CHECK(pqc_sign((const uint8_t *)message, strlen(message), (const char *)spriv.data, NULL, 0, &sig));
    assert(sig.len == 3309);
    int32_t valid = -1;
    CHECK(pqc_verify((const uint8_t *)message, strlen(message), sig.data, sig.len, (const char *)spub.data, NULL, 0, &valid));
    assert(valid == 1);
    CHECK(pqc_verify((const uint8_t *)"other", 5, sig.data, sig.len, (const char *)spub.data, NULL, 0, &valid));
    assert(valid == 0);

    pqc_buffer_free(&pub); pqc_buffer_free(&priv); pqc_buffer_free(&ct);
    pqc_buffer_free(&sig); pqc_buffer_free(&spub); pqc_buffer_free(&spriv);
    pqc_buffer_free(&sig); /* double free is a no-op */
    pqc_buffer_free(NULL);
    printf("pqckit %s: C ABI tests passed\n", pqc_version());
    return 0;
}
