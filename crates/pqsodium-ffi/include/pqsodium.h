#ifndef PQSODIUM_H
#define PQSODIUM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PQSODIUM_OK                0
#define PQSODIUM_ERR_INVALID_INPUT -1
#define PQSODIUM_ERR_AUTH_FAILED   -2
#define PQSODIUM_ERR_UNSUPPORTED   -3
#define PQSODIUM_ERR_INTERNAL      -4

typedef struct PqBuffer {
    uint8_t *data;
    size_t len;
} PqBuffer;

void pqsodium_buffer_free(PqBuffer buf);

int32_t pqsodium_keygen_encryption(PqBuffer *pk_out, PqBuffer *sk_out);
int32_t pqsodium_keygen_signing(PqBuffer *pk_out, PqBuffer *sk_out);

int32_t pqsodium_encrypt(
    const uint8_t *pt_ptr, size_t pt_len,
    const uint8_t *pk_ptr, size_t pk_len,
    const uint8_t *aad_ptr, size_t aad_len,
    PqBuffer *out
);

int32_t pqsodium_decrypt(
    const uint8_t *ct_ptr, size_t ct_len,
    const uint8_t *sk_ptr, size_t sk_len,
    const uint8_t *aad_ptr, size_t aad_len,
    PqBuffer *out
);

int32_t pqsodium_sign(
    const uint8_t *msg_ptr, size_t msg_len,
    const uint8_t *sk_ptr, size_t sk_len,
    PqBuffer *out
);

int32_t pqsodium_verify(
    const uint8_t *msg_ptr, size_t msg_len,
    const uint8_t *sig_ptr, size_t sig_len,
    const uint8_t *pk_ptr, size_t pk_len
);

#ifdef __cplusplus
}
#endif

#endif /* PQSODIUM_H */
