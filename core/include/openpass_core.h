#ifndef OPENPASS_CORE_H
#define OPENPASS_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OP_STATUS_OK 0
#define OP_STATUS_INVALID_ARGUMENT 1
#define OP_STATUS_WRONG_THREAD 2
#define OP_STATUS_REENTRANT 3
#define OP_STATUS_CALLBACK_FAILED 4
#define OP_STATUS_UNTRUSTED_WRITER 5
#define OP_STATUS_INVALID_SIGNATURE 6
#define OP_STATUS_MALFORMED 7
#define OP_STATUS_LIMIT_EXCEEDED 8
#define OP_STATUS_INVALID_STATE 9
#define OP_STATUS_MISSING_RECIPIENT 10
#define OP_STATUS_INVALID_STANZA 11
#define OP_STATUS_DECRYPTION_FAILED 12
#define OP_STATUS_ENCRYPTION_FAILED 13
#define OP_STATUS_VAULT_ID_MISMATCH 14
#define OP_STATUS_INTERNAL_ERROR 15
#define OP_STATUS_PANIC 16
#define OP_STATUS_UNSUPPORTED_VERSION 17
#define OP_STATUS_INVALID_RECORD 18

#define OP_UUID_BYTES 16
#define OP_ED25519_PUBLIC_KEY_BYTES 32
#define OP_ED25519_SIGNING_KEY_BYTES 32
#define OP_MLKEM768_PUBLIC_KEY_BYTES 1184
#define OP_MLKEM768_CIPHERTEXT_BYTES 1088
#define OP_P256_PUBLIC_KEY_BYTES 65
#define OP_HYBRID_SHARED_SECRET_BYTES 32
#define OP_WRAPPED_DEK_BYTES 48
#define OP_HYBRID_STANZA_BYTES 2462

typedef int32_t OpStatus;
typedef struct OpCore OpCore;

typedef struct OpBuffer {
    uint8_t *data;
    size_t length;
} OpBuffer;

typedef struct OpHybridPublicMaterial {
    uint8_t *mlkem_ciphertext;
    size_t mlkem_ciphertext_length;
    uint8_t *mlkem_public_key;
    size_t mlkem_public_key_length;
    uint8_t *p256_ciphertext;
    size_t p256_ciphertext_length;
    uint8_t *p256_public_key;
    size_t p256_public_key_length;
} OpHybridPublicMaterial;

typedef struct OpHybridInput {
    const uint8_t *mlkem_ciphertext;
    size_t mlkem_ciphertext_length;
    const uint8_t *mlkem_public_key;
    size_t mlkem_public_key_length;
    const uint8_t *p256_ciphertext;
    size_t p256_ciphertext_length;
    const uint8_t *p256_public_key;
    size_t p256_public_key_length;
} OpHybridInput;

typedef struct OpHybridSecrets {
    uint8_t *mlkem_shared_secret;
    size_t mlkem_shared_secret_length;
    uint8_t *p256_shared_secret;
    size_t p256_shared_secret_length;
} OpHybridSecrets;

typedef OpStatus (*OpEncapsulateCallback)(
    void *context,
    const uint8_t *vault_id,
    const uint8_t *recipient_id,
    OpHybridPublicMaterial public_material,
    OpHybridSecrets secrets);

typedef OpStatus (*OpDecapsulateCallback)(
    void *context,
    const uint8_t *vault_id,
    const uint8_t *recipient_id,
    OpHybridInput input,
    OpHybridSecrets secrets);

typedef OpStatus (*OpTrustedWriterCallback)(
    void *context,
    const uint8_t *writer_device_id,
    uint8_t *public_key,
    size_t public_key_length);

typedef struct OpCallbacks {
    void *context;
    OpEncapsulateCallback encapsulate;
    OpDecapsulateCallback decapsulate;
    OpTrustedWriterCallback trusted_writer;
} OpCallbacks;

const char *op_status_message(OpStatus status);

OpStatus op_core_create(OpCallbacks callbacks, OpCore **output);
OpStatus op_core_destroy(OpCore *core);
OpStatus op_core_create_vault(OpCore *core, const uint8_t *vault_id);

OpStatus op_core_seal(
    OpCore *core,
    const uint8_t *writer_device_id,
    const uint8_t *recipient_id,
    const uint8_t *writer_signing_key,
    OpBuffer *output);

OpStatus op_core_open(
    OpCore *core,
    const uint8_t *encoded,
    size_t encoded_length,
    const uint8_t *expected_vault_id,
    const uint8_t *recipient_id);

void op_buffer_free(OpBuffer *buffer);

#ifdef OPENPASS_FFI_TEST_FIXTURES
OpStatus op_core_test_panic(void);
OpStatus op_core_test_active_panic(OpCore *core);
#endif

#ifdef __cplusplus
}
#endif

#endif
