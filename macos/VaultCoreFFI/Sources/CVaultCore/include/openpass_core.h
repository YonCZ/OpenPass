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
#define OP_STATUS_GRANT_EXPIRED 19
#define OP_STATUS_PROJECT_DENIED 20
#define OP_STATUS_RECORD_DENIED 21
#define OP_STATUS_RECORD_NOT_FOUND 22
#define OP_STATUS_RECORD_ALREADY_EXISTS 23
#define OP_STATUS_RECORD_DELETED 24
#define OP_STATUS_STALE_REVISION 25
#define OP_STATUS_CONFLICT_NOT_FOUND 26
#define OP_STATUS_INVALID_RESOLUTION 27
#define OP_STATUS_REVISION_ROLLBACK 28
#define OP_STATUS_AGENT_DENIED 29
#define OP_STATUS_AGENT_TRANSPORT_FAILURE 30
#define OP_STATUS_AGENT_REDIRECT_REFUSED 31
#define OP_STATUS_AGENT_INVALID_RESPONSE 32
#define OP_STATUS_AGENT_AUDIT_FAILURE 33
#define OP_STATUS_STORAGE_FAILURE 34
#define OP_STATUS_INVALID_STORAGE_CONFIG 35
#define OP_STATUS_AGENT_RECORD_MISSING 36

#define OP_VAULT_STORAGE_PATH_MAX_BYTES 4096

#define OP_SECRET_KIND_ENV 0
#define OP_SECRET_KIND_API_KEY 1
#define OP_SECRET_KIND_LOGIN 2
#define OP_SECRET_KIND_NOTE 3

#define OP_CONFLICT_REASON_CONCURRENT_EDIT 0
#define OP_CONFLICT_REASON_NAME_COLLISION 1
#define OP_CONFLICT_KEEP_CURRENT 0
#define OP_CONFLICT_USE_COMPETING 1

#define OP_UUID_BYTES 16
#define OP_ED25519_PUBLIC_KEY_BYTES 32
#define OP_ED25519_SIGNATURE_BYTES 64
#define OP_SIGNATURE_MESSAGE_BYTES 32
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

typedef struct OpRecordMutation {
    uint8_t id[OP_UUID_BYTES];
    uint64_t revision;
} OpRecordMutation;

typedef struct OpRecordInput {
    const uint8_t *url;
    size_t url_length;
    const uint8_t *username;
    size_t username_length;
    const uint8_t *notes;
    size_t notes_length;
} OpRecordInput;

typedef struct OpRecordMetadata {
    uint8_t id[OP_UUID_BYTES];
    OpBuffer project;
    OpBuffer name;
    uint32_t kind;
    OpBuffer url;
    OpBuffer username;
    uint64_t modified;
    uint64_t revision;
} OpRecordMetadata;

typedef struct OpRecordList {
    OpRecordMetadata *items;
    size_t length;
} OpRecordList;

typedef struct OpAgentHeader {
    const uint8_t *name;
    size_t name_length;
    const uint8_t *value;
    size_t value_length;
} OpAgentHeader;

typedef struct OpAgentResponse {
    uint16_t status;
    OpBuffer body;
    OpBuffer missing_project;
    OpBuffer missing_record;
    uint32_t missing_kind;
} OpAgentResponse;

typedef struct OpAgentRecordBinding {
    OpBuffer project;
    OpBuffer record;
} OpAgentRecordBinding;

typedef struct OpAgentRequestPlan {
    OpBuffer service;
    OpBuffer operation;
    OpBuffer origin;
    OpBuffer target;
    OpBuffer method;
    OpAgentRecordBinding *records;
    size_t record_count;
    uint8_t headers_digest[32];
    uint8_t body_digest[32];
    uint8_t request_digest[32];
} OpAgentRequestPlan;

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

typedef OpStatus (*OpAuthorizeCallback)(
    void *context,
    const uint8_t *project,
    size_t project_length,
    const uint8_t *name,
    size_t name_length,
    uint64_t now);

typedef OpStatus (*OpClockCallback)(void *context, uint64_t *now);

typedef OpStatus (*OpSignCallback)(
    void *context,
    const uint8_t *writer_device_id,
    const uint8_t *message,
    size_t message_length,
    uint8_t *signature,
    size_t signature_length);

typedef OpStatus (*OpRevisionCallback)(
    void *context,
    const uint8_t *vault_id,
    const uint8_t *writer_device_id,
    uint64_t revision);

typedef OpStatus (*OpMergeRevisionCallback)(
    void *context,
    const uint8_t *vault_id,
    const uint8_t *remote_writer_device_id,
    uint64_t remote_revision,
    uint64_t merged_revision);

typedef struct OpCallbacks {
    void *context;
    OpEncapsulateCallback encapsulate;
    OpDecapsulateCallback decapsulate;
    OpTrustedWriterCallback trusted_writer;
    OpAuthorizeCallback authorize;
    OpClockCallback clock;
    OpSignCallback sign;
    OpRevisionCallback preflight_revision;
    OpRevisionCallback commit_revision;
    OpMergeRevisionCallback preflight_merge;
    OpMergeRevisionCallback commit_merge;
} OpCallbacks;

const char *op_status_message(OpStatus status);

OpStatus op_vault_storage_save(
    const uint8_t *sync_dir,
    size_t sync_dir_length,
    const uint8_t *backup_dir,
    size_t backup_dir_length,
    const uint8_t *encoded,
    size_t encoded_length);

OpStatus op_vault_storage_load_maybe(
    const uint8_t *sync_dir,
    size_t sync_dir_length,
    const uint8_t *backup_dir,
    size_t backup_dir_length,
    OpBuffer *output);

size_t op_vault_storage_backup_count(void);

OpStatus op_core_create(
    const uint8_t *device_id,
    OpCallbacks callbacks,
    OpCore **output);
OpStatus op_core_destroy(OpCore *core);
OpStatus op_core_create_vault(OpCore *core, const uint8_t *vault_id);

OpStatus op_core_seal(
    OpCore *core,
    const uint8_t *recipient_id,
    OpBuffer *output);

OpStatus op_core_seal_recipients(
    OpCore *core,
    const uint8_t *recipients,
    size_t recipient_count,
    OpBuffer *output);

OpStatus op_core_commit_pending(OpCore *core);
OpStatus op_core_discard_pending(OpCore *core);

OpStatus op_core_open(
    OpCore *core,
    const uint8_t *encoded,
    size_t encoded_length,
    const uint8_t *expected_vault_id,
    const uint8_t *recipient_id);

OpStatus op_core_open_recipients(
    OpCore *core,
    const uint8_t *encoded,
    size_t encoded_length,
    const uint8_t *expected_vault_id,
    const uint8_t *recipients,
    size_t recipient_count);

OpStatus op_core_merge(
    OpCore *core,
    const uint8_t *encoded,
    size_t encoded_length,
    const uint8_t *expected_vault_id,
    const uint8_t *opening_recipient_id,
    const uint8_t *retained_recipients,
    size_t retained_recipient_count,
    OpBuffer *output);

OpStatus op_core_record_create(
    OpCore *core,
    const uint8_t *project,
    size_t project_length,
    const uint8_t *name,
    size_t name_length,
    uint32_t kind,
    const uint8_t *value,
    size_t value_length,
    const OpRecordInput *input,
    OpRecordMutation *output);

OpStatus op_core_record_update(
    OpCore *core,
    const uint8_t *record_id,
    uint64_t base_revision,
    const uint8_t *value,
    size_t value_length,
    const OpRecordInput *input,
    OpRecordMutation *output);

OpStatus op_core_record_delete(
    OpCore *core,
    const uint8_t *record_id,
    uint64_t base_revision,
    OpRecordMutation *output);

OpStatus op_core_record_resolve(
    OpCore *core,
    const uint8_t *record_id,
    uint32_t reason,
    const uint8_t *competing_record_id,
    uint32_t resolution,
    OpRecordMutation *output);

OpStatus op_core_record_get(
    OpCore *core,
    const uint8_t *record_id,
    OpRecordMetadata *output);

OpStatus op_core_record_list(
    OpCore *core,
    const uint8_t *project,
    size_t project_length,
    OpRecordList *output);

OpStatus op_core_palette_metadata(
    OpCore *core,
    OpRecordList *output);

OpStatus op_core_configure_agent_audit(
    OpCore *core,
    const uint8_t *path,
    size_t path_length);

OpStatus op_core_register_github(
    OpCore *core,
    const uint8_t *project,
    size_t project_length,
    const uint8_t *record,
    size_t record_length);

OpStatus op_core_register_rest(
    OpCore *core,
    const uint8_t *alias,
    size_t alias_length,
    const uint8_t *origin,
    size_t origin_length,
    const uint8_t *project,
    size_t project_length);

OpStatus op_core_agent_plan(
    OpCore *core,
    const uint8_t *service,
    size_t service_length,
    const uint8_t *method,
    size_t method_length,
    const uint8_t *path,
    size_t path_length,
    const OpAgentHeader *headers,
    size_t header_count,
    const uint8_t *body,
    size_t body_length,
    OpAgentRequestPlan *output);

OpStatus op_core_agent_execute(
    OpCore *core,
    const uint8_t *service,
    size_t service_length,
    const uint8_t *method,
    size_t method_length,
    const uint8_t *path,
    size_t path_length,
    const OpAgentHeader *headers,
    size_t header_count,
    const uint8_t *body,
    size_t body_length,
    OpAgentResponse *output);

OpStatus op_core_agent_injected_use_once(
    OpCore *core,
    const uint8_t *service,
    size_t service_length,
    const uint8_t *method,
    size_t method_length,
    const uint8_t *path,
    size_t path_length,
    const OpAgentHeader *headers,
    size_t header_count,
    const uint8_t *body,
    size_t body_length,
    const uint8_t *expected_request_digest,
    const uint8_t *project,
    size_t project_length,
    const uint8_t *record,
    size_t record_length,
    const uint8_t *secret,
    size_t secret_length,
    OpAgentResponse *output);

void op_agent_request_plan_free(OpAgentRequestPlan *plan);
void op_agent_response_free(OpAgentResponse *response);
void op_record_metadata_free(OpRecordMetadata *metadata);
void op_record_list_free(OpRecordList *list);
void op_buffer_free(OpBuffer *buffer);

#ifdef OPENPASS_FFI_TEST_FIXTURES
OpStatus op_core_test_panic(void);
OpStatus op_core_test_active_panic(OpCore *core);
size_t op_core_test_agent_transport_count(void);
#endif

#ifdef __cplusplus
}
#endif

#endif
