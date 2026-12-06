# Core C ABI and Swift fixture package

This slice contains a development C ABI in `core/include/openpass_core.h` and a SwiftPM wrapper in `macos/VaultCoreFFI`. Rust owns vault records and encrypted envelopes. Host callbacks supply authorization, time, signing, revision checks and hybrid key material. This is not a production key provider or broker and must not hold real secrets.

## Operations and ownership

| Function | Result and ownership |
| :--- | :--- |
| `op_status_message(status)` | Returns a static, NUL-terminated status string. The caller must not free it. Unknown values return `"unknown status"`. |
| `op_core_create(device_id, callbacks, output)` | Creates an opaque `OpCore` with the broker's fixed 16-byte device UUID. The seven ordinary callbacks are required. Merge also requires `validate_and_advance_merge`. On success, the caller owns `*output`. On failure, `*output` is null. |
| `op_core_destroy(core)` | Frees a live handle and its records. Null is a no-op. A raw non-null handle must be destroyed exactly once on its creating thread. |
| `op_core_create_vault(core, vault_id)` | Creates empty records with the supplied vault UUID and fixed device identity. It returns `OP_STATUS_INVALID_STATE` if this handle already has new or opened state. |
| `op_core_seal(core, recipient_id, output)` | Seals current records for one recipient through the one-item wrapper. It validates and advances the stored revision before returning encrypted envelope bytes in an owned `OpBuffer`. Output starts empty and stays empty on failure. |
| `op_core_seal_recipients(core, recipients, count, output)` | Seals for a borrowed array of 16-byte recipient UUIDs. Empty sets are rejected. UUIDs are deduplicated and limited to 16 unique recipients before any KEM callback. The caller retains ownership of the input array. |
| `op_core_open(core, encoded, length, expected_vault_id, recipient_id)` | Verifies, decrypts and validates an envelope before adopting its records. Existing state stays unchanged on every failure. Rollback validation and advancement run after authenticated payload decoding and before adoption. This is the one-item open wrapper. |
| `op_core_open_recipients(core, encoded, length, expected_vault_id, recipients, count)` | Parses, trusts and verifies the envelope once, then tries a deduplicated, bounded recipient list. Missing stanzas advance to the next candidate without repeating trust or signature checks. Other failures stop the operation without adoption. |
| `op_core_merge(core, encoded, length, expected_vault_id, opening_recipient_id, retained_recipients, retained_count, output)` | Authenticates and decrypts once through `opening_recipient_id`, validates its records, computes the existing deterministic merge, and seals once to the complete retained list. Opening identity is independent of retained order and availability. It then validates the remote and merged revisions together, adopts records, and returns only encrypted bytes. Every failure before revision advancement leaves records, revision state and output unchanged. |
| `op_core_record_create(core, project, project_length, name, name_length, kind, value, value_length, input, output)` | Creates an authorized record and returns its UUID and resulting vault revision in `OpRecordMutation`. Text, secret and optional `OpRecordInput` fields are borrowed UTF-8 bytes. A null `input` creates no URL or username and empty notes. |
| `op_core_record_update(core, record_id, base_revision, value, value_length, input, output)` | Updates a secret after authorization and a matching `base_revision`, then returns its UUID and resulting revision. Null `input` preserves metadata. A non-null input replaces URL, username and notes together. |
| `op_core_record_delete(...)` | Creates a tombstone after authorization and a matching `base_revision`, then returns its UUID and resulting revision. |
| `op_core_record_resolve(...)` | Resolves a selected conflict with `keep_current` or `use_competing`, then returns the current record UUID and resulting revision. |
| `op_core_record_get(core, record_id, output)` | Returns authorized record metadata in an owned `OpRecordMetadata`. Call `op_record_metadata_free` exactly once after success or failure. |
| `op_core_record_list(core, project, length, output)` | Returns authorized, live record metadata in an owned `OpRecordList`. Denied records are omitted. Call `op_record_list_free` exactly once after success or failure. |
| `op_core_with_secret(core, record_id, context, callback)` | Authorizes access and synchronously invokes `callback` with borrowed UTF-8 secret bytes. It returns no secret buffer. A failed callback returns `OP_STATUS_CALLBACK_FAILED`. |
| `op_core_configure_agent_audit(core, path, length)` | Replaces the initial empty in-memory sink with one `PersistentAuditLog`. Call it once before service registration or agent execution. Missing parent directories are created with mode `0700` and the file with mode `0600` on Unix. Existing chains are verified and retained; setup writes no event. Invalid paths, corrupt chains and storage failures leave the current sink unchanged. Only the trusted host calls it. |
| `op_core_register_github(core, project, length, record, length)` | Registers the fixed GitHub service bound to one project and record name. Its gateway clones the core's shared sink and preserves its own service configuration. It never stores the record value and rejects duplicate registration. Only the trusted host calls it. |
| `op_core_agent_execute(core, service, operation, pairs, body, output)` | Executes the registered typed route after `trusted_now` and exact-grant authorization. Unknown services go through `reject_unknown_service` with the same shared sink. Callers cannot supply a project, record, origin, URL, method, header or audit path. Invalid inputs and denials make no transport call and leave output empty. |
| `op_agent_response_free(response)` | Clears HTTP status and frees sanitized body text. Null is a no-op. Call it once after every agent execution attempt. |
| `op_record_metadata_free(metadata)` | Clears the structure and frees its metadata strings. Null is a no-op. |
| `op_record_list_free(list)` | Clears the structure and frees all items and metadata strings. Null is a no-op. |
| `op_buffer_free(buffer)` | Clears the structure and frees an envelope returned by a seal or merge operation. Null is a no-op. Each returned allocation must be freed exactly once. |

All output structures start with zero ids, zero revisions, null pointers and zero lengths. This also holds on validation, authorization, callback, stale-revision and rollback failures. Empty lists return a null item pointer and zero length. Agent responses additionally start with HTTP status zero. Only successful execution returns status 100 through 599 and sanitized body text.

Every owned `OpBuffer`, `OpRecordList` and browser candidate array originates as a Rust `Box<[T]>` whose allocation layout exactly matches its exported length. Their destructors rebuild that same boxed-slice layout after freeing nested fields; callers must not alter pointers or lengths, substitute allocations, or free individual array items. Empty exports have null data pointers. `OpRecordMetadata`, record lists, browser candidate lists and agent responses own their nested buffers through their respective destructors.

`OpRecordInput` contains borrowed pointer/length pairs for `url`, `username` and `notes`. Within a non-null structure, a null field pointer with zero length means no URL or username, or empty notes; a null pointer with nonzero length is invalid. This makes a fully null-field structure useful for clearing metadata on update. Non-null field pointers may describe empty UTF-8 strings. Login URLs are optional, but a supplied URL must satisfy the same HTTPS origin parser used by browser matching and may not exceed 2,048 bytes. Login usernames are limited to 1,024 bytes. URL normalization checks the stored URL; it does not rewrite its path, explicit port or spelling. Notes are never returned by metadata or browser APIs.

Agent execution accepts at most 32 argument pairs. Service and operation inputs are limited to 64 and 128 UTF-8 bytes. Argument names and values are limited to 1,024 bytes, although route validation can impose tighter rules. Bodies are limited to 65,536 bytes. Every size is checked before decoded strings are allocated, and duplicate pairs fail before transport. `OpAgentResponse` has no URL, redirect location, response header, project, record, raw error or audit field. [AGENT_HTTP.md](AGENT_HTTP.md) specifies the shared route and scrubbing behavior.

`CoreState` owns one `SharedAudit`, backed by `Rc<RefCell<dyn AuditSink>>` on its confined thread. Every gateway and unknown-service rejection uses that sink. Persistent setup checks that it can encode and write the current chain before configuration succeeds. Every request also checks readiness and capacity before record authorization or transport. A reopen verifies all hashes and continues after the last sequence number. The C ABI has no event export, so inspection belongs to trusted core or host tests rather than XPC clients.

`OpRecordMetadata` contains only `id`, `project`, `name`, `kind`, optional `url`, optional `username`, `modified` and vault `revision`. It never contains `value`, `notes`, deleted bodies, competing conflict bodies or version vectors. No C function returns a vault DEK, deterministic CBOR, payload bytes, or a secret `String` or `Data`. No record call accepts a `Policy`, grant, timestamp, device identity or Ed25519 signing seed.

`op_core_with_secret` is the only plaintext read operation. Its pointer remains valid only during the callback. Callers must not retain it. Copying the bytes into Swift `String`, `Data`, another buffer or a log moves that copy beyond Rust's wiping. Swift exposes this operation as `withRecordSecret` with an `UnsafeRawBufferPointer` closure and no plaintext return value.

The caller must provide readable input storage for the full stated length and writable output storage with C-compatible alignment. Rust cannot verify the actual allocation behind a raw pointer. Callers must not pass dangling, misaligned, forged or already-freed pointers. Record text and secret inputs above 4 MiB return `OP_STATUS_LIMIT_EXCEEDED`; invalid UTF-8 returns `OP_STATUS_INVALID_ARGUMENT`. Explicit lengths preserve embedded U+0000 characters, and empty UTF-8 inputs retain zero length. The Swift wrapper passes the entire UTF-8 representation rather than a NUL-terminated C string.

`OpCore` is confined to the thread that created it. Calls from another thread return `OP_STATUS_WRONG_THREAD`. Reentrant calls on a handle already executing an operation return `OP_STATUS_REENTRANT`, including calls made by a secret callback. The Swift wrapper has the same restriction. Its `close()` method clears its local handle after success, so repeated `close()` calls do not destroy the Rust handle twice.

C entry points catch Rust panics. The release profile uses `panic = "unwind"` so this containment remains available outside tests. Activity state resets on normal returns, errors and unwinds, so the handle remains usable and destructible after `OP_STATUS_PANIC`. Panics must never unwind through a host callback into Rust.

## Trusted callbacks

`OpCallbacks` contains one unowned `context` pointer, seven function pointers required for ordinary operations, and `validate_and_advance_merge` for merge. The core copies the structure at creation. The context and callback functions must remain valid until `op_core_destroy` returns. Rust invokes callbacks synchronously on the creating thread and never retains callback arguments after the callback returns. Ordinary seal and open never call the merge revision callback.

A callback must return `OP_STATUS_OK` only after completely filling every output. Hybrid and signer failures return `OP_STATUS_CALLBACK_FAILED`. A failed trusted-writer lookup or unusable Ed25519 public key returns `OP_STATUS_UNTRUSTED_WRITER`. Authorization accepts only `OK`, `GRANT_EXPIRED`, `PROJECT_DENIED` and `RECORD_DENIED` as deliberate decisions; any other nonzero result maps to `CALLBACK_FAILED`. The revision callback may return `REVISION_ROLLBACK`; other failures map to `CALLBACK_FAILED`. The Swift bridge maps `KeychainStoreError.revisionRegression` to `REVISION_ROLLBACK` and other persistence errors to `CALLBACK_FAILED`. Status messages never include callback-provided text.

| Callback | Inputs owned by Rust | Outputs owned and initialized by Rust |
| :--- | :--- | :--- |
| `encapsulate` | Vault UUID and recipient UUID | ML-KEM ciphertext and public key, P-256 ciphertext and public key, and two shared-secret buffers |
| `decapsulate` | Vault and recipient UUIDs, plus all stanza ciphertext and public-key fields | Two shared-secret buffers |
| `trusted_writer` | Writer UUID from the signed envelope | One 32-byte Ed25519 public key |
| `authorize` | Borrowed project and name UTF-8 bytes, plus broker time | An authorization status |
| `clock` | No caller-supplied time | One `uint64_t` timestamp |
| `sign` | Fixed writer UUID and the 32-byte signature digest | One 64-byte Ed25519 signature |
| `validate_and_advance` | Vault UUID and decoded or current revision | One atomic high-water-mark check and update, rollback or callback failure |
| `validate_and_advance_merge` | Vault UUID, authenticated remote revision, and merged revision | One locked remote regression check and merged high-water-mark update, rollback or callback failure |

Each shared-secret output has a fixed length of 32 bytes. Rust stores both in `Zeroizing` arrays, uses them in `combine_hybrid_secrets`, and wipes its arrays when they leave scope. A successful callback must not write beyond an output or retain a borrowed pointer. A failed callback may have written partial data, so Rust wipes the secret buffers on that path too. The host remains responsible for copies it makes in its own language or allocator.

The signing callback receives `SHA-256("LVLT-SIG-v1" || header || ciphertext)`. `format::seal_with_signer` also exposes this boundary to Rust signer implementations. `format::seal` retains its existing `SigningKey` API, and the deterministic envelope vector is unchanged.

During open, `format::open` and `format::open_recipients` parse the envelope, check the expected vault UUID, call `trusted_writer`, and verify the Ed25519 signature before selecting or unwrapping a stanza. Candidate opens share one authenticated envelope; only missing-recipient outcomes advance to another stanza attempt. Rejected writers and invalid signatures do not call `decapsulate` or advance revision state. After authenticated decryption, `VaultRecords::from_payload` validates record structure before rollback callbacks and adoption.

Seal creates and encodes the complete envelope, then invokes `validate_and_advance` exactly once. It returns bytes only after that callback succeeds. Failure discards the encoded envelope and returns empty output. Open likewise invokes the callback exactly once after authenticated payload decoding and before adoption. The callback must perform its revision check and update as one locked operation. The fixture callback is only a test double.

Merge invokes `validate_and_advance_merge` only after one remote authentication, one authenticated decryption, record validation, deterministic merge and one successful retained-recipient sealing pass. The opening recipient is supplied separately and is not selected by walking the retained list, so a locally decryptable later recipient works when an earlier retained recipient is public-only. The callback rejects a remote revision below the stored revision and advances once to `max(local_revision, remote_revision) + 1`. The comparison and write belong in one host lock. A failed callback discards the encrypted output and does not adopt records. A later disk failure cannot undo adoption or revision advancement, so `SerializedVault` requires reload after its write closure fails.

No merge function returns CBOR, a payload, a DEK or recipient private material. The borrowed list contains only public recipient UUIDs. Each hybrid callback receives the UUID for its current operation. The Swift `HybridCryptographyRegistry` uses that UUID to select a provider and fails unknown recipients instead of substituting another provider.

## Hybrid stanza encoding

Hybrid stanza payloads have a deterministic 2,462-byte encoding. Integers are big-endian. P-256 fields hold ANSI X9.63 uncompressed public points. The P-256 ciphertext field contains the ephemeral public point produced by the host's key-agreement operation. CryptoKit exposes this representation as `x963Representation`.

| Field | Size in bytes |
| :--- | ---: |
| Version, fixed to `1` | 2 |
| ML-KEM-768 ciphertext length, fixed to `1088` | 2 |
| ML-KEM-768 ciphertext | 1088 |
| ML-KEM-768 public-key length, fixed to `1184` | 2 |
| ML-KEM-768 public key | 1184 |
| P-256 ciphertext length, fixed to `65` | 2 |
| P-256 ciphertext | 65 |
| P-256 public-key length, fixed to `65` | 2 |
| P-256 public key | 65 |
| Wrapped-DEK length, fixed to `48` | 2 |
| ChaCha20-Poly1305 wrapped DEK, including its tag | 48 |

The decoder rejects truncation, oversized payload, versions other than `1`, invalid lengths, arithmetic overflow and trailing bytes. The complete stanza remains below the envelope's 4,096-byte per-stanza limit. Envelope input to `op_core_open` must not exceed `MAX_ENVELOPE_BYTES`, currently 8,454,572 bytes.

Rust combines the two host-produced shared secrets with `crypto::combine_hybrid_secrets`. It wraps and unwraps the DEK with `crypto::wrap_dek_hybrid` and `crypto::unwrap_dek_hybrid`, using the existing stanza AAD and a zero nonce. The host never receives the resulting KEK or DEK.

## Status values

| Value | Name | Meaning |
| ---: | :--- | :--- |
| 0 | `OP_STATUS_OK` | Success |
| 1 | `OP_STATUS_INVALID_ARGUMENT` | Null, invalid enum value or invalid UTF-8 argument |
| 2 | `OP_STATUS_WRONG_THREAD` | Handle used outside its creating thread |
| 3 | `OP_STATUS_REENTRANT` | Handle used by a callback during an active operation |
| 4 | `OP_STATUS_CALLBACK_FAILED` | Trusted callback rejected or failed |
| 5 | `OP_STATUS_UNTRUSTED_WRITER` | Missing, rejected or malformed trusted writer key |
| 6 | `OP_STATUS_INVALID_SIGNATURE` | Ed25519 verification failed |
| 7 | `OP_STATUS_MALFORMED` | Invalid envelope or payload encoding |
| 8 | `OP_STATUS_LIMIT_EXCEEDED` | Data or revision arithmetic exceeds a limit |
| 9 | `OP_STATUS_INVALID_STATE` | Missing state or an attempted create-vault replacement |
| 10 | `OP_STATUS_MISSING_RECIPIENT` | No stanza matches the recipient |
| 11 | `OP_STATUS_INVALID_STANZA` | Hybrid stanza validation failed |
| 12 | `OP_STATUS_DECRYPTION_FAILED` | DEK unwrap or payload authentication failed |
| 13 | `OP_STATUS_ENCRYPTION_FAILED` | Encryption failed |
| 14 | `OP_STATUS_VAULT_ID_MISMATCH` | Envelope and expected payload UUID differ |
| 15 | `OP_STATUS_INTERNAL_ERROR` | Unclassified internal failure |
| 16 | `OP_STATUS_PANIC` | Rust panic contained at the ABI boundary |
| 17 | `OP_STATUS_UNSUPPORTED_VERSION` | Envelope or hybrid stanza version is unsupported |
| 18 | `OP_STATUS_INVALID_RECORD` | Record validation failed |
| 19 | `OP_STATUS_GRANT_EXPIRED` | The matching grant expired at broker time |
| 20 | `OP_STATUS_PROJECT_DENIED` | The broker denied project access |
| 21 | `OP_STATUS_RECORD_DENIED` | The broker denied exact record access |
| 22 | `OP_STATUS_RECORD_NOT_FOUND` | No live record has the requested UUID |
| 23 | `OP_STATUS_RECORD_ALREADY_EXISTS` | A live record already uses the project and name |
| 24 | `OP_STATUS_RECORD_DELETED` | The requested mutation targets a tombstone |
| 25 | `OP_STATUS_STALE_REVISION` | The base revision differs from the current vault revision |
| 26 | `OP_STATUS_CONFLICT_NOT_FOUND` | The selected conflict is absent |
| 27 | `OP_STATUS_INVALID_RESOLUTION` | The selected resolution is invalid |
| 28 | `OP_STATUS_REVISION_ROLLBACK` | Trusted revision storage rejected an older revision |
| 29 | `OP_STATUS_AGENT_DENIED` | The service, operation, exact grant or record binding denied execution |
| 30 | `OP_STATUS_AGENT_TRANSPORT_FAILURE` | The transport failed, without returning adapter text |
| 31 | `OP_STATUS_AGENT_REDIRECT_REFUSED` | The gateway refused a 3xx status and returned no redirect data |
| 32 | `OP_STATUS_AGENT_INVALID_RESPONSE` | The upstream status or response body violated gateway limits |
| 33 | `OP_STATUS_AGENT_AUDIT_FAILURE` | The gateway could not append its audit event |

Status text comes only from fixed Rust strings. Callback errors and secret values never enter status messages.

## Swift package

`VaultCore` owns one `OpCore`. Its initializer takes the fixed device UUID and implementations of `HybridCryptography`, `WriterTrustStore`, `VaultAuthorization`, `VaultClock`, `VaultWriterSigner` and `VaultRevisionStore`. `HybridCryptographyRegistry` holds providers keyed by recipient UUID. `KeychainVaultRevisionStore` implements both revision methods. Ordinary calls use single-revision validation, while merge passes the authenticated remote revision and computed merged revision. Each store instance locks its read, regression check and write together. [MACOS_KEYCHAIN.md](MACOS_KEYCHAIN.md) describes the remaining cross-instance limits. Grant ownership stays in host objects, not in record call arguments.

`seal(recipientIDs:)` and `open(_:expectedVaultID:recipientIDs:)` wrap the list variants. `merge(_:expectedVaultID:recipientIDs:)` returns encrypted merged bytes. Existing single-recipient methods retain their behavior. `CoreVaultServing` accepts one recipient or a retained list for commits, performs merge and disk writes through the existing `SerializedVault` queue, and requires reload after a post-adoption write failure.

The Swift record API returns `VaultRecordMutation` and `VaultRecordMetadata`. It supports create, base-revision update, tombstone deletion, conflict resolution, metadata get and project list. `VaultRecordMetadata` has no `value`, `notes` or conflict-body properties. Only `withRecordSecret` invokes a synchronous `UnsafeRawBufferPointer` closure for plaintext access.

`configureAgentAudit(url:)` wraps trusted persistent audit setup for a file URL. `configureGitHub(project:record:)` wraps trusted service registration. `agentRequest(service:operation:arguments:body:)` wraps typed execution and returns `VaultAgentResponse`, which contains only HTTP status and sanitized body text. These methods run on the caller's thread and must stay on the creating thread like every other `VaultCore` operation. `SerializedVault` supplies that thread for broker use and exposes the two configuration methods only to its host. Neither operation is an XPC client method, and no C or Swift API reads back arbitrary audit paths or events.

The package links the debug static archive at `target/debug/libopenpass_core.a`, so the Rust build must run first. Tests use deterministic hybrid material and software Ed25519 fixture keys. The hybrid test double does not perform ML-KEM or P-256 key agreement. Core integration tests pass a fake-backed `KeychainVaultRevisionStore` directly to `VaultCore`; they do not access real Keychain items. A separate probe creates a software `P256.KeyAgreement.PrivateKey` and checks that its X9.63 public key is 65 bytes. No test invokes a Secure Enclave API.

## Build and test

Build the production archive first and run both Swift suites without the fixture environment variable:

```sh
cargo fmt --all --check
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo build -p openpass-core
swift test --package-path macos/VaultCoreFFI --arch arm64
swift test --package-path macos/VaultApp --arch arm64
swift build --package-path macos/VaultApp --arch arm64 --product vault
swift build --package-path macos/VaultApp --arch arm64 --product VaultMCP
swift build --package-path macos/VaultApp --arch arm64 --product VaultNativeHost
```

The packages always default to `target/debug/libopenpass_core.a`. The fixture-only echo test skips in this configuration. All other tests run against the production `UreqTransport`; their rejected requests stop before transport and make no network connection.

Build fixture objects under `target/ffi-fixtures` and opt into that archive with an absolute path for Swift package tests:

```sh
CARGO_TARGET_DIR=target/ffi-fixtures cargo test -p openpass-core --all-targets --features ffi-test-fixtures
CARGO_TARGET_DIR=target/ffi-fixtures cargo clippy -p openpass-core --all-targets --features ffi-test-fixtures -- -D warnings
CARGO_TARGET_DIR=target/ffi-fixtures cargo build -p openpass-core --features ffi-test-fixtures
OPENPASS_FFI_FIXTURE_ARCHIVE="$PWD/target/ffi-fixtures/debug/libopenpass_core.a" swift test --package-path macos/VaultCoreFFI --arch arm64
OPENPASS_FFI_FIXTURE_ARCHIVE="$PWD/target/ffi-fixtures/debug/libopenpass_core.a" swift test --package-path macos/VaultApp --arch arm64
```

`VaultApp` resolves the same archive through its `VaultCoreFFI` dependency. Relative or missing paths select the production archive. Never set the fixture variable for executable builds. Repeat the production build with it unset, then check all final products. No output means the check passed:

```sh
for product in vault VaultMCP VaultNativeHost; do
  if nm -gU "macos/VaultApp/.build/arm64-apple-macosx/debug/$product" | grep 'op_core_test_'; then
    exit 1
  fi
done
```

Regenerate the deterministic FFI vector only after an intentional format change:

```sh
OPENPASS_REGENERATE_FFI_VECTOR=1 cargo test -p openpass-core --test ffi deterministic_ffi_envelope_matches_published_vector -- --exact
```

## Hardware and residual risks

This slice does not implement Secure Enclave execution, ML-KEM, signed-host Keychain enforcement, Touch ID or a production broker. The separate transport and CLI plumbing is documented in [MACOS_XPC_CLI.md](MACOS_XPC_CLI.md); it is not a signed application or production unlock flow. The test host has no production provider and the tests make no hardware claims.

Swift `Data` retains callback-produced shared secrets outside Rust's zeroizing arrays. Secret closure copies have the same ownership boundary. A malicious callback or compromised host can retain returned secrets and callback inputs. The ABI does not defend against a compromised process.

The host must provide durable revision storage, trustworthy authorization and real broker authentication. Recipient retention does not approve or pair a device. Device add and remove commands, fresh-auth pairing, sync transport, Syncthing discovery, `vault.lock` and automatic sync remain absent. Hardware-backed signing and release signing remain open work. Rollback callbacks reject stale envelopes only if the host tracks the high-water mark correctly. This slice is not production-ready.
