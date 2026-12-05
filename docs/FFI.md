# Core C ABI and Swift fixture package

This slice contains a development C ABI in `core/include/openpass_core.h` and a SwiftPM wrapper in `macos/VaultCoreFFI`. It proves that Rust can seal and open an internal vault payload while hosts supply hybrid key material through callbacks. It is not a production key provider and must not hold real secrets.

## Operations and ownership

| Function | Result and ownership |
| :--- | :--- |
| `op_status_message(status)` | Returns a pointer to a static, NUL-terminated status string. The caller must not free it. Unknown values return `"unknown status"`. |
| `op_core_create(callbacks, output)` | Creates an opaque `OpCore`. On success, the caller owns `*output`. On failure, `*output` is null. |
| `op_core_destroy(core)` | Frees a live handle and its internal payload. Null is a no-op. A raw non-null handle must be destroyed exactly once on its creating thread. |
| `op_core_create_vault(core, vault_id)` | Replaces the internal state with an empty payload using the supplied 16-byte UUID. |
| `op_core_seal(core, writer_id, recipient_id, signing_key, output)` | Seals the current internal payload and returns encrypted envelope bytes in an owned `OpBuffer`. The two UUID inputs are 16 bytes each. The Ed25519 signing key input is 32 bytes. On failure, the output is null and has zero length. |
| `op_core_open(core, encoded, length, expected_vault_id, recipient_id)` | Verifies and opens an envelope into Rust-owned internal state. The operation replaces state only after success. |
| `op_buffer_free(buffer)` | Clears the structure and frees an envelope returned by `op_core_seal`. Null is a no-op. Each returned allocation must be freed exactly once. |

No C function accepts or returns a vault DEK, deterministic CBOR, plaintext payload or record value. The ABI has no plaintext getter. `create_vault` creates an empty payload, and later record work must mutate that payload through Rust-owned operations rather than plaintext buffers.

The caller must provide readable input storage for the full stated length and writable output storage with C-compatible alignment. Rust cannot verify the actual allocation behind a raw pointer. Callers must not pass dangling, misaligned, forged, or already-freed pointers.

`OpCore` is confined to the thread that created it. Calls from another thread return `OP_STATUS_WRONG_THREAD`. Reentrant calls on a handle already executing an operation return `OP_STATUS_REENTRANT`. The Swift wrapper keeps the same restriction. Its `close()` method clears its local handle after success, so repeated `close()` calls do not destroy the Rust handle twice.

C entry points catch Rust panics. The release profile uses `panic = "unwind"` so this containment remains available outside tests. Activity state resets on normal returns, errors and unwinds, so the handle remains usable and destructible after `OP_STATUS_PANIC`. The host should assess whether the interrupted operation changed internal state before continuing. Panics must never unwind through a host callback into Rust.

## Callback lifetime and buffers

`OpCallbacks` contains one unowned `context` pointer and three required function pointers. The core copies the structure at creation. The context and callback functions must remain valid until `op_core_destroy` returns. Rust invokes callbacks synchronously on the creating thread and never retains callback arguments after the callback returns.

A callback must return `OP_STATUS_OK` only after completely filling every output. Any other result fails the operation. Hybrid callback failures return `OP_STATUS_CALLBACK_FAILED`. A failed trusted-writer lookup or an unusable Ed25519 public key returns `OP_STATUS_UNTRUSTED_WRITER`.

| Callback | Inputs owned by Rust | Outputs owned and initialized by Rust |
| :--- | :--- | :--- |
| `encapsulate` | 16-byte vault UUID and recipient UUID | ML-KEM ciphertext and public key, P-256 ciphertext and public key, and two shared-secret buffers |
| `decapsulate` | Vault and recipient UUIDs, plus all stanza ciphertext and public-key fields | Two shared-secret buffers |
| `trusted_writer` | 16-byte writer UUID | One 32-byte Ed25519 public key |

Each shared-secret output has a fixed length of 32 bytes. Rust stores both in `Zeroizing` arrays, uses them in `combine_hybrid_secrets`, and wipes its arrays when they leave scope. A successful callback must not write beyond an output or retain a borrowed pointer. A failed callback may have written partial data, so Rust wipes the secret buffers on that path too. The host remains responsible for copies it makes in its own language or allocator.

During open, `format::open` parses the envelope, checks the expected vault UUID, calls `trusted_writer`, and verifies the Ed25519 signature before it selects or unwraps a hybrid stanza. Rejected writers and invalid signatures do not call `decapsulate`.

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

The decoder rejects truncation, an oversized payload, a non-`1` version, every invalid length, arithmetic overflow, and trailing bytes. The complete stanza remains below the envelope's 4,096-byte per-stanza limit. Envelope input to `op_core_open` must not exceed `MAX_ENVELOPE_BYTES`, currently 8,454,572 bytes.

Rust combines the two host-produced shared secrets with `crypto::combine_hybrid_secrets`. It wraps and unwraps the DEK with `crypto::wrap_dek_hybrid` and `crypto::unwrap_dek_hybrid`, using the existing stanza AAD and a zero nonce. The host never receives the resulting KEK or DEK.

## Status values

| Value | Name | Meaning |
| ---: | :--- | :--- |
| 0 | `OP_STATUS_OK` | Success |
| 1 | `OP_STATUS_INVALID_ARGUMENT` | Null or invalid argument |
| 2 | `OP_STATUS_WRONG_THREAD` | Handle used outside its creating thread |
| 3 | `OP_STATUS_REENTRANT` | Handle used by a callback during an active operation |
| 4 | `OP_STATUS_CALLBACK_FAILED` | Hybrid callback rejected or failed |
| 5 | `OP_STATUS_UNTRUSTED_WRITER` | Missing, rejected, or malformed trusted writer key |
| 6 | `OP_STATUS_INVALID_SIGNATURE` | Ed25519 verification failed |
| 7 | `OP_STATUS_MALFORMED` | Invalid envelope or payload encoding |
| 8 | `OP_STATUS_LIMIT_EXCEEDED` | Declared or supplied data exceeds a limit |
| 9 | `OP_STATUS_INVALID_STATE` | Seal attempted without an internal payload |
| 10 | `OP_STATUS_MISSING_RECIPIENT` | No stanza matches the recipient |
| 11 | `OP_STATUS_INVALID_STANZA` | Hybrid stanza validation failed |
| 12 | `OP_STATUS_DECRYPTION_FAILED` | DEK unwrap or payload authentication failed |
| 13 | `OP_STATUS_ENCRYPTION_FAILED` | Encryption failed |
| 14 | `OP_STATUS_VAULT_ID_MISMATCH` | Envelope and expected payload UUID differ |
| 15 | `OP_STATUS_INTERNAL_ERROR` | Unclassified internal failure |
| 16 | `OP_STATUS_PANIC` | Rust panic contained at the ABI boundary |
| 17 | `OP_STATUS_UNSUPPORTED_VERSION` | Envelope or hybrid stanza version is unsupported |
| 18 | `OP_STATUS_INVALID_RECORD` | Internal record validation failed |

Status text comes only from fixed Rust strings. Callback errors and secret values never enter status messages.

## Swift package

`VaultCore` owns one `OpCore`. `HybridCryptography` and `WriterTrustStore` isolate host key operations behind protocols. Tests use `FixtureHybrid` and `FixtureWriters`. The package links the debug static archive at `target/debug/libopenpass_core.a`, so the Rust build must run first.

The Swift fixture contains UUIDs, an Ed25519 test seed, and deterministic byte patterns. The hybrid test double does not perform ML-KEM or P-256 key agreement. A separate probe creates a software `P256.KeyAgreement.PrivateKey` and checks that its X9.63 public key is 65 bytes. No test invokes a Secure Enclave API.

## Build and test

From the repository root on Apple Silicon:

```sh
cargo fmt --all --check
cargo test --workspace --all-targets
cargo test -p openpass-core --all-targets --features ffi-test-fixtures
cargo clippy --workspace --all-targets -- -D warnings
cargo build -p openpass-core
swift test --package-path macos/VaultCoreFFI --arch arm64
```

The normal Rust commands require no feature flags. The extra feature command runs the exported panic fixtures to verify containment and active-handle cleanup during unwinding. Regenerate the deterministic FFI vector only after an intentional format change:

```sh
OPENPASS_REGENERATE_FFI_VECTOR=1 cargo test -p openpass-core --test ffi deterministic_ffi_envelope_matches_published_vector -- --exact
```

## Hardware and residual risks

The test host has a Swift toolchain and macOS SDK, but no Xcode project or installed `SecureEnclave.MLKEM768` declaration. This slice does not claim Secure Enclave execution, ML-KEM support, Keychain storage, entitlement checks, Touch ID behavior, or hardware prompt counts. It introduces no unavailable ML-KEM API and no production passphrase provider.

The wrapper passes the Ed25519 signing seed from Swift to Rust. The tests use only fixture material. A production signer and key store remain unimplemented.

Swift `Data` retains callback-produced shared secrets outside Rust's zeroizing arrays. A production host must minimize and wipe those copies where its APIs permit. A malicious callback or compromised host can retain returned secrets and all public callback inputs. The ABI does not defend against a compromised process.

The C ABI cannot test record-value isolation with a production record editor yet because no record mutation operation crosses this boundary. It tests the encrypted envelope, hybrid callback order, internal payload round trip, and absence of plaintext and DEK accessors. Rollback protection, persistent writer allowlists, device provisioning, hardware-backed signing and release signing remain open work.
