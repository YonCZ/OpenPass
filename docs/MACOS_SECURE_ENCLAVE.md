# macOS Secure Enclave provider

`VaultSecureEnclave` implements one explicitly scoped production key provider using CryptoKit `SecureEnclave.MLKEM768` and `SecureEnclave.P256.KeyAgreement`. It does not contain a software ML-KEM fallback. Public `SecureEnclaveHybridProvider` construction only binds a vault UUID, device UUID, recipient UUID, and exact Keychain access group. It neither creates keys nor reads private material.

The production app still supplies no default configuration. `OpenPassProductionHost.start(injection: nil)` returns `providerUnavailable`, so the menu app remains locked until an installer supplies the provider, trust store, revision store, and existing encrypted vault.

## Installed API surface

The implementation compiles against the arm64 CryptoKit interface in Xcode 27.2. The used declarations are:

- `SecureEnclave.MLKEM768.PrivateKey(accessControl:authenticationContext:)`
- `SecureEnclave.MLKEM768.PrivateKey(dataRepresentation:authenticationContext:)`
- `SecureEnclave.MLKEM768.PrivateKey.decapsulate(_:) -> SymmetricKey`
- `SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl:authenticationContext:)`
- `SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation:authenticationContext:)`
- `SecureEnclave.P256.KeyAgreement.PrivateKey.sharedSecretFromKeyAgreement(with:)`
- `MLKEM768.PublicKey(rawRepresentation:)` and `encapsulate()`
- `P256.KeyAgreement.PrivateKey()` for a fresh ephemeral classical key on each encapsulation

Static private keys use `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, `.privateKeyUsage`, and `.userPresence`. There is no default Secure Enclave access-control initializer in the production path.

## Stanza binding and secret widths

The provider stores the recipient's 1,184-byte ML-KEM public key and 65-byte uncompressed P-256 public key. Encapsulation returns the 1,088-byte ML-KEM ciphertext, fresh 65-byte ephemeral P-256 public value in `p256Ciphertext`, both recipient public keys, and independent 32-byte shared secrets.

Decapsulation accepts only the configured vault and recipient. The stanza's recipient public keys must equal the persistently provisioned values. Private handles are then loaded with one authenticated `LAContext`, and both reconstructed Secure Enclave public keys must match those same values. Decapsulation uses only the ML-KEM ciphertext and ephemeral P-256 value. Every width is checked before FFI receives a secret. Failures return typed errors, never zero-filled or replacement secrets.

## Protected operations

Provisioning, decapsulation, identity export, and writer signing each create a fresh `LAContext`, set its Touch ID reuse duration to zero, evaluate `.deviceOwnerAuthentication` once, and invalidate it afterward. Provisioning and decapsulation pass that same context to both Secure Enclave private-key constructors. Encapsulation reads only the public Keychain record and does not authenticate or construct private keys.

The Ed25519 writer seed is generated only inside authenticated provisioning. `VaultWriterSigner` creates a scoped `Curve25519.Signing.PrivateKey` internally and returns a 64-byte signature. The provider exposes no seed getter, DTO, status field, or log. It also verifies that the reconstructed writer public key still equals the provisioned public identity.

## Data Protection persistence

All items are generic passwords with `kSecUseDataProtectionKeychain = true`, synchronization disabled, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, and the caller's exact access group. Accounts have the version-independent root `<vaultUUID>/<deviceUUID>/<recipientUUID>`; versioned services distinguish the values:

| Service | Value |
| :--- | :--- |
| `com.openpass.secure-enclave.v1.identity.public` | ML-KEM public key, P-256 public key, Ed25519 public key |
| `com.openpass.secure-enclave.v1.identity.handles` | Versioned lengths and both Secure Enclave `dataRepresentation` handles |
| `com.openpass.secure-enclave.v1.writer-signing-seed` | Raw 32-byte Ed25519 seed |

Provisioning uses `SecItemAdd` only. Complete existing state returns `alreadyProvisioned`; duplicate, missing, partial, malformed, and unauthorized states do not generate replacement state. Security errors are normalized into typed no-access, unavailable, or provisioning failures.

The handles and seed are written before the public identity. If an add fails, provisioning uses `SecItemDelete` with the same service, account, access group, Data Protection, accessibility, and synchronization attributes to remove only items added by that call, in reverse order. Duplicate-owned and other pre-existing items are never selected for rollback. Successful cleanup preserves the original error. Any failed cleanup changes the result to `rollbackCleanupFailure` and leaves later provisioning closed with `incompleteProvisioning`; recovery then requires administrator inspection rather than an automatic retry or overwrite.

Security.framework still has no cross-item atomic transaction. Process termination or a crash between additions can leave partial state outside this synchronous rollback. The Keychain-only path has no directory or filesystem fsync to perform and makes no such durability claim.

`provision()` belongs in an explicit administrator-provisioning flow, not ordinary startup. `exportPublicIdentity()` returns public pairing material after fresh authentication. Registering that identity with trusted writers and pairing other devices remain separate configuration work.

## Verification boundary

SwiftPM tests use protocol fakes and an in-memory Security backend. They cover one context across both private-key roles, fresh contexts between operations, ephemeral construction, secret widths, recipient and vault binding, changed key relationships, Ed25519 verification, duplicates, missing records, malformed records, and simulated `-34018`/authorization failures. Provisioning tests also cover failures at every add position, rollback query flags and ownership, concurrent duplicate provisioners, and failed rollback deletion. They create no real Keychain item or Secure Enclave key.

Typechecking and unit tests do not prove Secure Enclave hardware behavior, one physical prompt, Data Protection entitlements, or code-signing isolation. Those checks remain unrun. A release must still run the signed-host negative matrix, inspect entitlements and signatures, verify one physical prompt for both decapsulations, test denial/cancellation/lock recovery, and validate provisioning on a real Apple Silicon device. No real credentials should be used before those gates pass.
