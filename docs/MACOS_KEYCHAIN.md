# macOS Data Protection Keychain stores

`KeychainWriterTrustStore` stores 32-byte Ed25519 public keys as generic-password items. Its account is `<vaultUUID>/<writerDeviceUUID>` in `com.openpass.writer-trust`. `KeychainVaultRevisionStore` stores three kinds of generic-password item:

- The local floor is a big-endian `UInt64` at `<vaultUUID>` in `com.openpass.vault-revision`.
- A remote writer floor is a big-endian `UInt64` at `<vaultUUID>/<writerDeviceUUID>` in `com.openpass.writer-revision`.
- The writer index is a concatenation of at most 16 device UUIDs at `<vaultUUID>` in `com.openpass.writer-revision-index`. It bounds the number of remote floor entries.

All stores require the keychain access group used by the signed host application.

```swift
try revisions.preflight(
    vaultID: vaultID,
    writerDeviceID: authenticatedWriterID,
    to: nextRevision
)
try writeEnvelopeAtomically(envelope)
try revisions.commit(
    vaultID: vaultID,
    writerDeviceID: authenticatedWriterID,
    to: nextRevision
)

try revisions.preflight(
    vaultID: vaultID,
    remoteWriterDeviceID: authenticatedRemoteWriterID,
    remoteRevision: authenticatedRemoteRevision,
    mergedRevision: mergedRevision
)
try writeEnvelopeAtomically(mergedEnvelope)
try revisions.commit(
    vaultID: vaultID,
    remoteWriterDeviceID: authenticatedRemoteWriterID,
    remoteRevision: authenticatedRemoteRevision,
    mergedRevision: mergedRevision
)
```

Only the trusted writer broker should call `addPublicKey`, `replacePublicKey`, or `revokePublicKey`. VaultCore receives the read-only `WriterTrustStore` interface. `removeRevision(vaultID:writerDeviceID:)` removes one writer from the floor index and deletes only that writer's floor. Revoking trust and pruning its revision entry are separate operations.

Every Security.framework operation sets the Data Protection Keychain flag, disables synchronization, and requires `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`. Each operation also specifies the exact service, account, and access group.

## Persistence order

Local seal and merge use two phases. Rust seals the exact envelope and calls a preflight that reads floors without writing them. The host then writes those bytes with the existing temporary-file, `fsync`, backup, rename, and directory-sync sequence. Only after that sequence returns does Swift call the Core commit operation. A disk failure calls `op_core_discard_pending` without advancing a floor or adopting staged merge records.

A successful merge commit advances the local floor and the authenticated remote writer's floor before Core adopts the staged records. A commit failure can therefore leave disk newer than Keychain. The next ordinary open accepts an equal or newer local revision, completes the local commit, and adopts its records. No local mutation, seal, or merge is accepted while another operation has pending state.

Ordinary open performs preflight, commit, and adoption in one Core call because its input is already a durable source envelope. Seal and merge never advance Keychain before their host disk write returns successfully.

## Atomicity limits

Each preflight and each commit holds one `KeychainVaultRevisionStore` instance lock for its reads and writes. Commit repeats the floor checks before writing. Security.framework has no compare-and-swap operation, and multiple Keychain items cannot change atomically. Use one committed broker instance and process for all revision writers. Add external mutual exclusion if another instance or process can access the same items. The store does not provide cross-instance or cross-process atomicity.

A merge commit updates the writer index, writer floor, and local floor in that order. A non-crash failure can leave a prefix of those writes applied. Closing the Core and opening the durable envelope converges the local floor. A partial index or writer-floor write remains monotonic and fails subsequent operations closed when stored data fails validation. Filesystem and Keychain updates are not one transaction. A crash between durable rename and Keychain commit leaves the same recoverable disk-newer state; callers must reopen the durable envelope. A crash during individual filesystem or Keychain writes retains the persistence limits of those systems.

## Revision rules

A missing local or writer floor means zero. Local preflight and commit reject a revision below the local floor. Equal local revisions do not rewrite an existing item. Higher revisions add or update the local item.

Merge rejects a remote revision below that authenticated writer's floor. It permits an authenticated new peer whose revision is lower than the local floor. The merged revision must exceed both the local floor and the remote revision. A successful merge writes the remote writer's supplied revision to that writer's floor and the merged revision to the local floor. Replaying an older envelope from the same writer then fails without comparing that remote revision to an unrelated writer's floor. A seventeenth new remote writer fails with `writerLimitExceeded` until an existing writer entry is pruned.

Stored revisions must contain exactly eight bytes. The writer index must contain unique whole UUIDs and no more than 16 entries. Malformed data and Keychain failures never masquerade as an empty store. Preflight performs no add, update, or delete call.

## Secure Enclave identity storage

`VaultSecureEnclave` has separate versioned generic-password services for each recipient's public identity, two Secure Enclave handles, and raw writer signing seed. Its accounts are `<vaultUUID>/<deviceUUID>/<recipientUUID>` under the same exact Data Protection and access-group rules. Adds are provisioning-only; no update or delete path replaces an existing identity. See [MACOS_SECURE_ENCLAVE.md](MACOS_SECURE_ENCLAVE.md) for operation and recovery semantics.

## Workspace profile storage

`KeychainWorkspaceProfileStore` uses `com.openpass.workspace-profile` and a bounded `com.openpass.workspace-profile-index`. A profile account is `<vaultUUID>/<sha256-of-canonical-workspace-and-complete-signing-identity>`. Its versioned value contains approved read-plan metadata and an active, paused, or revoked state; it contains no secret values. The index holds at most 128 fixed lowercase-hex account keys. Updates require an existing item, additions enforce the bound, and deletion removes only the selected profile plus its index entry. Broker revocation preserves a tombstone rather than deleting authorization history. Every query has the same exact Data Protection, nonsynchronizable, unlocked-this-device-only, service, account, and access-group attributes described above. Malformed or unavailable storage is not treated as no approval. [MACOS_WORKSPACE_PROFILES.md](MACOS_WORKSPACE_PROFILES.md) specifies matching and lifecycle behavior.

## Tests

Run these commands from the repository root:

```sh
swift test --package-path macos/VaultCoreFFI --arch arm64
swift build --package-path macos/VaultCoreFFI --arch arm64
```

The tests use a fake Security backend and inspect every query and stored value. They do not access real Keychain items or use secret fixtures. Unsigned SwiftPM test processes cannot prove Data Protection access-group enforcement, screen-lock accessibility, or rejection of a process with different signing entitlements. Verify those behaviors separately in signed host application builds with non-secret test values.
