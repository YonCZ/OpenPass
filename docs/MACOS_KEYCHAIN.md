# macOS Data Protection Keychain stores

`KeychainWriterTrustStore` stores 32-byte Ed25519 public keys as generic-password items. Its account is `<vaultUUID>/<writerDeviceUUID>`. `KeychainVaultRevisionStore` stores one big-endian `UInt64` revision per vault UUID. Both stores require the keychain access group used by the signed host application.

```swift
let writers = KeychainWriterTrustStore(
    vaultID: vaultID,
    accessGroup: "TEAMID.com.example.OpenPass"
)
try writers.addPublicKey(writerPublicKey, for: writerDeviceID)

let revisions = KeychainVaultRevisionStore(
    accessGroup: "TEAMID.com.example.OpenPass"
)
try revisions.validateAndAdvance(vaultID: vaultID, to: nextRevision)
try revisions.validateAndAdvance(
    vaultID: vaultID,
    remoteRevision: authenticatedRemoteRevision,
    mergedRevision: max(localRevision, authenticatedRemoteRevision) + 1
)
```

Only the trusted writer broker should call `addPublicKey`, `replacePublicKey`, or `revokePublicKey`. VaultCore receives the read-only `WriterTrustStore` interface.

Every Security.framework operation sets the Data Protection Keychain flag, disables synchronization, and requires `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`. Each operation also specifies the exact service, account, and access group.

## Atomicity limits

Revision advancement serializes its read, check, and write within one `KeychainVaultRevisionStore` instance. The merge method checks the authenticated remote revision and writes the merged revision under that same lock. Security.framework has no compare-and-swap operation. Use one broker for all revision writers, and external mutual exclusion if other instances or processes can access the same items. This is not a cross-instance or cross-process atomicity guarantee.

Call `validateAndAdvance` only after authenticating the writer. Filesystem and Keychain updates are not transactional. If a crash occurs after advancement but before the corresponding file is durable, the stored revision can intentionally reject an older recovered file.

## Failure behavior

A missing trusted writer returns `nil` only from `publicKey(for:)`. Adding a duplicate writer, replacing or revoking a missing writer, and every other unexpected `OSStatus` throw `KeychainStoreError`. Stored public keys that are not exactly 32 bytes throw instead of being returned.

A missing vault revision means zero. A lower requested revision throws `revisionRegression`, while an equal revision returns without adding or updating an item. Higher revisions add a missing item or update the existing item. Merge rejects a remote revision below the stored revision, requires the merged revision to exceed both the remote and stored revisions, and advances once to that merged value. Stored revision data must be exactly eight bytes. Malformed data and Keychain failures are never treated as an empty store.

## Tests

Run these commands from the repository root:

```sh
swift test --package-path macos/VaultCoreFFI --arch arm64
swift build --package-path macos/VaultCoreFFI --arch arm64
```

The tests use a fake Security backend and inspect every query. They do not access real Keychain items or use secret fixtures. Unsigned SwiftPM test processes cannot prove Data Protection access-group enforcement, screen-lock accessibility, or rejection of a process with different signing entitlements. Verify those behaviors separately in signed host application builds with non-secret test values.
