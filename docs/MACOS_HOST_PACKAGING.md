# Encrypted persistence and host packaging gate

This slice adds an encrypted-file persistence call path and Xcode host scaffolding. It does not add a daily-unlock provider, Secure Enclave support, ML-KEM support, a Developer identity, provisioning profile, or a production configuration. It is not production-ready and must not be used for real credentials.

## Storage path

The C entry points `op_vault_storage_save`, `op_vault_storage_load_maybe`, and `op_vault_storage_backup_count` wrap `AtomicVaultStore` directly. Their separate `sync_dir` and `backup_dir` parameters are absolute raw filesystem paths of at most 4,096 bytes. Empty, null, relative, interior-NUL, oversized, nested-backup, aliased, and unsafe existing paths fail without exposing an operating-system error string. Envelope input is bounded by `MAX_ENVELOPE_BYTES` and must be nonempty.

`load_maybe` returns only the current encrypted `vault.bin`. A missing file returns a null zero-length buffer. Returned nonempty bytes use the same owned `OpBuffer` allocation and `op_buffer_free` layout as seal and merge outputs. No backup bytes, CBOR payload, DEK, private-key material, plaintext record, log message, network operation, or caller-selected temporary path is exposed.

On Unix, sync and backup directories are private to the current owner with mode `0700`. Current and backup files are regular files with mode `0600`; the temporary file uses `O_NOFOLLOW`. Backup paths remain outside the sync directory after canonical alias checks. Rotation retains `vault.bin.bak.1` through `vault.bin.bak.10` only in `backup_dir`. A failed write removes `vault.bin.tmp`, preserves the previous current file, and maps to fixed `OP_STATUS_STORAGE_FAILURE` or `OP_STATUS_INVALID_STORAGE_CONFIG` status rather than disclosing path or I/O details.

`VaultFileStore` owns the Swift pointer-length calls and exact buffer destruction. `CoreVaultServing` writes successful seal and merge bytes with `store.save` before calling `commitPending`. It still calls `discardPending` after a write failure. `SerializedVault` enters `reloadRequired`, and its recovered core must open the durable envelope. `CoreVaultServing.load` requires an existing envelope and authenticates it through the normal open path. A missing file returns `vaultNotFound`; it never calls `createVault` implicitly.

## Host order

`VaultHostComposition` requires an explicit `ProductionVaultKeyProvider`, `WriterTrustStore`, and `VaultRevisionStore`. The key-provider protocol supplies hybrid callbacks and writer signing. There is no production implementation in the repository. `OpenPassProductionHost.start(injection: nil)` returns the typed `VaultHostCompositionError.providerUnavailable`, leaving the development app locked and creating no broker, vault file, lifecycle monitor, or listener.

When an injected host starts, it first creates the Core with the supplied provider and trust objects, loads and authenticates an existing encrypted envelope, and runs trusted service configuration. Only then does it construct exact Team/bundle identities, CLI and MCP delegates using `SecurityPeerValidator`, and the `com.openpass.broker.cli` and `com.openpass.broker.mcp` listeners. The lifecycle starts last. Tests use listener and cryptography doubles only inside test targets. Their successful injection is not a production substitute and does not exercise hardware authentication, signed XPC admission, or real Mach-service registration.

## Xcode scaffolding

`macos/OpenPassHost/OpenPassHost.xcodeproj` has these source-defined targets:

| Target | Bundle ID | Entry |
| :--- | :--- | :--- |
| `OpenPass` | `com.openpass.app` | SwiftUI desktop app sources from `VaultApp/Sources/OpenPass` |
| `VaultCLI` | `com.openpass.vault` | `vault` command-line sources |
| `VaultMCP` | `com.openpass.mcp` | stdio MCP sources |

The targets reference the local `VaultApp` and `VaultCoreFFI` Swift packages. All use a macOS 26 deployment target and enable hardened runtime. App resources use `Bundle.main` outside SwiftPM and `Bundle.module` inside SwiftPM. The app plist sets `LSUIElement` to true and declares only the two broker Mach services. The three entitlement files use the matching `$(TEAM_ID).com.openpass.shared` keychain access group with their respective application identifiers.

`Config/Team.xcconfig` deliberately contains `SET_YOUR_TEAM_ID`. This is an invalid release value, not an Apple identity. No certificate, private key, Team ID, or provisioning profile is included. Structural checks on this machine were restricted to source inspection and `plutil -lint`; no claim is made that the project opens, resolves packages, compiles, signs, or tests in Xcode.

## Remaining production work

1. Install an Xcode release with the macOS 26 SDK and implement the verified CryptoKit provider using the real `SecureEnclave.MLKEM768` and `SecureEnclave.P256` APIs. Do not port the test hybrid into production. Prove one fresh `LAContext` authentication covers both decapsulations with exactly one prompt. Test missing hardware, unavailable API, denial, cancellation, lock, and recovery behavior.
2. Implement a durable production configuration containing vault/device/recipient UUIDs, trusted writers, retained recipients, and the hardware-backed writer signer. Store Secure Enclave handles and revision floors in Data Protection Keychain with this-device-only accessibility and the entitled access group. An explicit, authenticated first-vault provisioning flow must create initial state; startup must continue to reject a missing or unauthenticated envelope.
3. Replace `SET_YOUR_TEAM_ID` through local release configuration, create the matching App IDs and keychain group in the paid Apple Developer account, and generate the required development, Developer ID, and provisioning assets. Select those assets in the project. Validate Data Protection entitlements and release signatures rather than relying on placeholder expansion.
4. Add final asset-catalog and app-icon resources, select release signing and Runtime settings, remove development-only signing capabilities, and configure a release Rust archive instead of the development `target/debug` archive used by SwiftPM. Package the helpers in their intended signed locations and register actual lifecycle/login-item behavior. Run `xcodebuild` package resolution, compilation, tests, archive, signature validation, notarization, and installation on macOS 26; none has run here.
5. Run the final signed negative-client matrix from the installed app: unsigned, wrong Team, wrong bundle, tampered, re-signed, and revoked CLI/MCP clients must be rejected before export or activation; a valid client must still need request-bound approval. Verify unsigned and wrong-entitlement Keychain failures, including the expected `-25300` or `-34018` outcomes, post-admission invalidation, Mach-listener lifecycle, sleep/idle behavior, and the single-prompt hardware flow.
6. Complete the existing trust, audit, recovery, sync, and authenticated device-management release gates before storing real secrets. Passing local unit tests is not evidence for these host-dependent results.
