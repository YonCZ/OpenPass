# OpenPass

OpenPass is a local secret vault project. This repository contains the portable Rust core and development-only SwiftPM packages for the C ABI, XPC transport, broker core and thin CLI.

## Status

Development-only. This slice is not production-ready and must not hold real secrets.

Implemented in `core`:

- Deterministic CBOR payload model with UUID version vectors, tombstones, version-vector merge and conflict copies.
- `LVLT` v1 signed envelope with bounded parsing, recipient stanzas, provider traits, trusted-writer checks and signature verification before unwrap or decryption.
- ChaCha20-Poly1305 payload encryption and the documented hybrid KEK combiner helper with published test vectors.
- Atomic `vault.bin` storage with `fsync`, atomic rename and ten rotating backups outside the sync directory.
- Offline `LVRC` v1 recovery archives with Argon2id passphrase wrapping, a one-writer HMAC-authenticated manifest, bounded import and atomic owner-only export. Recovery defaults and KDF ceilings are 65,536 KiB memory, three iterations and one lane; archives are limited to 8,454,668 bytes.
- Hash-chained audit events with chain verification and tamper detection. Every service gateway in one core shares the same in-memory or persistent sink. Trusted C and Swift configuration reloads the persistent chain and preserves sequence continuity.
- Exact project/key/TTL grants and secret scrubbing.
- Grant-authorized typed outbound HTTPS with immutable service routes, strict origin and header validation, preflight audit capacity checks, encoded-secret scrubbing, zero redirects, bounded responses and sanitized errors. A read-only GitHub template and a ureq/rustls adapter are included. C, Swift, role-scoped XPC and stdio MCP expose execution, while only the trusted host configures services and audit storage.
- `zeroize`-backed secret values, redacted record debug output and a macOS core-dump limit helper.
- Authenticated remote-envelope merge with deterministic records, retained-recipient sealing, two-revision validation and adoption only after successful advancement.
- Opaque C handles with a fixed broker device identity, trusted authorization, clock, signing and revision callbacks.
- Authorized record creation, base-revision updates, tombstones, conflict resolution, metadata reads and borrowed secret callbacks. The C ABI has no DEK, CBOR, signing-seed or persistent plaintext getter.
- A SwiftPM wrapper for record operations, encrypted seal/open round trips, per-recipient providers and encrypted merge, tested with fixture-driven software callbacks.
- Role-scoped Mach-XPC protocols, a serialized broker core with connection-scoped grants, a thin `vault` CLI with stdin/no-echo secret input, and a stdio MCP server. The signed broker host and production unlock flow remain absent.
- Exact-origin Rust browser candidates and selected-login revalidation, expiring single-use native session tickets, a bounded Native Messaging host, and a plain MV3 extension with two explicit user actions. These are development fixtures with no signed host registration or production grant UI.

Not implemented in this slice:

- Secure Enclave, ML-KEM, production P-256 key agreement, Touch ID, a production daily-unlock `KeyProvider` or hardware-backed OS integration.
- A signed XPC application host, GUI grant minting, menu bar app, browser host registration, and production browser packaging.
- Device add and remove commands, fresh-auth device pairing, sync transport, service discovery, `vault.lock` and automatic sync.
- Signed-host verification of Data Protection Keychain access groups and rollback storage. Device provisioning, audit anchor storage and Windows TPM support are also missing. GUI recovery remains blocked until export and import require fresh interactive authentication.

The software key providers in the test suites exist only to exercise the portable traits. They are not secure storage.

## Layout

```text
core/                  portable Rust crate
core/src/              model, envelope, crypto, storage, merge, audit, policy, agent HTTP, C ABI
core/include/          public C header
core/test-vectors/     deterministic JSON vectors and expected hex
core/tests/            integration tests for vectors, CBOR, envelope, agent HTTP and C ABI
macos/VaultCoreFFI/    SwiftPM wrapper, test doubles and fixture tests
macos/VaultApp/        XPC protocol, broker core, thin vault CLI and tests
docs/BUILD_PLAN.md     full project plan
docs/FORMAT.md         implemented wire format
docs/FFI.md            C ABI, callbacks, ownership and build commands
docs/RECOVERY.md       offline recovery format usage and restore requirements
docs/MACOS_KEYCHAIN.md Keychain adapters and signed-host limits
docs/MACOS_XPC_CLI.md  role-specific transport and signed-host limitations
docs/NATIVE_BROWSER.md  browser message rules and signed installation requirements
extension/             dependency-free MV3 browser extension and static visual fixture
native-messaging/      deny-by-default host manifests and unpacked development overrides
docs/AGENT_HTTP.md     typed HTTP execution, validation, scrubbing and adapter limits
docs/THREAT_MODEL.md   implemented guarantees and boundaries
```

## Build and test

Run production tests and builds from the repository root with `OPENPASS_FFI_FIXTURE_ARCHIVE` unset:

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
node --test extension/tests/*.test.js
```

The fixture echo transport and `op_core_test_*` symbols use a separate Cargo target directory. Set the absolute archive path only for the two Swift test commands. The echo test skips without it, and no test contacts `api.github.com`.

```sh
CARGO_TARGET_DIR=target/ffi-fixtures cargo test -p openpass-core --all-targets --features ffi-test-fixtures
CARGO_TARGET_DIR=target/ffi-fixtures cargo clippy -p openpass-core --all-targets --features ffi-test-fixtures -- -D warnings
CARGO_TARGET_DIR=target/ffi-fixtures cargo build -p openpass-core --features ffi-test-fixtures
OPENPASS_FFI_FIXTURE_ARCHIVE="$PWD/target/ffi-fixtures/debug/libopenpass_core.a" swift test --package-path macos/VaultCoreFFI --arch arm64
OPENPASS_FFI_FIXTURE_ARCHIVE="$PWD/target/ffi-fixtures/debug/libopenpass_core.a" swift test --package-path macos/VaultApp --arch arm64
```

Do not set the fixture variable for application builds. After an isolated test run, repeat the production build commands with the variable unset. This `nm` check prints nothing and fails if any final product contains a fixture symbol:

```sh
for product in vault VaultMCP VaultNativeHost; do
  if nm -gU "macos/VaultApp/.build/arm64-apple-macosx/debug/$product" | grep 'op_core_test_'; then
    exit 1
  fi
done
```
