# OpenPass

OpenPass is a local secret vault project. This repository contains the portable Rust core and a development-only SwiftPM package for the C ABI.

## Status

Development-only. This slice is not production-ready and must not hold real secrets.

Implemented in `core`:

- Deterministic CBOR payload model with UUID version vectors, tombstones, version-vector merge and conflict copies.
- `LVLT` v1 signed envelope with bounded parsing, recipient stanzas, provider traits, trusted-writer checks and signature verification before unwrap or decryption.
- ChaCha20-Poly1305 payload encryption and the documented hybrid KEK combiner helper with published test vectors.
- Atomic `vault.bin` storage with `fsync`, atomic rename and ten rotating backups outside the sync directory.
- Offline `LVRC` v1 recovery archives with Argon2id passphrase wrapping, a one-writer HMAC-authenticated manifest, bounded import and atomic owner-only export. Recovery defaults and KDF ceilings are 65,536 KiB memory, three iterations and one lane; archives are limited to 8,454,668 bytes.
- Hash-chained audit events with chain verification and tamper detection.
- Exact project/key/TTL grants and secret scrubbing.
- `zeroize`-backed secret values, redacted record debug output and a macOS core-dump limit helper.
- Opaque C handles with a fixed broker device identity, trusted authorization, clock, signing and revision callbacks.
- Authorized record creation, base-revision updates, tombstones, conflict resolution, metadata reads and borrowed secret callbacks. The C ABI has no DEK, CBOR, signing-seed or persistent plaintext getter.
- A SwiftPM wrapper for record operations and encrypted seal/open round trips, tested with fixture-driven software callbacks.

Not implemented in this slice:

- Secure Enclave, ML-KEM, production P-256 key agreement, Keychain, Touch ID, XPC, a production daily-unlock `KeyProvider` or hardware-backed OS integration.
- CLI, menu bar app, MCP server, browser extension, native messaging host, network transport or cloud sync.
- Durable rollback high-water storage, device allowlist persistence, audit anchor storage or Windows TPM support. GUI recovery remains blocked until export and import require fresh interactive authentication.

The software key providers in the test suites exist only to exercise the portable traits. They are not secure storage.

## Layout

```text
core/                  portable Rust crate
core/src/              model, envelope, crypto, storage, merge, audit, policy, C ABI
core/include/          public C header
core/test-vectors/     deterministic JSON vectors and expected hex
core/tests/            integration tests for vectors, CBOR, envelope and C ABI
macos/VaultCoreFFI/    SwiftPM wrapper, test doubles and fixture tests
docs/BUILD_PLAN.md     full project plan
docs/FORMAT.md         implemented wire format
docs/FFI.md            C ABI, callbacks, ownership and build commands
docs/RECOVERY.md       offline recovery format usage and restore requirements
docs/THREAT_MODEL.md   implemented guarantees and boundaries
```

## Tests

Run from the repository root:

```sh
cargo fmt --all --check
cargo test --workspace --all-targets
cargo test -p openpass-core --all-targets --features ffi-test-fixtures
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p openpass-core --all-targets --features ffi-test-fixtures -- -D warnings
cargo build -p openpass-core
swift test --package-path macos/VaultCoreFFI --arch arm64
```
