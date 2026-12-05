# OpenPass

OpenPass is a local secret vault project. This repository currently contains the portable Rust core only.

## Status

Development-only. This slice is not production-ready and must not hold real secrets.

Implemented in `core`:

- Deterministic CBOR payload model with UUID version vectors, tombstones, version-vector merge and conflict copies.
- `LVLT` v1 signed envelope with bounded parsing, recipient stanzas, provider traits, trusted-writer checks and signature verification before unwrap or decryption.
- ChaCha20-Poly1305 payload encryption and the documented hybrid KEK combiner helper with published test vectors.
- Atomic `vault.bin` storage with `fsync`, atomic rename and ten rotating backups outside the sync directory.
- Hash-chained audit events with chain verification and tamper detection.
- Exact project/key/TTL grants and secret scrubbing.
- `zeroize`-backed secret values, redacted record debug output and a macOS core-dump limit helper.

Not implemented in this slice:

- Secure Enclave, ML-KEM, P-256, Keychain, Touch ID, XPC, a production `KeyProvider`, a passphrase provider or any OS integration.
- CLI, menu bar app, MCP server, browser extension, native messaging host, network transport or cloud sync.
- Rollback high-water marks, device allowlist persistence, audit anchor storage, recovery export or Windows TPM support.

The software key providers in the test suites exist only to exercise the portable traits. They are not secure storage.

## Layout

```text
core/                  portable Rust crate
core/src/              model, envelope, crypto, storage, merge, audit, policy
core/test-vectors/     deterministic JSON vectors and expected hex
core/tests/            integration tests for vectors, CBOR and the envelope
docs/BUILD_PLAN.md     full project plan
docs/FORMAT.md         implemented wire format
docs/THREAT_MODEL.md   implemented guarantees and boundaries
```

## Tests

Run from the repository root:

```sh
cargo fmt --check
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
```
