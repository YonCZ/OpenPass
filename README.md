# OpenPass

OpenPass is a local secret vault and typed coding-agent gateway. The repository contains the portable Rust core and development-only SwiftPM packages for the C ABI, XPC transport, broker, CLI, MCP server, and metadata-only menu app.

## Status

Development-only. This slice is not production-ready and must not hold real secrets. V1 is agent-only: agent-accessible interfaces cannot return record values or copy them to a pasteboard. Protected provisioning and secret use inside typed HTTP remain.

Implemented in `core`:

- Deterministic CBOR records with UUID version vectors, tombstones, merge, and conflict copies.
- Signed `LVLT` v1 envelopes with bounded parsing, recipient stanzas, trusted-writer checks, and signature verification before unwrap or decryption.
- ChaCha20-Poly1305 encryption and the documented hybrid KEK combiner with published test vectors.
- Atomic `vault.bin` storage with `fsync`, atomic rename, and ten rotating backups outside the sync directory.
- Offline `LVRC` v1 recovery archives with Argon2id passphrase wrapping, authenticated manifests, bounded import, and atomic owner-only export.
- Hash-chained in-memory or persistent audit events shared by every service gateway in a core.
- Exact project/key/TTL CLI grants, one-use request-bound agent HTTP approvals, and secret scrubbing.
- Typed outbound HTTPS with immutable routes, strict origin and header validation, bounded responses, no redirects, internal record injection, and sanitized results. C, Swift, role-scoped XPC, and stdio MCP retain this path.
- `zeroize`-backed record values and redacted debug output.
- Authenticated encrypted merge with retained-recipient sealing and two-revision validation.
- Opaque C handles with trusted authorization, clock, signing, and revision callbacks.
- Record creation, update, tombstones, conflict resolution, and metadata reads. The C ABI has no plaintext record getter, DEK getter, CBOR getter, or signing-seed getter.
- A SwiftPM wrapper for record operations and encrypted seal/open/merge round trips using fixture software callbacks.
- Role-scoped Mach-XPC protocols, a serialized broker, a thin `vault` CLI with no-echo terminal provisioning, a stdio MCP server, and a locked metadata-only owner palette.
- Fresh-auth workspace profiles for exact repeat read plans, bound to canonical helper launch evidence and full all-architecture signing identity, with Data Protection persistence, lock suspension, revocation, and no credential-write grants.
- A separate host-only `VaultProvisioning` library that validates owner-only secret-request files, saves and uses a credential once, or injects it once without persistence. Both modes wipe staging buffers and report cleanup failures.
- A compiled `VaultSecureEnclave` provider using Secure Enclave ML-KEM-768 and P-256 key agreement, scoped Data Protection persistence, and private Ed25519 writer signing. It has no software ML-KEM fallback.
- A missing-credential MCP result with project, record name, kind, and fixed `saveAndUse` or `useOnce` next actions only. Secret input stays outside agent requests.

Not implemented:

- A T3 `request_secret` wrapper that selects save-and-use or one-use, plus verified production host identity for the file-provisioning and ephemeral-injection adapter. The repository implements only the host-side file validation, mutation, scoped grant consumption, and Core resolver.
- Physical one-prompt Secure Enclave verification, signed-host Touch ID validation, and a configured production daily-unlock flow.
- A signed XPC application host, production grant UI, registered Mach services, or release helper identities.
- Live project-scoped T3 launch configuration and hardware-verified workspace-profile approval and lifecycle behavior.
- Device pairing commands, sync transport, discovery, `vault.lock`, or automatic sync.
- Signed-host verification of Data Protection Keychain access groups and rollback storage.
- Browser login products, palette copying, and environment execution. These are post-V1 goals.

The software key providers in tests exercise portable traits only. They are not secure storage.

## V1 boundary

[docs/V1_AGENT_SURFACES.md](docs/V1_AGENT_SURFACES.md) lists the exact remaining agent operations and post-V1 exclusions. In short, agents can use typed HTTP with sanitized responses. Local interactive provisioning and granted removal remain on the CLI. Piped secret input and secret-looking environment input are refused. The host provisioning library adds no CLI command, metadata query, or agent-callable secret argument. No CLI command, MCP tool, C export, Swift wrapper, app action, or browser product exposes a stored record password.

The owner app displays project, name, kind, URL, username, modification time, and revision only when its trusted host has loaded a vault. Locking clears that metadata and erases grants. The app has no copy action or pasteboard implementation.

## Layout

```text
core/                  portable Rust crate
core/src/              model, crypto, storage, merge, audit, policy, agent HTTP, C ABI
core/include/          public C header
core/test-vectors/     deterministic JSON vectors and expected hex
core/tests/            integration tests
macos/VaultCoreFFI/    SwiftPM wrapper and fixture tests
macos/VaultApp/        XPC protocol, broker, CLI, MCP, menu app, and tests
docs/BUILD_PLAN.md     project plan with V1 boundaries
docs/V1_AGENT_SURFACES.md current agent and owner surfaces
docs/FORMAT.md         implemented wire format
docs/FFI.md            C ABI, callbacks, ownership, and builds
docs/RECOVERY.md       offline recovery format and restore requirements
docs/MACOS_KEYCHAIN.md Keychain adapters and signed-host limits
docs/MACOS_SECURE_ENCLAVE.md real provider semantics and physical verification gates
docs/MACOS_XPC_CLI.md  transport, provisioning, and broker boundaries
docs/SECURE_FILE_PROVISIONING.md host-only file checks and T3 wrapper limits
docs/MACOS_MENU_APP.md metadata palette and lifecycle behavior
docs/AGENT_HTTP.md     typed HTTP validation, scrubbing, and adapter limits
docs/THREAT_MODEL.md   guarantees and residual risks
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
swift build --package-path macos/VaultApp --arch arm64 --product OpenPass
swift build --package-path macos/VaultApp --arch arm64 --product VaultProvisioning
swift build --package-path macos/VaultApp --arch arm64 --product VaultSecureEnclave
```

The fixture echo transport and `op_core_test_*` symbols use a separate Cargo target directory. Set the absolute archive path only for the two isolated Swift test commands:

```sh
CARGO_TARGET_DIR=target/ffi-fixtures cargo test -p openpass-core --all-targets --features ffi-test-fixtures
CARGO_TARGET_DIR=target/ffi-fixtures cargo clippy -p openpass-core --all-targets --features ffi-test-fixtures -- -D warnings
CARGO_TARGET_DIR=target/ffi-fixtures cargo build -p openpass-core --features ffi-test-fixtures
OPENPASS_FFI_FIXTURE_ARCHIVE="$PWD/target/ffi-fixtures/debug/libopenpass_core.a" swift test --package-path macos/VaultCoreFFI --arch arm64
OPENPASS_FFI_FIXTURE_ARCHIVE="$PWD/target/ffi-fixtures/debug/libopenpass_core.a" swift test --package-path macos/VaultApp --arch arm64
```

Do not set the fixture variable for application builds. After isolated testing, repeat production builds with it unset. This check prints nothing and fails if a final product contains a fixture symbol:

```sh
for product in vault VaultMCP OpenPass; do
  if nm -gU "macos/VaultApp/.build/arm64-apple-macosx/debug/$product" | grep 'op_core_test_'; then
    exit 1
  fi
done
```
