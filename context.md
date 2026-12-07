# OpenPass review context

This document explains the repository as it exists on `dev` at `a488995d9efc4a8dda332381aabb416ecca5ee67`. It is a map for design and security review, not a production-readiness claim. `main` is intentionally still the initial stable commit; all implementation work is on `dev`.

## 1. The product in one paragraph

OpenPass is a local, macOS-first credential broker for coding agents. An agent should be able to discover approved credential names and cause those credentials to be used in narrowly defined HTTPS requests without receiving the credential text. The vault remains encrypted on local disk; device keys are intended to live in the Secure Enclave and Data Protection Keychain. The agent-facing process speaks JSON-RPC over stdio, while the trusted local components use Mach XPC. There are no TCP listeners or Unix-domain sockets.

The immediate product is not a general password manager GUI, browser extension, cloud vault, or `.env` replacement. It is an agent tool that can eventually say, in effect: “this project has the credential required by this approved API operation; the broker will use it without showing it to me.” If the credential is missing, the user should be able to save it or supply it for one operation through a protected prompt.

## 2. Current state and honest boundaries

The repository contains substantial implementation and a sizeable fixture-backed test suite. It does **not** yet constitute an installable, verified production system. Tests use fixture cryptography, fake Security.framework backends, nonsecret fixture values, and unsigned development binaries unless explicitly stated otherwise.

Implemented in source:

- A Rust vault format with signed, encrypted envelopes; record operations; merging; bounded parsing; atomic local persistence; recovery archives; and audit chaining.
- An opaque C ABI that deliberately has no plaintext credential getter, DEK getter, signing-seed getter, or general environment-export operation.
- Swift wrappers for the Rust core, local encrypted-file storage, writer trust, revision floors, and workspace-profile persistence.
- A role-scoped XPC broker and a stdio MCP helper supporting metadata search and typed `http_request` operations.
- Per-operation approval, exact persistent workspace read profiles, and separate metadata grants.
- Save-and-use and one-use credential ingestion through owner-only files in the trusted host library.
- A compiled Secure Enclave provider using `SecureEnclave.MLKEM768` and P-256 key agreement, Data Protection persistence, and private Ed25519 writer signing. It has no software ML-KEM production fallback.

Not complete:

- The actual T3 `request_secret(delivery: "file")` provisioning adapter and user choice flow are not connected. The host-side file provisioning library exists; a live T3 conversation cannot yet exercise the complete missing-credential flow.
- No signed host/helper installation, configured Team ID, signing certificate, registered production Mach services, or production approval UI exists.
- The Secure Enclave provider has not been exercised against physical keys, real Keychain entitlements, actual Touch ID prompts, or a signed host. Its current tests prove interface and policy behavior with fakes, not hardware isolation.
- Live project-scoped T3 MCP launch configuration has not been installed or tested. The workspace launch binding is not a T3 session GUID.
- There is no supported command that creates an empty vault or bypasses the locked state. Production startup remains fail-closed until a valid vault, provider, identities, and configuration exist.
- No real credentials should be stored by this development build.

Some longer-lived documents retain historical wording from before the compiled provider or workspace profiles landed. Where wording conflicts, inspect the implementation and the current hardware/release caveats in `README.md`, `docs/MACOS_SECURE_ENCLAVE.md`, and `docs/MACOS_WORKSPACE_PROFILES.md`. “Provider compiled” and “production hardware behavior verified” are separate claims throughout this project.

## 3. Languages, frameworks, and external dependencies

### Rust

The portable core uses Rust 2024 with minimum Rust 1.85. It builds as an `rlib`, static library, and dynamic library. There is no async runtime, web service, database server, or standalone Rust daemon.

Primary dependencies:

- `ciborium`: deterministic CBOR parsing and encoding.
- `chacha20poly1305`: envelope encryption and authenticated additional data.
- `ed25519-dalek`: strict writer signatures and verification.
- `argon2`: Argon2id recovery-archive key derivation.
- `sha2`, `sha3`, and `hmac`: hashing, the hybrid-secret combiner, audit chaining, and recovery authentication.
- `p256`: validation of P-256 public material at the portable cryptographic boundary.
- `uuid`: vault, device, writer, record, and operation identifiers.
- `zeroize`: best-effort erasure of Rust-side secret-bearing buffers.
- `ureq` with `rustls`: outbound HTTPS only, with redirects and environment proxy use disabled.
- `url`: bounded URL and origin handling.

RustCrypto supplies the classical envelope and recovery primitives. The production hybrid key provider is implemented in Swift because Secure Enclave ML-KEM is exposed through Apple CryptoKit, not by substituting a software KEM in Rust.

### Swift and Apple frameworks

Swift 6 and SwiftPM build the macOS layer. The host targets macOS 26 and was compiled with Xcode 27.2 / macOS 27.2 SDK.

- `Foundation`: values, serialization, locking, threads, and process boundaries.
- `Security`: `SecCode`, code-signing requirements, Code Directory hashes, and Data Protection Keychain queries.
- `CryptoKit`: Secure Enclave ML-KEM-768, P-256, Ed25519 writer signing, and workspace key hashing.
- `LocalAuthentication`: fresh device-owner authentication for protected operations.
- `SwiftUI`: the small metadata-only menu host; it is not the primary agent product.
- AppKit workspace notifications and Core Graphics idle information: lock lifecycle behavior.

There is no Node.js, React, Electron, Python service, cloud SDK, MCP SDK, or separate HTTP server. MCP JSON framing and validation are implemented in Swift.

## 4. Repository structure

```text
OpenPass/
├── Cargo.toml                 Rust workspace, compiler baseline, release profile
├── Cargo.lock                 Locked Rust dependency graph
├── README.md                  Build commands and top-level implementation status
├── context.md                 This architecture and review guide
├── .gitignore                 Generated Rust/Swift/Xcode products and vault files
├── core/
│   ├── Cargo.toml             Rust library targets, dependencies, fixture feature
│   ├── include/openpass_core.h
│   │                          Public C ABI declarations
│   ├── src/
│   │   ├── lib.rs             Module registration; macOS core-dump disabling
│   │   ├── model.rs           Records, secret kinds, identifiers, bounded sizes
│   │   ├── cbor.rs            Canonical CBOR handling
│   │   ├── records.rs         Authorized create/update/delete/read/conflict behavior
│   │   ├── policy.rs          Direct Rust grants and response redaction primitives
│   │   ├── crypto.rs          Hybrid-combiner and cryptographic helpers
│   │   ├── format.rs          LVLT envelope encode/open and recipient stanzas
│   │   ├── merge.rs           Deterministic record merge and conflict copies
│   │   ├── sync.rs            Authenticated staged envelope merge/adoption
│   │   ├── storage.rs         Atomic encrypted-file writes and external backups
│   │   ├── recovery.rs        LVRC offline encrypted recovery archives
│   │   ├── audit.rs           Hash-chained in-memory/persistent audit events
│   │   ├── agent.rs           Request plans, routes, header injection, HTTP, scrubbing
│   │   ├── ffi.rs             Opaque handles, callbacks, C operations, memory ownership
│   │   ├── device.rs          Device-directory and recipient validation
│   │   ├── pairing.rs         Bounded pairing primitives, not a finished user workflow
│   │   ├── login_url.rs       Strict HTTPS login URL normalization
│   │   └── error.rs           Core error taxonomy
│   ├── test-vectors/          Deterministic cryptographic/format vectors
│   └── tests/                 Ordinary and feature-gated Rust integration tests
├── macos/
│   ├── VaultCoreFFI/
│   │   ├── Package.swift      Selects normal or explicitly isolated Rust archive
│   │   ├── Sources/CVaultCore/
│   │   │                      C module map and mirrored public C header
│   │   ├── Sources/VaultCoreFFI/
│   │   │   ├── VaultCoreFFI.swift
│   │   │   │                  Swift ownership, opaque core calls, agent plans, errors
│   │   │   ├── VaultFileStore.swift
│   │   │   │                  Encrypted vault-file adapter over Rust atomic storage
│   │   │   ├── KeychainStores.swift
│   │   │   │                  Data Protection writer/revision storage and shared queries
│   │   │   └── WorkspaceProfileStores.swift
│   │   │                      Bounded DP Keychain profile/index storage
│   │   └── Tests/             Core wrappers, memory ownership, fake Keychain, fixtures
│   ├── VaultApp/
│   │   ├── Package.swift      Products and target dependency graph
│   │   ├── Sources/VaultProtocol/
│   │   │                      Secure-coded DTOs, XPC roles/interfaces, persistent client,
│   │   │                      workspace launch evidence and wire limits
│   │   ├── Sources/VaultProvisioning/
│   │   │   └── SecureFileProvisioner.swift
│   │   │                      Owner-only file input, save/use-once, wiping and cleanup
│   │   ├── Sources/VaultBrokerCore/
│   │   │   ├── BrokerConnection.swift
│   │   │   │                  Admitted sessions, roles, grant requests, listener setup
│   │   │   ├── PeerAdmission.swift
│   │   │   │                  SecCode validation and retained all-architecture identity
│   │   │   ├── Grants.swift   Connection, metadata, operation, and ephemeral scopes
│   │   │   ├── GrantCoordinator.swift
│   │   │   │                  Pending UI approval state and fixed-deadline handling
│   │   │   ├── SerializedVault.swift
│   │   │   │                  One-thread core ownership, persistence, planning, execution
│   │   │   ├── WorkspaceProfiles.swift
│   │   │   │                  Profile codec, durable state, exact matching, fresh auth
│   │   │   ├── VaultLifecycle.swift
│   │   │   │                  Idle/sleep/screen/session locking
│   │   │   ├── VaultHostComposition.swift
│   │   │   │                  Provider/trust/storage composition and listener creation
│   │   │   ├── FreshAuthenticator.swift
│   │   │   │                  Zero-reuse device-owner checks for sensitive host changes
│   │   │   └── PaletteFilter.swift
│   │   │                      Nonsecret metadata filtering for the menu host
│   │   ├── Sources/VaultSecureEnclave/
│   │   │   ├── CryptoKitSecureEnclaveEngine.swift
│   │   │   │                  Actual CryptoKit key generation, loading, KEM and ECDH
│   │   │   ├── SecureEnclaveKeyStore.swift
│   │   │   │                  Scoped handle/seed/public identity persistence and rollback
│   │   │   └── SecureEnclaveHybridProvider.swift
│   │   │                      Hybrid callbacks, authenticated unwrap and writer signing
│   │   ├── Sources/VaultMCP/
│   │   │   ├── main.swift     Launch-directory bootstrap before stdio processing
│   │   │   ├── MCPServer.swift
│   │   │   │                  Allowed tools, metadata results, request forwarding
│   │   │   └── MCPJSON.swift  Strict bounded JSON-RPC value/parser/encoder
│   │   ├── Sources/VaultCLI/
│   │   │                      Owner CLI, nonsecret status, no-echo terminal provisioning
│   │   ├── Sources/OpenPass/
│   │   │   ├── OpenPassProductionHost.swift
│   │   │   │                  Fail-closed production-host composition entry
│   │   │   ├── OpenPassModel.swift
│   │   │   │                  Locked metadata model and owner approval presentation
│   │   │   ├── OpenPassApp.swift
│   │   │   │                  Small menu application, not the primary product surface
│   │   │   └── Resources/     Menu assets
│   │   └── Tests/             Unit and integration tests for every application module
│   └── OpenPassHost/
│       ├── OpenPassHost.xcodeproj
│       │                      Host project referencing the two local Swift packages
│       └── Config/
│           ├── Team.xcconfig  Placeholder Team ID; must not be guessed
│           ├── Shared.xcconfig
│           ├── OpenPass-Info.plist
│           └── *.entitlements
│                              Host/helper hardened-runtime and Keychain declarations
├── docs/
│   │                          Detailed format, threat, transport, hardware, and V1 docs
├── brand/
│   │                          Logos, wordmarks, previews; no executable/security logic
└── target/                    Generated Rust archives and binaries; not source-controlled
```

`.build`, `.swiftpm`, and Xcode DerivedData are also generated. Nothing under generated build directories should be reviewed as authoritative source.

## 5. Architecture and dependency direction

### Process and module layout

```text
T3 Code project launch (intended deployment, not yet verified live)
                 │ stdio MCP JSON-RPC
                 ▼
Signed VaultMCP helper
  - accepts only bounded protocol requests
  - captures its launch directory
  - contains no credential getter
                 │ role-scoped Mach XPC
                 ▼
Signed OpenPass broker host
  - authenticates peer using SecCode and full CDHash identity
  - issues/consumes one-use grants
  - matches exact persistent workspace profiles
  - serializes Core access on one dedicated thread
                 │
                 ▼
VaultCoreFFI / C ABI / Rust static library
  - validates the exact registered route and operation plan
  - authorizes and resolves records internally
  - injects secret-bearing headers inside Rust
  - performs outbound HTTPS, then scrubs responses
                 │
                 ▼
Encrypted local vault + DP Keychain + audit storage

Within the trusted host:
CryptoKit Secure Enclave provider ──┐
Data Protection writer/revisions ──┼── Core constructors and protected vault operations
Fresh LocalAuthentication checks ───┘
```

Swift dependencies point inward from interfaces to the broker and Core:

```text
VaultProtocol
    ├── VaultCLI
    ├── VaultMCP
    └── VaultProvisioning
             └── VaultBrokerCore
                      └── VaultSecureEnclave
                               └── OpenPass
VaultCoreFFI also supplies the broker, Secure Enclave provider, and Core-facing file storage.
```

`VaultProtocol` carries no secrets through agent operations. `VaultProvisioning` accepts a secret input file but does not expose an MCP method for it. `VaultBrokerCore` mediates XPC and profiles. `VaultSecureEnclave` implements host cryptography. `OpenPass` is a composition host, not an alternative secret pathway.

The intended helper identities are distinct signed bundles for CLI and MCP. Each XPC connection is checked against an exact Team ID, bundle ID, and role requirement. The broker retains the validated architecture-specific CDHashes instead of accepting only a boolean. A new build no longer matches an old workspace profile even with the same bundle identifier.

### Why Rust owns the plaintext-use operation

Earlier designs could easily turn into “retrieve a password through Swift and pass it to an API.” That would expose the value to more processes and create pressure for a general getter. The current design moves substitution into the Rust gateway. The agent provides an intent—registered service, method, path, and declared header expressions—not an arbitrary URL or credential. Rust resolves the internal binding and builds the request after validation.

This is why `agent.rs` is a security boundary, not merely an HTTP convenience wrapper. It validates the configured origin, route, headers, body limits, and approval-derived authorization. At most one transport attempt follows. It then removes raw values and complete injected header values from raw, JSON-escaped, and percent-encoded response representations before lossy UTF-8 conversion.

The remote API can of course see the credential and request data. Local confidentiality does not imply that a third-party service is trusted, nor that every field in an API response is safe. The gateway specifically protects the injected credential in its local output; upstream database/API privacy is a separate concern.

### The local vault envelope

`model.rs` owns logical records. `records.rs` serializes their payload. `format.rs` wraps the payload in an `LVLT` envelope using a fresh data-encryption key, ChaCha20-Poly1305, recipient stanzas, and an Ed25519 signature. Writer trust and signature checks precede private-key use and decryption. CBOR canonicalization and strict bounded readers prevent ambiguous or unbounded inputs.

The daily hybrid combines ML-KEM-768 and P-256 outputs through the documented domain-separated hash combiner. The Swift provider encapsulates to configured public recipients and decapsulates only the matching local recipient material. The Ed25519 writer seed is stored privately in a scoped Data Protection item and used internally for signing. No application response contains that seed.

Changing a vault means more than editing a JSON file. Mutations seal for retained recipients, validate writer and revision relationships, write the encrypted envelope durably, and then advance revision state. Disk and Keychain are not one atomic transaction; a post-write Keychain failure therefore requires reload rather than pretending the write never happened. Recovery uses a separate `LVRC` archive and Argon2id passphrase wrapping, not a fallback daily unlock password.

### Why XPC and stdio, rather than sockets

The agent and broker do not need a network service. Stdio gives T3 a child-process boundary. Mach XPC lets macOS supply an audit token, which the broker resolves to a `SecCode` and validates against its exact signing requirement. TCP or Unix sockets would make peer identity, routing, and exposure additional problems without solving a V1 requirement.

The MCP process is still treated as untrusted for secret-resolution purposes. A signed helper is a prerequisite for admission, not a blanket authorization to access every project record. Each secret use requires either a matching one-use operation grant or an exact persistent workspace read profile.

## 6. Authorization and workspace profiles

There are intentionally different capabilities:

| Capability | Scope | Lifetime |
| --- | --- | --- |
| Metadata search | Exact project and separate metadata store | Per-connection, short TTL |
| Owner credential mutation | Exact project/record and owner grant flow | Separate from agent read grants |
| Ordinary agent HTTP | Complete immutable operation plan, connection, role, vault epoch | One use, one-minute approval window |
| Persistent agent read | Exact approved GET plan, workspace launch evidence, full signing identity | Durable until paused/revoked, suspended while locked |
| One-use provisioning secret | Exact operation and record binding | One execution; no stored credential |
| Export, pairing, recovery, deletion, provisioning changes | Their own protected owner actions | Never inherited from a site-read profile |

Before receiving a persistent match, the current MCP request is recomputed into the same `VaultAgentRequestPlan` used by one-use approvals. The stored operation includes the service, operation, trusted origin, canonical target, method, record bindings, and request/header/body digests. The broker then rechecks session activity, unlocked profile state, workspace device/inode/path evidence, and the peer's live code-signing identity. A mismatching body, header, origin, workspace, record, or helper build does not gain approval.

The launch directory is obtained by opening and inspecting the helper's real current directory. Agents cannot supply `workspace`, `profileID`, `cdHash`, `origin`, or persistent-grant fields through MCP. T3's project-scoped launch configuration is the intended way to select that directory. This is trusted launch evidence only; the implementation does not claim to possess an internal signed T3 session identifier.

Persistent profiles are not meant to be automatic convenience bypasses. Host-only grant, pause, resume, and revoke operations require fresh zero-reuse device-owner authentication. The DP Keychain stores bounded versioned profile metadata, not secret values or host approval objects. Locking suspends all matches and clears ephemeral grants. Unlocking permits fresh matches only after each request's identity and launch checks; it does not recreate old session grants.

## 7. Missing credentials and protected ingestion

A missing record produces only bounded metadata: project, record name, kind, `missing: true`, and the constant `saveAndUse` / `useOnce` next actions. The model cannot use this response as a plaintext getter.

The intended choices are:

**Save and use.** A protected T3 flow supplies a file through `request_secret(delivery: "file")`. Trusted host code validates that the path refers to the expected owner-only regular file, reads a bounded value, persists it through the normal granted mutation path, removes the source, and invokes the immutable agent request once. If persistence succeeds but HTTP fails, the result must preserve that important distinction. Deleting the new vault record as a fake rollback would create another authorization failure and is explicitly avoided.

**Use once.** The host consumes the exact operation approval before reading the file. It passes a host-owned buffer into an ephemeral resolver, without adding a secret argument to MCP or XPC. Rust checks the plan and exact record binding, performs the normal authorization and injection work, invokes transport at most once, and scrubs the response. No general `set`, vault save, Keychain revision advance, `.env` file, or stored alias is created. Replay uses a new approval.

File provenance checks use `lstat`, a no-follow descriptor, descriptor metadata comparison, owner and permission checks, size bounds, and final metadata checks. Staging buffers are wiped and source deletion plus parent-directory synchronization are attempted on every outcome. A cleanup failure overrides an otherwise successful result because silently leaving a secret file behind would mislead the user.

The library exists now. The real T3 adapter that asks the user, creates the expected file, selects the mode, and invokes the trusted host remains to be connected. That integration must not put the secret content into a tool argument, terminal command, environment variable, log, or chat message.

## 8. Storage and lifecycle failure behavior

Encrypted vault files use owner-only permissions, file and parent-directory `fsync`, atomic replacement, and rotating backups outside the sync directory. `O_NOFOLLOW` and layout validation protect supported file operations. These mechanisms assume a single coordinated writer, not arbitrary multi-process writes to the same directory.

`SerializedVault` owns each Rust core on one dedicated `Thread`. Rust handles reject cross-thread and reentrant calls; the Swift executor enforces allocation, operations, reload, and shutdown on that consistent thread. This avoids relying on a serial dispatch queue, which may move work between threads.

Lock, sleep, screen sleep, session resignation, idle timeout, and reload erase session grants and suspend persistent profile matching. In-flight or pre-wire audit failures must not accidentally turn into retries or release unsanitized output. Late failures after an external request cannot undo that request, so the code returns a failure rather than hiding the uncertainty.

Memory hygiene is best effort, not an absolute erasure guarantee. Rust zeroizes its own secret-bearing values. Swift `Data`, CryptoKit, `String`, bridging, XPC encoding, Security.framework, network stacks, swap, and crash infrastructure can make copies outside Rust's control. The design reduces exposure but does not claim immunity from a malicious broker, root attacker, debugger, or total host compromise.

## 9. The approach used during implementation—and why

### Start by deleting plaintext-returning product shapes

The agent version was narrowed deliberately. Browser autofill, clipboard copying, human plaintext `get`, arbitrary child-process environment injection, and `.env` provisioning are not V1 interfaces. They were not retained as hidden fallbacks. Adding them while the trust boundaries were still developing would make every future grant and audit guarantee harder to establish.

### Make absence of capability structural

Rather than adding a plaintext getter with a warning, the C ABI and protocol omit the getter. Search uses its own redacted DTOs rather than filtering rich owner objects. Profiles and metadata grants occupy different stores. Service names and record placeholders are not treated as arbitrary URLs or policy expressions. Reviewers should be alert to any change that replaces this with a generic “client asks, host obeys” interface.

### Bind authorization to the thing that will actually execute

A project-level credential grant is too coarse for arbitrary outbound actions. Ordinary HTTP approvals bind normalized service/route/target/method/header/body data and the exact record bindings. The grant is consumed once. A changed operation must not quietly reuse it. A legacy project grant cannot stand in for an operation approval.

The same thinking produced exact persistent plans rather than “this workspace can use the internet with this credential forever.” Stability across T3 conversations comes from durable, narrow read plans, not a general persistent secret capability.

### Put host identity beneath workflow logic

A user-changing helper binary must invalidate stored trust. Therefore peer admission now precedes session creation and retains all architecture CDHashes after successful `SecCode` validation. The identity is checked again for every persistent match. Team ID and bundle ID alone are insufficient. A launch-directory attestation is accepted once per MCP connection; it is not accepted repeatedly as a self-assertion from the agent.

### Separate ephemeral secret handling from vault mutation

One-use secret injection would be simpler if it temporarily inserted a record and deleted it afterward. That approach was rejected because it would create persistence, revision changes, deletion grants, and cleanup uncertainty. The ephemeral path instead supplies a host-owned buffer to a narrowly scoped Rust execution method after grant consumption. The old `VaultRemote.agent` request itself remains free of secret fields.

### Preserve partial-failure truth

Save-and-use can legitimately leave a credential persisted even when the later API operation fails. That result is reported as partial success, not as a clean success or rolled-back failure. Filesystem/Keychain persistence similarly uses explicit reload after inconsistent outcomes rather than faking an atomic transaction that the platform does not provide. Cleanup errors and hardware provisioning rollback remain visible.

### Use fail-closed composition instead of demonstration shortcuts

`OpenPassProductionHost` does not create a fake vault, insert a software production KEM, or treat a passphrase as daily unlock. If the provider, trust store, envelope, or required configuration is absent, it does not start useful listeners. Unsigned Xcode builds verify compilation only; they are not accepted as evidence that production peer admission or entitlements work.

### Build tests around negative capabilities

Tests cover missing fields hop through the same boundaries as valid calls: wrong identity, wrong workspace, tampered profile, replayed approval, altered method/path/header/body, unsafe file permissions, invalid UTF-8, authorization failure, transport failure, and cleanup failure. FFI tests exercise allocation ownership, invalid pointers and bound checks. Isolated fixtures test request execution without contacting real services. Production products are checked for absence of `op_core_test_` fixture symbols.

Tests that use fake providers establish software behavior only. A green suite does not prove physical Secure Enclave support, correct prompt count, signed-team access, real Keychain entitlements, or safe live T3 process supervision.

## 10. Goal for the working agent version

The target milestone is a local T3 beta with the following user experience:

1. The user installs a signed OpenPass host and provisioned helper identities with valid DP Keychain access groups.
2. The user creates or opens a legitimate device-bound vault through hardware authentication. The host never silently creates a software-backed production vault.
3. T3 starts the OpenPass MCP helper for each project workspace. The helper attaches to the broker using signed build and launch evidence.
4. The agent can search only approved project/name/kind metadata. It cannot retrieve values, notes, usernames, URLs, or record IDs.
5. The agent can request a configured, read-only API operation. Exact previously approved operations can run without repeated prompts within the same valid workspace/build profile, unless locked, paused, revoked, or changed.
6. If a credential is missing, T3 asks the user privately whether to save it or use it once. A protected secret delivery reaches trusted host code, never the model, provider context, shell, or child environment.
7. Locking pauses use, unlocking restores only valid revalidated profiles, helper updates require new approval, and sensitive writes still request their own owner authorization.
8. Network use stays constrained to explicitly configured origins/routes. Remote request contents remain the user's separate trust decision.

This milestone does **not** require a broad password-manager GUI, browser login product, clipboard feature, arbitrary command runner, cloud credential storage, or general-purpose human plaintext export. Those are separate product efforts and should not be inserted as shortcuts to make the beta appear complete.

## 11. Remaining work toward that milestone

In dependency order:

1. **Trusted T3 provisioning adapter.** Connect `request_secret(delivery: \"file\")` to the existing host flow; let the user choose save or single-use privately; preserve expected-file and cleanup guarantees; return only mutation/status and sanitized operation results.
2. **Signed composition and installation.** Supply the real Team ID and certificate, complete App IDs/access-group entitlements, construct the provider and writer trust configuration, and register the real host and helper services. A valid first-vault creation workflow must replace the current explicit unavailability without weakening fail-closed behavior.
3. **Profile and provisioning approval UX.** Expose the host-only fresh-auth profile authority and exact missing-secret choices through owner-controlled UI. No MCP JSON field should be allowed to approve its own workspace or profile mutation.
4. **Live T3 integration.** Configure and verify project-scoped helper launches, workspace continuity across conversations/providers, private missing-secret completion, and process replacement/reconnect behavior.
5. **Signed and physical verification.** Test unsigned/tampered/wrong-team helpers, real DP Keychain group access, Secure Enclave ML-KEM/P-256, one-prompt unwrap, fresh-auth behavior, lock/sleep/resume, revocation races, filesystem failures, and response-leak drills.
6. **Release gate and documentation cleanup.** Reconcile remaining stale status statements, resolve production packaging and audit-head anchoring decisions, then perform an end-to-end review before considering a merge from `dev` to `main`.

No later step should be made green by introducing a software-provider fallback, accepting an agent-declared workspace, weakening code-signing checks, making the vault broadly readable, or adding a plaintext convenience API.

## 12. Recommended review order

1. `docs/THREAT_MODEL.md` — intended assets, guarantees, and residual risk.
2. `core/src/agent.rs`, `core/src/records.rs`, and `core/src/ffi.rs` — internal secret use, authorization, and C ownership.
3. `macos/VaultApp/Sources/VaultProtocol/` — exact agent/XPC data surfaces and unexpected fields/classes.
4. `macos/VaultApp/Sources/VaultBrokerCore/SerializedVault.swift` — grant-to-execution sequence and lifecycle.
5. `macos/VaultApp/Sources/VaultBrokerCore/PeerAdmission.swift` and `WorkspaceProfiles.swift` — identity capture, matching, and revocation.
6. `macos/VaultCoreFFI/Sources/VaultCoreFFI/WorkspaceProfileStores.swift` and `KeychainStores.swift` — DP persistence semantics.
7. `macos/VaultApp/Sources/VaultProvisioning/SecureFileProvisioner.swift` — ingestion, cleanup, and save/use-once distinctions.
8. `macos/VaultApp/Sources/VaultSecureEnclave/` — actual Apple key operations versus fake-backed tests.
9. `VaultHostComposition.swift`, `OpenPassProductionHost.swift`, entitlements, and Xcode configuration — whether required production boundaries can be absent without silently weakening behavior.
10. `docs/V1_AGENT_SURFACES.md`, `docs/AGENT_HTTP.md`, `docs/FORMAT.md`, `docs/FFI.md`, and `docs/MACOS_WORKSPACE_PROFILES.md` — compare documentation against code, including historical status wording.

## 13. Verification model

Run production checks from the repository root with `OPENPASS_FFI_FIXTURE_ARCHIVE` unset:

```sh
cargo fmt --all --check
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo build -p openpass-core
swift test --package-path macos/VaultCoreFFI --arch arm64
swift test --package-path macos/VaultApp --arch arm64
```

Build the isolated fixtures separately and explicitly point both Swift packages at that archive:

```sh
CARGO_TARGET_DIR=target/ffi-fixtures cargo test -p openpass-core --all-targets --features ffi-test-fixtures
CARGO_TARGET_DIR=target/ffi-fixtures cargo clippy -p openpass-core --all-targets --features ffi-test-fixtures -- -D warnings
CARGO_TARGET_DIR=target/ffi-fixtures cargo build -p openpass-core --features ffi-test-fixtures
OPENPASS_FFI_FIXTURE_ARCHIVE="$PWD/target/ffi-fixtures/debug/libopenpass_core.a" swift test --package-path macos/VaultCoreFFI --arch arm64
OPENPASS_FFI_FIXTURE_ARCHIVE="$PWD/target/ffi-fixtures/debug/libopenpass_core.a" swift test --package-path macos/VaultApp --arch arm64
```

Unset the fixture variable before final builds. The two C headers should match. Build `vault`, `VaultMCP`, and `OpenPass`, then check their symbols for accidental fixture inclusion. The unsigned Xcode host build is a compile check, not a signature or entitlement test.

At the recorded milestone, Rust ordinary/feature suites, both ordinary and fixture Swift suites, Clippy, production product builds, symbol checks, plist linting, and an unsigned Xcode host build passed. The principal missing proof is trusted runtime integration: signed process identity, real hardware, real Keychain entitlements, and a live T3 conversation.