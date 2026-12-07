# Threat Model

This document describes what the current `openpass-core` slice does and does not protect. The slice is development-only and is not suitable for real secrets.

## Scope

The repository contains a portable Rust crate, development C ABI, SwiftPM packages, a development XPC broker and CLI, a stdio MCP server, a metadata-only menu app, deterministic test vectors, and tests. V1 removes every agent-accessible plaintext record output. Keychain adapters issue Security.framework queries, but tests use fake backends and no signed host establishes their entitlements. `VaultSecureEnclave` supplies real Secure Enclave ML-KEM-768 and P-256 operations, but there is no verified production macOS application, network listener, or sync transport, and hardware behavior remains untested. Typed outbound HTTPS runs through Rust, C and Swift APIs, role-scoped MCP XPC, and the stdio `VaultMCP` tool with internal record injection and sanitized results.

The test software key providers and Swift callback doubles use deterministic fixture material and provide no hardware-backed security. The C ABI adapts host callbacks to the hybrid provider. `VaultSecureEnclave` is a real provider with scoped Data Protection persistence, not a test double, but no signed host has established its entitlements or physical-key behavior. The passphrase provider is private to offline recovery and cannot unlock the daily vault through the C ABI or Swift.

## Assets

- Record secret values.
- The 32-byte vault DEK.
- Vault integrity and writer authenticity.
- Project-scoped access decisions.
- Audit event ordering and integrity.

## Implemented protections

### Envelope integrity and authenticity

- The whole signed header, including every stanza, the nonce and the ciphertext length, is signed with Ed25519 and authenticated as ChaCha20-Poly1305 AAD.
- `format::open` requires the writer id to resolve through a caller-supplied trusted-writer callback before it verifies the signature.
- Signature verification happens before stanza selection, DEK unwrap and payload decryption.
- Unknown stanza kinds, zero stanzas, unsupported versions, bad signatures, impossible lengths, truncated input and trailing bytes are rejected.
- Header, stanza and ciphertext lengths are bounded before provider-controlled allocation.

### Recovery archives

- `LVRC` v1 derives one wrapping key and one HMAC key with Argon2id. The HMAC covers the archive version, public writer manifest and complete signed envelope.
- The default KDF limits are 65,536 KiB, three iterations and one lane. Parameter checks and overflow checks run before Argon2 allocation or derivation.
- The archive reader and parser enforce bounded sizes. Duplicate, malformed and excess manifest entries are rejected before manifest collection allocation.
- Open verifies the archive HMAC before exposing the manifest to the normal trusted-writer callback. Signature verification still precedes stanza unwrap and payload decryption.
- Recovery accepts one passphrase stanza and one writer. Original device private keys are not needed to restore, but a new device must wrap and sign the payload before normal use.
- Recovery has no persistent high-water mark. Importing an older valid archive can roll back records unless the host applies its normal atomic revision check before adoption.
- The manifest has no external trust anchor. A passphrase holder can create a self-consistent replacement archive with a different writer. Compare returned writer identities with separate trust storage when writer provenance must survive passphrase compromise.
- Fresh interactive GUI authentication for recovery export and import is a release blocker. No GUI integration is implemented.

### Confidentiality

- The CBOR payload is encrypted with ChaCha20-Poly1305 under a fresh 32-byte DEK and a fresh 12-byte nonce from the operating system CSPRNG on every seal.
- A stanza wraps the same DEK for one recipient. Daily unlock has a compiled Secure Enclave provider but no hardware-verified production deployment. Offline recovery implements a private passphrase provider whose wrapping key and derived output are held in zeroizing memory.
- Recovery uses fresh salts and nonzero wrapping nonces, domain-separated HMAC-SHA-256 and fixed-width stanza encoding. Wrong passphrases and modified HMAC tags fail before trust resolution.
- The `combine_hybrid_secrets` helper implements the documented SHA3-256 combiner and is covered by a published vector.
- The C ABI combines callback-produced shared secrets, wraps the DEK in Rust and encodes a bounded hybrid stanza. Sealed and merged envelopes cross the boundary without the DEK or CBOR payload. Recipient lists contain only UUIDs, and each callback receives its operation's recipient UUID. Metadata reads exclude values, notes, and conflict bodies. The C ABI and Swift wrapper expose no general plaintext record read. Protected provisioning accepts record values as inputs, and typed HTTP reads them only inside the core for injection and response scrubbing. The fixture host does not perform real ML-KEM or P-256 key agreement.

### Parsing and canonicalization

- The payload decoder enforces a 4 MiB byte limit, at most 10,000 records, at most 10,000 conflicts, at most 1,024 version-vector entries per record, CBOR depth 32 and 100,000 CBOR items.
- The pre-validator rejects indefinite lengths, tags, truncated items and declared lengths that exceed the input.
- The decoder rejects unknown fields, duplicate fields, duplicate record ids, invalid kinds, empty project or name, empty version vectors, non-canonical encodings and trailing bytes by requiring the canonical re-encoding to equal the input.

### Memory hygiene

- `VaultRecord::value` is a `Zeroizing<String>`, so clones and replacements are wiped on drop.
- Encoding copies are held in zeroizing buffers or zeroized CBOR value trees.
- `VaultRecord` debug output prints the value as `<redacted>`. `Conflict` and `VaultPayload` contain records and therefore inherit the redaction.
- `disable_core_dumps()` sets the macOS `RLIMIT_CORE` soft and hard limit to zero and is covered by a macOS test.
- Callback-produced shared secrets occupy fixed-size `Zeroizing` arrays in Rust and are wiped on success and failure paths.
- C handles reject cross-thread and reentrant operations. Rust catches panics at the C boundary in unwind builds, including the release profile.
- These measures are best-effort inside the Rust process. They do not cover OS swap, hibernation images, crash reporters, debuggers, memory dumps taken by other processes, or copies made by a host application. Swift `Data` copies used for provisioning and callback-produced shared secrets are outside Rust's control.

### Storage

- `AtomicVaultStore` writes `vault.bin.tmp`, calls `fsync`, then renames over `vault.bin` in the same directory.
- The directory is `fsync`ed on Unix.
- The vault file is created with mode `0600` on Unix. Directory permissions are left to the host and umask.
- Ten backups rotate in a separately configured directory that is rejected if it lies inside the sync directory, including through canonical paths at save time.
- The store assumes one writer per sync directory. It does not take an inter-process lock.
- Recovery export uses a unique temporary file in the destination directory, owner-only Unix permissions, file and directory `fsync`, and atomic rename. Failed writes remove the temporary file, and pre-rename failures preserve an existing backup.
- Recovery reads enforce the configured archive limit through both metadata checks and a bounded read. Export and import are not connected to daily vault storage paths.

### Merge

- Version vectors merge per record with per-device maxima.
- Tombstones always win against the same record id, so a stale live copy cannot resurrect a deleted record.
- Concurrent edits and duplicate live `(project, name)` pairs keep a deterministic winner and preserve the other version as a conflict copy.
- Existing conflict copies are retained and deduplicated.
- The output is deterministic, so two peers merging the same pair in either order get identical payload bytes.
- Authenticated merge opens the remote envelope before using its payload, validates its records, computes the deterministic merge, and seals to every retained recipient before revision preflight. Failed authentication, decryption, validation, recipient resolution, sealing or preflight does not stage merged records or return encrypted output. Disk failure discards the stage. Record adoption occurs only after the durable write and revision commit succeed.
- Recipient lists are deduplicated and limited to 16 unique UUIDs before KEM calls. Removing a recipient seals only the retained set, so that recipient gets `MissingRecipient` from the result. The narrow internal device plan refuses removal of its current writer, so its removal path cannot delete the final writer. There is no pairing approval flow.

### Policy and scrubbing

- Grants match exact project and key strings and expire at `now >= expires_at`.
- Empty projects, empty keys and zero TTL grants are rejected.
- `VaultRecords` checks a live exact grant on every single-record read or mutation. Listing filters each record independently and does not turn denial or expiry into a list-wide error.
- Updates and deletions require the current vault revision as their base, preventing an obsolete snapshot from overwriting a newer mutation in the same owned value. This is optimistic local concurrency control, not protection against replaying an older valid envelope.
- Conflict selection requires authorization for both sides. Resolution never converts a tombstone into a live record and rejected or repeated resolution leaves the payload unchanged.
- The C ABI resolves authorization through its narrow `Authorization` trait and host callbacks. Record calls do not accept grants, `Policy`, caller time or caller-selected writer identities. Exact project denial, record denial and expiry remain distinct statuses.
- The broker device UUID is fixed when the C handle is created. Seals use that identity and an Ed25519 signing callback; no Ed25519 seed crosses the C ABI.
- Owner metadata getters and lists include only id, project, name, kind, URL, username, modification time, and vault revision. Agent `vault_search` uses independent DTOs limited to project, name, kind and `truncated`; it requires a separate exact project approval and returns no ID, URL, username, notes, timestamp or value. No C or Swift operation returns a record value. Internal typed HTTP record access uses the record set returned by one matching operation approval and returns sanitized public results. Search approval never authorizes mutation or transport.
- Failed open or merge leaves the previous `VaultRecords` unchanged, including after signature, decode, payload-validation, sealing and rollback failures. Create-vault rejects state replacement. Mutation, seal, merge and metadata outputs start empty on every path.
- Tombstone values are zeroized on deletion and when a payload is adopted by `VaultRecords`. Mutation arithmetic is checked so revision or counter overflow cannot wrap.
- Scrubbing removes every occurrence of each non-empty supplied secret, choosing the longest match at the earliest position, and ignores empty secrets.
- The redaction marker is `[REDACTED]`. A secret whose text is itself a substring of that marker is not a supported case.

### Typed agent HTTP

- `AgentGateway::execute` validates configured routes, typed arguments, query keys and body policy before record authorization. `VaultRecords::get` then enforces an exact live grant for the single project/record injection binding. Transport is not called unless all preceding checks pass.
- Public execution cannot select an origin, arbitrary path, method or caller header. Requests are built only from an exact configured HTTPS origin, an immutable typed route and validated arguments. Origins reject IPv4 literals, `localhost`, zero-padded ports and non-DNS host forms. Literal and argument segments reject dot segments, encoded separators, slashes and backslashes. Query values are percent encoded and unexpected query keys fail closed.
- Fixed headers have canonical lowercase names. Fixed values, injection prefixes and stored credentials accept only visible ASCII plus space. Tabs, other controls and non-ASCII text fail before injection. Services have exactly one bound injection header whose name cannot collide with a fixed header. Request debug output omits URL and body content and redacts every header value.
- `UreqTransport` uses ureq 3.1.0 with rustls, HTTPS-only mode, zero redirects, disabled environment proxy use, bounded response headers, a connect timeout and a global timeout. Every 3xx status is independently rejected by both adapter and gateway. Redirect locations and response headers never enter public responses or audit events.
- Transport results have no response-header or raw-error field. Public transport errors are static variants; the private ureq error and source text are zeroized on drop. Invalid status codes and raw response bodies over 65,536 bytes fail closed. The adapter reads at most 65,537 raw body bytes before declaring an oversized body.
- The gateway scrubs raw response bytes before lossy UTF-8 conversion. For nonempty secrets it removes both the raw record value and the complete injected header value, preferring the longer overlapping match. Matching covers raw bytes plus mixed percent and standard JSON escapes for individual secret bytes, with case-insensitive hexadecimal digits. Empty secrets do not trigger scrubbing. Scrubbed output remains bounded at 65,536 bytes. Base64, HTML entities, compression, encryption and insertions between secret bytes are not decoded.
- Gateway-owned injected values, request bodies, URLs, raw response bodies and adapter error strings use zeroizing storage. ureq, rustls and OS buffers are outside this guarantee. No memory locking or guarantee against all transient copies is provided.
- `AuditKind::AgentRequest` logs only configured service, matched route's audit name, method, fixed outcome and status. Unknown routes become `UNKNOWN`, and invalid service labels become `INVALID`. Agent audits never include origin, path, query, headers, body, project, record id, secret, redirect location or raw errors. Readiness and capacity checks run before secret access and transport. A late append failure does not release response data, but cannot undo an external request. Ephemeral injection instead appends its fixed consumed event before authorization and transport, so an audit append failure prevents the wire call and has no response data to withhold. `AgentGateway::new` remains available for in-memory development. The FFI core instead gives every registered gateway and unknown-service rejection one `SharedAudit`. Trusted C and Swift configuration can install `PersistentAuditLog` before agent activity. Reopening verifies the full hash chain and continues its sequence numbers. XPC clients cannot configure an audit path or read events.
- The GitHub template has six GET-only issue and pull list, detail and comments routes under `/repos/{owner}/{repo}`, fixed nonsecret GitHub headers and allowlisted query keys. It has no write method or arbitrary subpath.
- Exact 65,536-byte request and response body limits and the 8,192-byte target limit bound core allocation but do not provide streaming parsers or denial-of-service immunity. TLS uses compiled WebPKI roots without pinning, application-specific revocation policy, DNS rebinding defense or private-address filtering. Live-network interoperability is not established by the network-free tests.
- A direct Rust policy grant is not a per-operation approval. The development XPC broker normally requires a one-use UUID bound to the full immutable plan, session, role, vault epoch and one-minute expiry. It validates and consumes that proof before record access. A repeat request without that UUID can instead match an active fresh-auth workspace profile, but only with the same complete Core plan, full all-architecture signing identity, MCP role, and live canonical launch directory. Persistent state contains metadata, not secrets, and grants no credential writes. Lock suspends matching; revocation creates a durable tombstone and clears ephemeral operation approvals. Core authorization, pre-wire audit, and transport rules are unchanged. Hosts must still supply caller authentication, production UI consent, time source integrity, rate limiting and signed broker mediation. Exact execution semantics and adapter limits are documented in `AGENT_HTTP.md`; workspace gates and unverified runtime assumptions are in `MACOS_WORKSPACE_PROFILES.md`.

### Rollback checks

- Ordinary open and seal use separate read-only preflight and write commit callbacks after authenticated payload decoding or complete envelope encoding. Merge callbacks carry the authenticated remote writer, remote revision, and merged revision. The store compares remote revisions with that writer's floor, not the local floor, and requires the merged revision to exceed both the local floor and remote revision.
- Rejected rollback and failed preflight preserve existing records and produce empty outputs. `KeychainVaultRevisionStore` holds one instance lock across each preflight and each commit. Security.framework has no compare-and-swap operation, so the host must still serialize different revision-store instances and processes.
- Local seal and merge write the encrypted envelope durably before committing Keychain. A disk failure advances no floor and discards staged merge records. A Keychain failure after rename can leave disk newer than the local floor. `SerializedVault` closes the serving instance and requires reload, which opens the durable envelope to converge. This is not an atomic filesystem-Keychain transaction.

### Audit

- Events are deterministic CBOR with sequence numbers, a previous-hash link and a recomputed SHA-256 hash.
- `AuditLog` is in memory only. `PersistentAuditLog` persists the same canonical events through atomic file replacement and owner-only files on Unix. Trusted FFI setup creates missing parent directories with mode `0700` and verifies writability before agent registration. Existing directories retain their permissions. The sink supports one writer per file and has no inter-process lock.
- Verification detects modified fields, broken links and reordered or removed middle events.
- Truncating the newest events is not detected without a trusted head hash stored elsewhere.
- The log has no secret value field. Callers must not place raw secrets in `detail`.

## Not implemented and not protected

- No hardware-verified Secure Enclave deployment, signed Data Protection Keychain host, verified physical Touch ID flow, or enforced signed-host boundary. The XPC and Keychain code is a development integration. The unit P-256 probe uses a software key and checks only its X9.63 encoding width, separate from the real provider implementation.
- No production macOS broker. Hardware attestation, broker authentication, signed helper admission, profile approval UX, grant issuance and lifetime management remain host responsibilities and are not established by this core API.
- No hardware-verified daily-unlock `KeyProvider` or writer-signer deployment, persistent recovery writer allowlist, or DEK rotation.
- No cross-instance or cross-process high-water-mark atomicity. An older valid envelope can be replayed if the host does not track the high-water mark or coordinate all store instances.
- No device pairing or removal commands, fresh-auth device approval, verification-code flow, Syncthing discovery, `vault.lock`, automatic sync or sync transport. The internal recipient plan does not establish device trust.
- No protection against a compromised host, root attacker, malicious provider, debugger, memory scraper, cold-boot attack or side channel.
- No memory locking, no swap encryption control and no guarantee that every transient copy outside `zeroize` is wiped.
- No network listener or cloud sync. The stdio MCP server and menu app are development components without signed installation, a production unlock flow, or production grant UI. Browser login, palette copying, and environment execution are post-V1 exclusions rather than hidden fallback paths.
- No signed production consent UI, certificate pinning, DNS rebinding defense or private-address filtering. The development menu app has one-use HTTP approval prompts, but they do not establish production user authentication.
- No Windows TPM or Windows Hello path.
- No signed audit log. Anyone with write access can recompute the whole hash chain. Tamper evidence requires a trusted head hash stored and compared outside this crate.
- No automatic secret scrubbing of audit details or arbitrary error paths. Callers must scrub before logging.
- No denial-of-service immunity beyond bounded allocation; valid but adversarial payloads can still cause work and errors.
- No protection of outer metadata: `vault_id`, `writer_device_id`, stanza kinds, recipient ids, stanza sizes, ciphertext length and file timestamps are visible without decryption.

## Cryptographic assumptions

The slice relies on the RustCrypto implementations of ChaCha20-Poly1305, Ed25519, SHA-256 and SHA3-256, RustCrypto Argon2id and HMAC-SHA-256, and the operating system CSPRNG exposed through `rand::rngs::OsRng`. It does not implement its own constant-time primitives, envelope signature comparisons or HMAC tag comparisons.

## Provisioning boundary

Nonterminal CLI provisioning is refused before input reading. The local alternative opens `/dev/tty` with echo disabled and restores terminal state after completion. Secret-looking environment variables and value-bearing arguments are rejected.

A separate `VaultProvisioning` library lets a future trusted host adapt a T3 secret-request file. It rejects links, nonregular files, other owners, group/other permissions, and values over 4 MiB. Save-and-use makes one existing `VaultRemote.set` call and invokes the original agent request once after cleanup succeeds. One-use consumes the operation grant before file ingestion and passes the host buffer directly to the scoped Core resolver without record persistence. Both modes wipe `NSMutableData` staging, attempt deferred unlink and parent-directory synchronization after every outcome, and return `cleanupFailed` when cleanup fails. Results contain only fixed errors, a mutation and wire outcome, or sanitized HTTP output. The library creates no `.env` output, grant elevation, XPC selector, MCP tool, or plaintext getter. [SECURE_FILE_PROVISIONING.md](SECURE_FILE_PROVISIONING.md) lists the exact provenance checks.

This module does not implement T3 communication or authenticate a host UUID/signature. File deletion does not erase storage snapshots or earlier copies. Swift bridging, UTF-8 decoding, XPC encoding, and grant retries can create copies outside the wiped staging buffer. The exported injected C function authenticates no caller by itself. Agents cannot receive an `OpCore` handle, and the real broker denies direct calls when no approved operation scope is active. Release use still requires a verified signed wrapper, confinement of those handles, execution through the scoped grant consumer, and the other development-gate controls below.

## Development gate

Do not store real credentials in a vault produced by this slice. Hardware verification, a verified production daily-unlock deployment, durable rollback storage, authenticated broker and audit anchoring are release blockers. Live project-scoped T3 launch binding and fresh-auth workspace-profile UX also remain unverified. Recovery additionally requires fresh interactive GUI authentication and an external writer provenance decision before production release.
