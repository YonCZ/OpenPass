# Threat Model

This document describes what the current `openpass-core` slice does and does not protect. The slice is development-only and is not suitable for real secrets.

## Scope

The repository contains a portable Rust crate, a development C ABI and a SwiftPM fixture package, plus deterministic test vectors and tests. It contains no macOS application, no Secure Enclave or Keychain integration, no CLI, no MCP server, no browser extension, no network listener and no sync transport.

The test software key providers and Swift callback doubles use deterministic fixture material and provide no hardware-backed security. The C ABI adapts host callbacks to the hybrid provider, but no production host provider exists. No passphrase unlock provider is implemented.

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

### Confidentiality

- The CBOR payload is encrypted with ChaCha20-Poly1305 under a fresh 32-byte DEK and a fresh 12-byte nonce from the operating system CSPRNG on every seal.
- A stanza wraps the same DEK for one recipient. The portable core does not implement any recipient provider.
- The `combine_hybrid_secrets` helper implements the documented SHA3-256 combiner and is covered by a published vector.
- The C ABI combines callback-produced shared secrets, wraps the DEK in Rust and encodes a bounded hybrid stanza. Swift receives only encrypted envelope bytes, never the DEK, CBOR payload or plaintext record values. The fixture host does not perform real ML-KEM or P-256 key agreement.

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
- These measures are best-effort inside the Rust process. They do not cover OS swap, hibernation images, crash reporters, debuggers, memory dumps taken by other processes, or copies made by a host application. Swift `Data` copies of callback secrets are outside Rust's control.

### Storage

- `AtomicVaultStore` writes `vault.bin.tmp`, calls `fsync`, then renames over `vault.bin` in the same directory.
- The directory is `fsync`ed on Unix.
- The vault file is created with mode `0600` on Unix. Directory permissions are left to the host and umask.
- Ten backups rotate in a separately configured directory that is rejected if it lies inside the sync directory, including through canonical paths at save time.
- The store assumes one writer per sync directory. It does not take an inter-process lock.

### Merge

- Version vectors merge per record with per-device maxima.
- Tombstones always win against the same record id, so a stale live copy cannot resurrect a deleted record.
- Concurrent edits and duplicate live `(project, name)` pairs keep a deterministic winner and preserve the other version as a conflict copy.
- Existing conflict copies are retained and deduplicated.
- The output is deterministic, so two peers merging the same pair in either order get identical bytes.

### Policy and scrubbing

- Grants match exact project and key strings and expire at `now >= expires_at`.
- Empty projects, empty keys and zero TTL grants are rejected.
- `VaultRecords` checks a live exact grant on every single-record read or mutation. Listing filters each record independently and does not turn denial or expiry into a list-wide error.
- Updates and deletions require the current vault revision as their base, preventing an obsolete snapshot from overwriting a newer mutation in the same owned value. This is optimistic local concurrency control, not protection against replaying an older valid envelope.
- Conflict selection requires authorization for both sides. Resolution never converts a tombstone into a live record and rejected or repeated resolution leaves the payload unchanged.
- Tombstone values are zeroized on deletion and when a payload is adopted by `VaultRecords`. Mutation arithmetic is checked so revision or counter overflow cannot wrap.
- Scrubbing removes every occurrence of each non-empty supplied secret, choosing the longest match at the earliest position, and ignores empty secrets.
- The redaction marker is `[REDACTED]`. A secret whose text is itself a substring of that marker is not a supported case.

### Audit

- Events are deterministic CBOR with sequence numbers, a previous-hash link and a recomputed SHA-256 hash.
- Verification detects modified fields, broken links and reordered or removed middle events.
- Truncating the newest events is not detected without a trusted head hash stored elsewhere.
- The log has no secret value field. Callers must not place raw secrets in `detail`.

## Not implemented and not protected

- No Secure Enclave, production ML-KEM-768 or P-256 provider, Data Protection Keychain, Touch ID, `LAContext`, XPC or code-signing boundary. The Swift P-256 probe uses a software key and checks only its X9.63 encoding width.
- No macOS broker to connect applications to these record operations. Hardware attestation, broker authentication, grant issuance and lifetime management remain host responsibilities and are not established by this core API.
- No production `KeyProvider`, hardware-backed writer signer, passphrase provider, recovery export, device allowlist persistence or DEK rotation.
- No rollback high-water mark. An older valid envelope can be replayed if the host does not track one.
- No protection against a compromised host, root attacker, malicious provider, debugger, memory scraper, cold-boot attack or side channel.
- No memory locking, no swap encryption control and no guarantee that every transient copy outside `zeroize` is wiped.
- No network listener, cloud sync, browser integration or agent gateway.
- No Windows TPM or Windows Hello path.
- No signed audit log. Anyone with write access can recompute the whole hash chain. Tamper evidence requires a trusted head hash stored and compared outside this crate.
- No automatic secret scrubbing of audit details or arbitrary error paths. Callers must scrub before logging.
- No denial-of-service immunity beyond bounded allocation; valid but adversarial payloads can still cause work and errors.
- No protection of outer metadata: `vault_id`, `writer_device_id`, stanza kinds, recipient ids, stanza sizes, ciphertext length and file timestamps are visible without decryption.

## Cryptographic assumptions

The slice relies on the RustCrypto implementations of ChaCha20-Poly1305, Ed25519, SHA-256 and SHA3-256, and on the operating system CSPRNG exposed through `rand::rngs::OsRng`. It does not implement its own constant-time primitives or envelope signature comparisons.

## Development gate

Do not store real credentials in a vault produced by this slice. The missing hardware boundary, production key provider, rollback protection and audit anchoring are release blockers.
