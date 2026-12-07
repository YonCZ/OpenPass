# Implemented Vault Format

This document describes the format implemented by `openpass-core` at the current development commit. It is not a production format promise. The separate macOS `VaultSecureEnclave` adapter implements this format's hybrid provider interface; its hardware deployment and signed-host verification are out of scope for this document.

## Envelope `LVLT` v1

All integers are fixed-width and big-endian. UUIDs are the 16 raw bytes returned by `Uuid::as_bytes()`.

| Field | Width | Encoding |
| :--- | ---: | :--- |
| `magic` | 4 | ASCII `LVLT` |
| `version` | 2 | `1` |
| `vault_id` | 16 | UUID |
| `writer_device_id` | 16 | UUID |
| `stanza_count` | 2 | `1..=16` |
| `stanzas[]` | variable | see below |
| `nonce` | 12 | fresh CSPRNG bytes per seal |
| `ciphertext_len` | 8 | `0..=8 MiB` |
| `ciphertext` | `ciphertext_len` | ChaCha20-Poly1305 output including the 16-byte tag |
| `writer_signature` | 64 | Ed25519 signature |

The signed header is every byte from `magic` through `ciphertext_len`, excluding the ciphertext and signature. The signature is:

```text
Ed25519.sign(SHA-256("LVLT-SIG-v1" || header || ciphertext))
```

The AEAD input is the same header as AAD:

```text
ChaCha20-Poly1305(key = DEK, nonce = nonce, aad = header, plaintext = CBOR payload)
```

The DEK is 32 bytes from the operating system CSPRNG. Every seal draws a new DEK and a new nonce.

### Recipient stanza

| Field | Width | Encoding |
| :--- | ---: | :--- |
| `kind` | 1 | `0x01` MacSepPqHybrid, `0x02` WindowsTpmHelloPq, `0x03` PassphraseArgon2id |
| `recipient_id` | 16 | UUID |
| `payload_len` | 2 | `0..=4096` |
| `payload` | variable | provider-defined wrapped DEK |

Stanza payloads are opaque to the envelope. A `KeyProvider` supplies `kind`, `recipient_id`, wrapping and unwrapping. The provider AAD is:

```text
"LVLT-STANZA-v1" || vault_id || kind || recipient_id
```

The C ABI includes a callback-backed `MacSepPqHybrid` provider with a deterministic 2,462-byte payload. Its field layout is specified in [FFI.md](FFI.md). Host callbacks supply public key material and shared secrets, while Rust wraps the DEK. `RecoveryBackup` privately implements kind `0x03` for offline archives only. No production daily-unlock provider ships for any stanza kind. The test suites use software providers and fixtures only.

### Limits and verification order

- Stanza count: 1 to 16.
- Stanza payload: at most 4096 bytes.
- Ciphertext: at most 8 MiB.
- Whole envelope: at most 8,454,572 bytes.
- Maximum decoded CBOR payload: 4 MiB.

`format::open` performs these steps in order:

1. Parse the fixed header, rejecting unknown kinds, impossible lengths, incomplete data and trailing bytes before allocating provider-controlled sizes.
2. Require the envelope `vault_id` to equal the caller's expected vault id.
3. Resolve `writer_device_id` through the trusted-writer callback. Unknown writers are rejected.
4. Verify the Ed25519 signature with the trusted verifying key.
5. Select the caller provider's matching stanza.
6. Unwrap the DEK through the provider.
7. Decrypt and authenticate the ciphertext.
8. Decode the CBOR payload with bounds and require its `vault_id` to match.

Steps 2 through 4 happen before any stanza unwrap or payload decryption. A bad signature or untrusted writer returns an error without calling the provider.

## Recovery archive `LVRC` v1

A recovery archive wraps one complete `LVLT` v1 envelope. All integers are fixed-width and big-endian. Archive encoding is fixed apart from random keys, salts, nonces, recipient ids and signatures.

| Field | Width | Encoding |
| :--- | ---: | :--- |
| `magic` | 4 | ASCII `LVRC` |
| `version` | 2 | `1` |
| `writer_count` | 2 | exactly `1` |
| `writer_device_id` | 16 | UUID |
| `writer_public_key` | 32 | Ed25519 verifying key |
| `envelope_len` | 8 | at most the `LVLT` envelope limit |
| `envelope` | `envelope_len` | complete `LVLT` v1 envelope |
| `archive_hmac` | 32 | HMAC-SHA-256 tag |

The writer count and writer entry form the canonical public-key manifest. The parser rejects duplicate, unsorted, malformed and excess entries before allocating a manifest collection. This implementation requires the final manifest to contain exactly one writer. The archive prefix through the end of the envelope is 64 bytes plus `envelope_len`.

The envelope must have exactly one stanza of kind `0x03`. Its 89-byte payload has this layout:

| Field | Width | Encoding |
| :--- | ---: | :--- |
| `version` | 1 | `1` |
| `memory_kib` | 4 | Argon2id memory cost in KiB |
| `iterations` | 4 | Argon2id time cost |
| `lanes` | 4 | Argon2id parallelism |
| `salt` | 16 | fresh CSPRNG bytes |
| `wrap_nonce` | 12 | fresh nonzero CSPRNG bytes |
| `wrapped_dek` | 48 | 32-byte DEK encryption plus 16-byte tag |

Argon2id version 1.3 derives 64 bytes from the passphrase and salt using the three parameters in the stanza. Bytes `0..32` are the wrapping key and bytes `32..64` are the archive HMAC key. The provider wraps the DEK with ChaCha20-Poly1305, the stanza nonce and the existing `LVLT-STANZA-v1` AAD.

The archive tag is:

```text
HMAC-SHA-256(
  key = derived[32..64],
  message = "LVLT-RECOVERY-ARCHIVE-v1" || archive_bytes_before_archive_hmac
)
```

The MAC covers the archive magic and version, the complete manifest, the envelope length and the complete signed envelope. Verification uses the HMAC crate's constant-time tag verification. A wrong passphrase or modified MAC fails before the manifest enters the trusted-writer callback.

Recovery open uses this verification order:

1. Check archive size, magic, version, manifest structure, declared envelope length, exact total length and trailing data.
2. Parse the bounded `LVLT` envelope, require the expected vault UUID and require one fixed-width passphrase stanza. This step does not treat its public metadata as trusted.
3. Reject zero, unsupported or excessive KDF parameters, memory below `8 * lanes`, and `memory_kib * iterations` or `memory_kib * lanes` overflow. These checks precede Argon2 memory allocation and derivation.
4. Derive the two keys once, then verify the archive HMAC over the authenticated prefix.
5. Call `format::open` with the now-authenticated manifest and a private provider holding only the derived wrapping key. `format::open` resolves the writer and verifies the signature before any stanza unwrap.
6. Decrypt and decode the payload through the normal format path.

The default parameters and maximum accepted KDF work are 65,536 KiB memory, three iterations and one lane. `RecoveryLimits` can lower these ceilings. Raising them increases local denial-of-service exposure. The archive limit is 8,454,668 bytes, and callers can lower it for both reads and parsing. The envelope retains its own 16-stanza and 4 KiB stanza limits even though recovery accepts only its one 89-byte stanza.

## Inner CBOR payload

The payload is a CBOR map with exactly these fields:

| Field | Type |
| :--- | :--- |
| `vault_id` | text UUID |
| `records` | array of records |
| `conflicts` | array of conflicts |
| `revision` | unsigned integer |

A record is a map with exactly these fields:

| Field | Type | Notes |
| :--- | :--- | :--- |
| `id` | text UUID | unique within `records` |
| `project` | text | non-empty |
| `name` | text | non-empty |
| `kind` | text | `env`, `api_key`, `login`, `note` |
| `url` | text or null | |
| `username` | text or null | |
| `value` | text | secret |
| `notes` | text | |
| `deleted` | boolean | tombstone flag |
| `vclock` | map of text UUID to unsigned integer | non-empty |
| `modified` | unsigned integer | Unix seconds |

A conflict is a map with exactly these fields:

| Field | Type |
| :--- | :--- |
| `record_id` | text UUID |
| `reason` | text, `concurrent_edit` or `name_collision` |
| `competing_record` | record map |

### Deterministic encoding

The encoder follows RFC 8949 core deterministic rules that apply to this schema:

- Definite lengths only, shortest integer encodings, no tags and no indefinite items.
- Map keys use RFC 8949 core deterministic ordering. For these text keys this is length first, then UTF-8 bytes.
- Records are emitted sorted by `id`.
- Conflicts are emitted sorted by `record_id`, then reason order (`concurrent_edit` before `name_collision`), then the encoded competing record.
- Optional `url` and `username` use CBOR `null`, not omission.

The decoder rejects unknown or duplicate fields, duplicate record ids, empty project or name, empty version vectors, unsupported kinds, non-canonical encodings, oversized collections and trailing bytes. It re-encodes the decoded payload and requires byte equality with the input.

### Payload limits

| Limit | Value |
| :--- | ---: |
| Encoded payload bytes | 4 MiB |
| Records | 10,000 |
| Conflicts | 10,000 |
| Version-vector entries per record | 1,024 |
| CBOR nesting depth | 32 |
| CBOR items | 100,000 |

## High-level record operations

`VaultRecords` owns a payload and a writer device id. `from_payload` applies the payload decoder's validation to an already decoded value, rejects duplicate live `(project, name)` pairs, orphan or ambiguous conflict selectors, conflicts with inconsistent shapes, and oversized data. Adopting a payload scrubs the value of every tombstone, including tombstones in conflict copies.

Every grant-authorized read and mutation accepts a caller-supplied `now`; the core does not read the wall clock. `get`, `create`, `set`, `update` and `delete` require a live exact `(project, key)` policy grant. `set` is the creation convenience operation and does not overwrite an existing live name. `list` returns only live records whose own exact grant is live. Missing, unauthorized and expired entries are omitted without failing the rest of the list or identifying which records were present.

Creation generates a random record UUID and starts the writer's version-vector counter at 1. Updates replace the secret value of an existing live UUID and require `base_revision` to equal the current vault revision. Deletion has the same base-revision check, writes a tombstone and immediately empties its secret value. Repeating deletion or updating a tombstone fails. A failed operation does not change records, conflicts, clocks or revision.

Each successful record mutation sets the writer counter to one greater than the maximum counter in the current record, sets `modified` to the supplied `now`, and advances vault revision once. Counter, clock-capacity and revision overflow are errors rather than wraparound or panic conditions.

A conflict is selected by `(record_id, reason, competing_record.id)`. Resolution requires live exact grants for both current and competing records. `UseCompeting` copies its content onto the anchored current UUID, merges both clocks before advancing the writer counter, removes exactly that conflict and advances revision once. `resolve` selects this behavior. `KeepCurrent` leaves the record and its clock unchanged, removes exactly that conflict and advances revision once as an explicit conflict decision. Missing and already-resolved conflicts fail without mutation. Name-collision resolution retains one anchored live record, preventing duplicate live names. A tombstoned current or competing record cannot be selected as live content, so resolution cannot resurrect a deletion.

`VaultRecords::merge` is immutable: it returns a new owned value and leaves the receiver unchanged. It uses the normal merge rule `max(local_revision, remote_revision) + 1`; an older remote cannot directly replace the receiver with stale bytes. The caller chooses the writer device id attached to the returned value. No distributed stale-envelope detection or rollback high-water mark is added by this wrapper.

## Merge rules

Merge requires equal `vault_id`. Records are matched by `id`:

- If a record exists on one side only, it is retained.
- If either matching record is a tombstone, the result is a tombstone and the version vectors are merged. Tombstones are never replaced by a live record with the same id.
- If one version vector causally dominates, the dominating record wins.
- If version vectors are equal but contents differ, or if the vectors are concurrent, one deterministic winner is kept and the other becomes a `concurrent_edit` conflict copy. The winner is the higher `modified` value, then the lexicographically smaller canonical record encoding. The winner's version vector is the per-device maximum of both.
- After id merging, live records that share the same `(project, name)` but have different ids keep one deterministic winner and move the others into `name_collision` conflict copies.
- Existing conflict copies are retained and deduplicated.
- `revision` becomes `max(local, remote) + 1`.
- Output records and conflicts are sorted deterministically.

## Atomic storage

`AtomicVaultStore` writes `vault.bin.tmp` in the configured sync directory with owner-only permissions and `O_NOFOLLOW` on Unix, calls `fsync` on the file, rotates backups, renames the temp file over `vault.bin`, and `fsync`s the sync and backup directories on Unix. A failed operation removes the temporary file without replacing the current envelope. Sync and backup directories use mode `0700`; current and backup files use mode `0600` and must be owned by the current user.

Backups live in a separate configured directory and use `vault.bin.bak.1` through `vault.bin.bak.10`. The newest backup is `.bak.1`. The backup directory must not be inside the sync directory, checked lexically at construction and again through canonical paths before a save. Existing nonregular or symbolic-link layout entries fail rather than becoming rotation inputs. The narrow C persistence ABI wraps this implementation rather than duplicating it in Swift.

## Audit log

`AuditLog` is a deterministic CBOR map:

```text
{ version: 1, events: [ event, ... ] }
```

Each event contains `seq`, `timestamp`, `kind`, `actor`, `project`, `record_id`, `detail`, `prev_hash` and `hash`. The first event has sequence 0 and a 32-byte zero `prev_hash`. Each event hash is:

```text
SHA-256("LVLT-AUDIT-v1" || prev_hash || canonical event bytes without hash)
```

Verification checks contiguous sequence numbers, the previous-hash link, and every recomputed hash. The log is not signed or MACed, so the chain detects edits only relative to a trusted head hash stored elsewhere.

Limits: 10,000 events, 4 KiB detail, 256-byte project label, 8 MiB encoded log, depth 16, 100,000 CBOR items.

## Test vectors

`core/test-vectors/` contains deterministic JSON and hex vectors:

- `hybrid.json`: hybrid combiner inputs and expected KEK.
- `signature.json`: Ed25519 signing key, header, ciphertext, signature and verifying key.
- `cbor_payload.json`: fixed UUID payload fields and expected deterministic CBOR bytes.
- `ffi-envelope-v1.json`: fixed DEK, nonce, hybrid inputs, 2,462-byte stanza and complete FFI envelope.
