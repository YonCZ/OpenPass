# Offline recovery

`RecoveryBackup` exports and imports a signed `LVLT` vault envelope without the original device private keys. A recovery passphrase unwraps the vault DEK, and a key derived from the same passphrase authenticates the public writer manifest and envelope. Restore checks the Ed25519 writer signature against the authenticated manifest before unwrapping a stanza.

This API is separate from daily vault unlock. It adds no C ABI, CLI, Swift, XPC or operating-system credential integration. The private passphrase provider exists only while `RecoveryBackup` seals or opens an archive.

## Release status and GUI blocker

The repository is development-only. Recovery does not change that status.

Fresh interactive GUI authentication is a release blocker. No production GUI may offer recovery export or import until the user authenticates immediately before each operation and the host authorizes access to the recovery passphrase and destination. An existing unlocked vault session is not sufficient. No GUI integration is present in this repository.

## API

`RecoveryBackup::seal` takes the payload, writer device UUID, an `EnvelopeSigner`, a slice containing exactly one matching `RecoveryWriter`, the passphrase and `RecoveryParams`. It returns an encoded archive. Seal uses only Argon2id, ChaCha20-Poly1305, Ed25519 and HMAC-SHA-256 in the Rust process. It starts no subprocess.

`RecoveryBackup::open` takes encoded bytes, the expected vault UUID, the passphrase and `RecoveryLimits`. It returns `RecoveredVault`, which contains the decoded `VaultPayload` and the one authenticated public writer entry. It does not return a shared DEK, wrapping key, passphrase or private signing key.

`RecoveryBackup::read` bounds a file read before import. `RecoveryBackup::import` combines that read with open. `RecoveryBackup::export` writes in the destination directory, syncs a mode `0600` temporary file on Unix, renames it over the destination, syncs the directory and removes the temporary file after a failed write. A failure before rename leaves an existing destination unchanged.

Use a generated passphrase with enough entropy to resist offline guessing. Archive possession permits unlimited passphrase guesses, subject to the Argon2id cost. Passphrases enter as scoped string slices. Derived output and wrapping keys use `Zeroizing`, and the existing format decrypts into zeroizing buffers.

## Parameters and limits

The API defaults are also the default open ceilings.

| Setting | Default |
| :--- | ---: |
| Argon2id memory | 65,536 KiB |
| Argon2id iterations | 3 |
| Argon2id lanes | 1 |
| Archive bytes | 8,454,668 |

Tests pass small explicit parameters to avoid slow test runs. Production callers should not copy those test values. `RecoveryLimits` can reduce archive size and KDF work. It can also raise KDF work, which permits more CPU and memory consumption by archive input.

Open rejects zero parameters, memory below `8 * lanes`, work above the limits, memory-pass overflow and memory-lane overflow before calling Argon2id or allocating its declared memory. Wrong passphrases, bad HMAC tags, malformed archives and signature failures return errors without secret values or passphrases in their messages.

The canonical `LVRC` v1 archive and its 89-byte passphrase stanza are specified in [FORMAT.md](FORMAT.md). The format uses version 1 for both the archive and stanza.

## Restore procedure

1. Read the expected vault UUID from a trusted source. Open rejects a different envelope or payload UUID.
2. Provide the archive, passphrase and explicit limits to `RecoveryBackup::import` or `RecoveryBackup::open`.
3. For an existing vault, run the normal persistent high-water-mark check before adopting the recovered payload. Compare `payload.revision` through the same atomic validation and advancement used for ordinary envelope opens. A valid older backup does not prove that rollback is safe.
4. Provision a replacement device with new private signing and unwrap material. Add that device through the normal trust process.
5. Reseal the recovered records to the replacement device before normal use. The returned public writer manifest does not provide daily unlock private material.
6. Apply normal merge, conflict and revision rules. Recovery does not resurrect tombstones or override live record authorization.

The archive stores a vault revision but no durable high-water mark or trusted wall-clock time. Import does not advance a revision store by itself. A caller that skips these checks can replay stale records even though the archive is authentic.

## Security boundaries

The HMAC blocks metadata changes by a file attacker without the recovery passphrase. Replacing only the manifest after learning the passphrase still leaves the original writer signature invalid. The manifest has no external trust anchor. A passphrase holder can unwrap the DEK and reseal an entirely new archive with a new signer, which makes the replacement self-consistent. Hosts that need writer provenance across passphrase compromise must compare the returned writer identity and public key with a separately stored trust record before adopting the payload.

Recovery archives contain encrypted record values, notes, URLs, usernames and conflict copies. Vault and writer UUIDs, stanza metadata, ciphertext length, KDF parameters and filesystem metadata remain visible. The archive does not include plaintext CBOR or the original device private keys.

Anyone with the passphrase can attempt offline recovery. A weak passphrase reduces confidentiality and archive authenticity protection to guessing that passphrase. A compromised host, debugger or memory dump can expose passphrases, derived keys and recovered secrets despite zeroization. The implementation makes no hardware isolation or attestation claim.
