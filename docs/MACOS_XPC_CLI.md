# macOS XPC transport and vault CLI

`macos/VaultApp` adds transport and broker plumbing around the existing `VaultCoreFFI` package. It does not add a production key provider, signed application, menu UI, Touch ID flow, or hardware cryptography. The broker starts locked until a future signed host loads a vault through `SerializedVault.load`. `vault init` reports that no production provider is configured.

## Build and test

Run these commands from the repository root on Apple Silicon:

```sh
cargo build -p openpass-core
swift test --package-path macos/VaultApp --arch arm64
swift test --package-path macos/VaultCoreFFI --arch arm64
```

The executable is produced at:

```text
macos/VaultApp/.build/arm64-apple-macosx/debug/vault
```

`VaultProtocolTests` exercise secure coding, interface class allowlists, invalid enums, invalid UTF-8, class substitution and size limits. `VaultBrokerCoreTests` use an authorization-aware serving double and real `VaultCore` instances with test providers. They cover grants, reconnects, authorization scoping, retained-recipient commit and merge, and durable failures. `VaultCLITests` use pipes and pseudo-terminals; they require no interactive prompt.

## XPC contract

The `VaultServiceProtocol` Mach-XPC methods are:

| Method | Request | Successful reply payload |
| :--- | :--- | :--- |
| `status` | None | None; status is `ok`, `locked`, or `reloadRequired` |
| `lock` | None | None |
| `set` | Project, key, fixed secret kind, bounded secret `NSData` | Typed record UUID and revision |
| `get` | Project and key | Secret `NSData` only |
| `list` | Project | Bounded immutable metadata array without values |
| `remove` | Project and key | Typed record UUID and revision |

Client requests carry no grants, grant timestamps, writer IDs, passphrases, envelopes, signing material or audit tokens. Non-success replies have empty payloads. Wire statuses are `ok`, `locked`, `reloadRequired`, `denied`, `grantExpired`, `notFound`, `invalidRequest`, `limitExceeded`, `uiUnavailable`, `unavailable`, and `conflict`. Transport errors map to fixed statuses without preserving supplied error text.

Both connection ends use `VaultWireInterface.make()`. It names each request, reply, mutation, metadata, UUID, string, data and array class accepted for every selector. Decoders reject arbitrary objects, substituted collection containers, unknown enum values and malformed strings before broker operations. Identifiers are nonempty and at most 1,024 UTF-8 bytes each. Secrets are at most 4 MiB, and replies are limited to 16,384 metadata records.

## Admission and grants

`VaultListenerDelegate` is the later Xcode host's listener delegate. It calls `NSXPCConnection.setCodeSigningRequirement` before configuring or activating each accepted connection. The requirement combines the exact Team ID with the CLI, MCP and native-host bundle identifiers. It does not use a PID, executable path, audit token or listener-wide API.

Each accepted connection creates a new session. Grants belong to the broker's `ConnectionGrantStore`, match one exact project/key pair, and expire at the injected clock's `expiry` boundary when `now >= expiry`. List returns only individually granted records. Interruption and invalidation deactivate the session and erase its grants. A restored old connection remains denied, and a new connection never inherits grants from an earlier session or process.

One `SerializedVault` owns the serving instance on one serial queue. It installs the active session in the shared authorization callback with deferred cleanup for every operation return. Successful mutations must seal for all retained recipients and write durably before returning. Remote merge and its durable write use the same queue. A seal or write failure during a local mutation closes that serving instance and leaves the broker in `reloadRequired`. A merge write can fail after in-process adoption and revision advancement, so that failure also requires reload instead of continuing from divergent memory and disk state.

`SerializedVault.merge` accepts an encrypted envelope and the expected vault UUID from the future sync host. It is not an XPC client method and does not provide network transport, peer discovery or automatic sync.

The public UI grant, export and pairing entry points return `uiUnavailable`. Tests inject grants directly into the broker store; this is not a hidden UI approval mechanism.

## CLI input boundary

The executable accepts only:

```text
vault init
vault status
vault lock
vault set <project> <key>
vault get <project> <key>
vault list <project>
vault remove <project> <key>
```

`set` rejects extra values and `--value` forms before reading. It also rejects secret-looking `VAULT...` and `OPENPASS...` environment names containing `SECRET`, `VALUE`, `TOKEN`, `PASSWORD`, or `PASSPHRASE`. No environment variable supplies a secret.

Piped stdin is read to EOF with a 4 MiB bound and is preserved byte-for-byte, including a trailing newline. With terminal stdin, `/dev/tty` is opened directly; termios disables echo and newline echo, and the original flags are restored after success or error. The terminal line delimiter is not part of the value. Secret input must be valid UTF-8. Successful `get` writes the returned bytes directly to stdout without adding a newline. Other output is fixed status text or nonsecret metadata.

## Signed-host work still required

SwiftPM tests verify configuration order with a fake connection. They do not prove code-signing evaluation, signed-client admission, entitlements, Touch ID behavior or hardware isolation. The local CLI and test binaries are unsigned development artifacts and must not be treated as successful authentication probes.

A production integration still needs an Xcode application, signed CLI/MCP/native-host helpers with one Team ID and hardened runtime, a registered Mach service, real provider callbacks, atomic encrypted-file persistence, and a host composition root that loads `CoreVaultServing`. GUI grant minting, fresh-auth export and pairing, lifecycle locking, provisioning profiles and Data Protection Keychain entitlements remain open. Device add and remove commands, `vault.lock`, Syncthing service discovery and sync transport remain absent. Until that host exists, the CLI has no production broker to contact and `init` remains explicitly unavailable.
