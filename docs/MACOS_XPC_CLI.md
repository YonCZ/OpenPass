# macOS XPC transport and vault CLI

`macos/VaultApp` adds transport, broker plumbing, and a development menu app around the existing `VaultCoreFFI` package. It does not add a production key provider, signed application bundle, Touch ID unlock flow, or hardware cryptography. The broker starts locked until a signed host loads a vault through `SerializedVault.load`. `vault init` reports that no production provider is configured. [MACOS_MENU_APP.md](MACOS_MENU_APP.md) documents the menu app and its release requirements.

## Build and test

Run these commands from the repository root on Apple Silicon:

```sh
cargo build -p openpass-core
swift test --package-path macos/VaultCoreFFI --arch arm64
swift test --package-path macos/VaultApp --arch arm64
swift build --package-path macos/VaultApp --arch arm64 --product vault
swift build --package-path macos/VaultApp --arch arm64 --product VaultMCP
swift build --package-path macos/VaultApp --arch arm64 --product VaultNativeHost
swift build --package-path macos/VaultApp --arch arm64 --product OpenPass
```

Those commands use `target/debug/libopenpass_core.a`. Run the isolated fixture suite separately:

```sh
CARGO_TARGET_DIR=target/ffi-fixtures cargo build -p openpass-core --features ffi-test-fixtures
OPENPASS_FFI_FIXTURE_ARCHIVE="$PWD/target/ffi-fixtures/debug/libopenpass_core.a" swift test --package-path macos/VaultCoreFFI --arch arm64
OPENPASS_FFI_FIXTURE_ARCHIVE="$PWD/target/ffi-fixtures/debug/libopenpass_core.a" swift test --package-path macos/VaultApp --arch arm64
```

Unset `OPENPASS_FFI_FIXTURE_ARCHIVE` and repeat the production builds afterward. The fixture echo test skips in the production suite, and all other tests run without network access. The following check prints nothing when the final products are clean:

```sh
for product in vault VaultMCP VaultNativeHost OpenPass; do
  if nm -gU "macos/VaultApp/.build/arm64-apple-macosx/debug/$product" | grep 'op_core_test_'; then
    exit 1
  fi
done
```

The executable is produced at:

```text
macos/VaultApp/.build/arm64-apple-macosx/debug/vault
macos/VaultApp/.build/arm64-apple-macosx/debug/VaultMCP
macos/VaultApp/.build/arm64-apple-macosx/debug/VaultNativeHost
macos/VaultApp/.build/arm64-apple-macosx/debug/OpenPass
```

`VaultProtocolTests` exercise secure coding, interface class allowlists, invalid enums, invalid UTF-8, class substitution, size limits and persistent-client ownership. `VaultBrokerCoreTests` use an authorization-aware serving double and real `VaultCore` instances with test providers. They cover grants, reconnects, authorization scoping, native tickets, agent execution, retained-recipient commit and merge, durable failures and repeated dedicated-thread core lifecycles. `VaultCLITests` use pipes and pseudo-terminals; they require no interactive prompt. `VaultMCPTests` use an in-memory client double and offline JSON frames. `VaultNativeHostTests` use in-memory frames and a native-client double. Only the echo-transport test requires the explicitly selected fixture archive; the production suites use `UreqTransport` and never call `api.github.com`.

See `NATIVE_BROWSER.md` for the Native Messaging flow, exact origin rules, extension permissions, and signed installation requirements.

## XPC contract

The Mach services are `com.openpass.broker.cli`, `com.openpass.broker.mcp`, and `com.openpass.broker.native`. Each listener applies an exact Team ID and one role bundle ID before activation. It exports only that role's protocol, and the broker connection checks the role again before every operation.

| Role | Methods | Successful reply payload |
| :--- | :--- | :--- |
| CLI | `status`, `lock`, `requestGrant`, `set`, `get`, `list`, `remove` | Status, grant decision, typed UUID and revision, secret bytes, or immutable project metadata without values |
| MCP | `status`, `lock`, `agent` | Status or HTTP `uint16` status and sanitized body |
| Native | `candidates`, `selectedLogin` | Tickets, IDs, names, usernames, or one selected password |

Client requests carry no grants, grant timestamps, writer IDs, passphrases, envelopes, signing material or audit tokens. Non-success replies have empty payloads. Wire statuses are `ok`, `locked`, `reloadRequired`, `denied`, `grantExpired`, `notFound`, `invalidRequest`, `limitExceeded`, `uiUnavailable`, `unavailable`, and `conflict`. Transport errors map to fixed statuses without preserving supplied error text.

Both connection ends use `VaultWireInterface.make()`. It names each request, reply, mutation, metadata, UUID, string, data, dictionary and array class accepted for every selector. Decoders reject arbitrary objects, substituted collection containers, unknown enum values and malformed strings before broker operations. Identifiers are nonempty and at most 1,024 UTF-8 bytes each. Secrets are at most 4 MiB, and replies are limited to 16,384 metadata records.

`VaultAgentRequest` accepts only service, operation, a bounded string-to-string dictionary and optional UTF-8 body bytes. Service and operation limits are 64 and 128 bytes. At most 32 arguments are allowed, with 64-byte names and 1,024-byte values. Agent bodies are limited to 65,536 bytes. `VaultAgentReply` permits a nonempty body and nonzero HTTP status only with wire status `ok`. No agent selector accepts a project, record, origin, URL, method, caller header, grant or grant timestamp.

After loading its serving instance, the trusted host can call `SerializedVault.configureAgentAudit(url:)` once, then `SerializedVault.configureGitHub`. These calls never appear in an XPC protocol. Every service gateway and unknown-service rejection shares the configured in-memory or persistent chain. Persistent setup creates owner-only missing directories and files on Unix, verifies existing hashes on reload and preserves sequence continuity. Sink readiness and capacity checks precede authorization and transport. XPC clients cannot register services, select audit paths or read audit events. Execution enters the Rust `AgentGateway` through the existing `BrokerAuthorization` callback under the current connection session. [AGENT_HTTP.md](AGENT_HTTP.md) lists the six current operations and response rules.

`XPCVaultClient` owns one lazily created Mach connection. CLI and MCP calls use the same connection until `close()`, which invalidates it and prevents reuse. The client performs no automatic reconnection that could inherit or recreate session grants. A denied CLI `get`, `set`, or `remove` makes one `requestGrant` call and redoes the operation only after approval. It retains the original `set` value in the client, outside pending UI state. MCP and native-host calls do not request interactive grants.

## Admission and grants

`VaultListenerDelegate` is the later Xcode host's listener delegate. It calls `NSXPCConnection.setCodeSigningRequirement` before configuring or activating each accepted connection. The requirement combines the exact Team ID with the CLI, MCP and native-host bundle identifiers. It does not use a PID, executable path, audit token or listener-wide API.

Each accepted connection creates a new session. Grants belong to the broker's `ConnectionGrantStore`, match one exact project/key pair, and expire at the injected clock's `expiry` boundary when `now >= expiry`. List returns only individually granted records. Interruption and invalidation deactivate the session and erase its grants. A restored old connection remains denied, and a new connection never inherits grants from an earlier session or process.

CLI `requestGrant` sends only a project and key. The broker derives role and session, selects bounded grant durations, and creates a nonce-bound immutable request with a 60-second approval deadline and vault epoch. Approval rechecks every field, session activity, deadline, ready state, epoch, and duration arithmetic on the core executor before grant insertion. Denial, dismissal, replacement, disconnect, sleep, lock, and reload invalidate the prompt and complete its XPC reply once. Views cannot call the grant store.

One `SerializedVault` owns the serving instance on a dedicated `Thread` with a condition-variable executor. Core construction, use, reload, close and executor shutdown stay on that thread; a serial dispatch queue is not sufficient because it can move work between threads. The executor runs synchronous operations and drains queued work during shutdown. It installs the active session in the shared authorization callback with deferred cleanup for every operation return. Successful mutations seal for all retained recipients, preflight revision floors, and write durably before the Keychain commit. Remote merge uses the same order and adopts staged records only after that commit. A seal, write, discard, or post-write commit failure during a local mutation or merge closes the serving instance and leaves the broker in `reloadRequired`. A merge disk failure advances no floor and adopts no records. A post-write Keychain failure can leave disk newer than the local floor, so reload opens the durable envelope to converge.

`SerializedVault.paletteMetadata` and `withPaletteSecret` use owner-specific authorization scope with deferred cleanup on the same executor. The palette reads all live record metadata and borrows one value by UUID without creating client grants. Neither method appears on an XPC protocol. Clipboard write and conditional clearing are documented in [MACOS_MENU_APP.md](MACOS_MENU_APP.md).

`SerializedVault.merge` accepts an encrypted envelope and the expected vault UUID from the future sync host. It is not an XPC client method and does not provide network transport, peer discovery or automatic sync.

Export and pairing entry points return `uiUnavailable`. `FreshAuthenticator` supplies a new zero-reuse `LAContext` for each future metadata proof, but no export or pairing operation consumes that proof. Tests inject grants through the internal broker store independently of UI approval.

## Stdio MCP server

The `VaultMCP` product uses the persistent `XPCVaultClient` and does not create a second broker. It accepts only newline-delimited JSON-RPC 2.0 on stdin. Stdout carries only response frames. Stderr contains static bounded I/O failure text. There is no listener, TCP port, Unix socket, MCP SDK or alternate HTTP implementation.

The server supports `initialize`, `notifications/initialized`, `tools/list` and `tools/call`. It rejects calls before initialization, batches, unknown methods and unknown tools. Notifications cannot execute side effects. The only tool is `http_request`, with `service`, `operation`, optional string-only `arguments` and optional string `body`. Current requests are constrained to the GitHub service and its six configured read operations. Caller-supplied URL, origin, method, header, project or record fields are not accepted.

Frames must be valid UTF-8 and at most 262,144 bytes. The parser rejects duplicate object keys at every depth and excessive nesting. Overlong lines are discarded through the next newline so later frames can resume. A partial or truncated final frame produces a fixed parse error. Request objects and tool arguments reject unknown fields, nonstring values, duplicate typed keys and excessive bodies before XPC. Fixed errors do not include supplied methods, arguments, values or transport errors. Successful responses expose only status and the gateway's sanitized body.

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

A production integration still needs an Xcode application, signed CLI/MCP/native-host helpers with one Team ID and hardened runtime, registered Mach services, real provider callbacks, atomic encrypted-file persistence, and a host composition root that loads `CoreVaultServing`. Fresh-auth export and pairing, provisioning profiles, Data Protection Keychain entitlements, and verification of the lifecycle controller on macOS remain open. Device add and remove commands, `vault.lock`, Syncthing service discovery and sync transport remain absent. Until that host exists, the CLI has no production broker to contact and `init` remains explicitly unavailable.
