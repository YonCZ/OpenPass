# macOS XPC transport and vault CLI

`macos/VaultApp` adds transport, broker plumbing, and a development menu app around the existing `VaultCoreFFI` package. `VaultSecureEnclave` provides real Secure Enclave key operations, but no final signed application, verified daily-unlock flow, or hardware test result is claimed here. The broker starts locked until a host loads a vault through `SerializedVault.load`. `vault init` reports that no production provider is configured. [MACOS_MENU_APP.md](MACOS_MENU_APP.md) documents the menu app and its release requirements. [MACOS_WORKSPACE_PROFILES.md](MACOS_WORKSPACE_PROFILES.md) documents exact persistent read-operation matching.

## Build and test

Run these commands from the repository root on Apple Silicon:

```sh
cargo build -p openpass-core
swift test --package-path macos/VaultCoreFFI --arch arm64
swift test --package-path macos/VaultApp --arch arm64
swift build --package-path macos/VaultApp --arch arm64 --product vault
swift build --package-path macos/VaultApp --arch arm64 --product VaultMCP
swift build --package-path macos/VaultApp --arch arm64 --product OpenPass
swift build --package-path macos/VaultApp --arch arm64 --product VaultProvisioning
```

Those commands use `target/debug/libopenpass_core.a`. Run the isolated fixture suite separately:

```sh
CARGO_TARGET_DIR=target/ffi-fixtures cargo build -p openpass-core --features ffi-test-fixtures
OPENPASS_FFI_FIXTURE_ARCHIVE="$PWD/target/ffi-fixtures/debug/libopenpass_core.a" swift test --package-path macos/VaultCoreFFI --arch arm64
OPENPASS_FFI_FIXTURE_ARCHIVE="$PWD/target/ffi-fixtures/debug/libopenpass_core.a" swift test --package-path macos/VaultApp --arch arm64
```

Unset `OPENPASS_FFI_FIXTURE_ARCHIVE` and repeat the production builds afterward. The fixture echo test skips in the production suite, and all other tests run without network access. The following check prints nothing when the final products are clean:

```sh
for product in vault VaultMCP OpenPass; do
  if nm -gU "macos/VaultApp/.build/arm64-apple-macosx/debug/$product" | grep 'op_core_test_'; then
    exit 1
  fi
done
```

The executable is produced at:

```text
macos/VaultApp/.build/arm64-apple-macosx/debug/vault
macos/VaultApp/.build/arm64-apple-macosx/debug/VaultMCP
macos/VaultApp/.build/arm64-apple-macosx/debug/OpenPass
```

`VaultProtocolTests` exercise secure coding, interface class allowlists, invalid enums, invalid UTF-8, class substitution, size limits, and persistent-client ownership. `VaultBrokerCoreTests` use an authorization-aware serving double and real `VaultCore` instances with test providers. They cover grants, reconnects, authorization scoping, agent execution, retained-recipient commit and merge, durable failures, and repeated dedicated-thread core lifecycles. `VaultCLITests` use nonterminal rejection doubles and pseudo-terminals without an interactive prompt. `VaultMCPTests` use an in-memory client double and offline JSON frames. `VaultProvisioningTests` use self-owned nonsecret files and real POSIX metadata checks, with injected failures for ownership and cleanup. Only the echo-transport test requires the explicitly selected fixture archive; the production suites use `UreqTransport` and never call `api.github.com`.


## XPC contract

The Mach services are `com.openpass.broker.cli` and `com.openpass.broker.mcp`. Each listener dynamically validates the peer audit token's `SecCode` against an exact Team ID and one role bundle ID before export or activation. It exports only that role's protocol, and the broker connection checks the role again before every operation. [MACOS_PEER_ADMISSION.md](MACOS_PEER_ADMISSION.md) defines the fail-closed sequence and signed release gate.

| Role | Methods | Successful reply payload |
| :--- | :--- | :--- |
| CLI | `status`, `lock`, `requestGrant`, `set`, `remove` | Status, grant decision, or typed UUID and revision; never a record value |
| MCP | `status`, `lock`, one-time `bootstrapWorkspace`, `search`, `requestMetadataGrant`, `requestAgentGrant`, `agent` | Status, launch-binding decision, grant decision, redacted search metadata, HTTP `uint16` status and sanitized body, or fixed missing record and save/use metadata |

Client requests carry no reusable grants, grant timestamps, writer IDs, passphrases, envelopes, signing material or audit tokens. The MCP-only launch bootstrap carries a bounded canonical launch path plus device/inode evidence; it has no profile ID, signing hash, secret, or grant fields and is accepted once before later bootstrap calls are denied. Only the client-generated retry after agent HTTP approval carries the returned one-use UUID alongside the original request. Non-success replies have empty payloads except `notFound`, which can carry project, record name, kind, `missing:true`, and the fixed save-and-use and one-use next actions. Wire statuses are `ok`, `locked`, `reloadRequired`, `denied`, `grantExpired`, `notFound`, `invalidRequest`, `limitExceeded`, `uiUnavailable`, `unavailable`, and `conflict`. Transport errors map to fixed statuses without preserving supplied error text.

Both connection ends use `VaultWireInterface.make()`. It names each request, reply, mutation, metadata, UUID, string, data, dictionary and array class accepted for every selector. Decoders reject arbitrary objects, substituted collection containers, unknown enum values and malformed strings before broker operations. Identifiers are nonempty and at most 1,024 UTF-8 bytes each. Secrets are at most 4 MiB, and replies are limited to 16,384 metadata records.

`VaultAgentRequest` accepts only service, method, path, a bounded string-to-string header dictionary, and optional UTF-8 body bytes. Service, method, and path limits are 64, 8, and 8,192 bytes. At most 16 headers are allowed, with 64-byte names and 1,024-byte values. Agent bodies are limited to 65,536 bytes. `VaultAgentReply` permits a nonempty body and nonzero HTTP status only with wire status `ok`. A `notFound` reply instead carries only `VaultMissingSecret` metadata and fixed next actions; other failures have no body, HTTP status, or missing metadata. Agent requests do not accept a project, record binding, origin, or URL. `VaultAgentGrantReply` returns the approval UUID only to `XPCVaultClient`; it is absent from MCP tool arguments and general replies.

`VaultSearchRequest` is independent of every rich metadata and secret request. It contains only exact project and literal query strings, limited to 256 and 128 UTF-8 bytes respectively, both nonempty. `VaultSearchRecord` contains only project, name and kind. `VaultSearchReply` contains status, at most 32 redacted records and `truncated`; non-success replies contain no records. Decoded text is bounded and copied before canonical UTF-8 validation. Search reply allowlists exclude `VaultMetadata`, `VaultMutation`, IDs, notes, URLs, usernames, timestamps, revisions and values.

After loading its serving instance, the trusted host can call `SerializedVault.configureAgentAudit(url:)` once, then `SerializedVault.configureGitHub` or `SerializedVault.configureRest`. These calls never appear in an XPC protocol. Every service gateway and unknown-service rejection shares the configured in-memory or persistent chain. Persistent setup creates owner-only missing directories and files on Unix, verifies existing hashes on reload and preserves sequence continuity. Sink readiness and capacity checks precede authorization and transport. XPC clients cannot register services, select audit paths or read audit events. Execution enters the Rust `AgentGateway` through `BrokerAuthorization` with the record set returned by one atomic operation consumption. There is no active service-scope fallback. Ephemeral execution consumes the same approval before host file ingestion, then calls `VaultCore.agentInjectedUseOnce` directly without adding a secret field to an XPC selector. [AGENT_HTTP.md](AGENT_HTTP.md) defines route matching, placeholders, response rules, and the pre-wire ephemeral audit event.

`XPCVaultClient` owns one lazily created Mach connection. CLI and MCP calls use the same connection until `close()`, which invalidates it and prevents reuse. The client performs no automatic reconnection that could inherit or recreate session grants. A denied CLI `set` or `remove` makes one `requestGrant` call and redoes the operation only after approval. It retains the original `set` value in the client, outside pending UI state. A denied MCP search makes one `requestMetadataGrant(project)` call and retries once after approval. Denied or expired HTTP execution makes one `requestAgentGrant(originalRequest)` call and retries once with both the original request and returned approval UUID. It never changes fields, accepts an alias outside trusted registration, or supplies a record value or caller-selected project.

## Admission and grants

`VaultListenerDelegate` is the later Xcode host's listener delegate. `SecurityPeerValidator` obtains the connection's audit token through a guarded selector, resolves its guest with `SecCodeCopyGuestWithAttributes`, and calls `SecCodeCheckValidity` with `kSecCSCheckAllArchitectures`. The exact Team and role bundle requirement is compiled by `SecRequirementCreateWithString`. Every missing value, malformed token, API error, or non-success identity result returns `false` before session creation, export, or activation. Accepted connections still call `NSXPCConnection.setCodeSigningRequirement` with the same requirement before activation as defense in depth. No check uses a PID, executable path, or caller-provided name.

Each accepted connection creates a new session. CLI credential grants belong to `ConnectionGrantStore`; metadata grants occupy the independent `ConnectionMetadataGrantStore`; one-use HTTP approvals occupy `OperationGrantStore`. CLI grants expire at the injected clock's `expiry` boundary when `now >= expiry`. Operation grants bind the complete request plan, approval UUID, session, role, vault epoch, and expiry. A mismatching request leaves its entry unused, while valid or expired consumption removes it. Interruption and invalidation deactivate the session and erase all three grant types. A restored old connection remains denied, and a new connection never inherits grants from an earlier session or process.

CLI `requestGrant` sends only a project and key. MCP metadata approval sends only a project. Agent HTTP approval sends the full immutable request for pure Rust planning before any prompt. The broker derives role, session, registered origin, canonical target, method, unique record bindings, and exact header/body digests, then creates an immutable request with a 60-second approval deadline and vault epoch. Metadata uses a five-minute default and maximum; CLI credentials retain their existing durations. HTTP approval uses a fixed one-minute expiry and has no duration picker. Approval rechecks every field, session activity, deadline, ready state, epoch, and duration arithmetic on the core executor before inserting into only the capability's store. Denial, dismissal, replacement, replay, disconnect, sleep, lock, and reload invalidate the prompt and complete its XPC reply once. The HTTP view shows origin, canonical target, method, project, and record names without body or secret content. Metadata text states that search does not return secrets. Views cannot call any grant store, and a metadata grant never reaches a value-reading, mutation, or transport operation.

Trusted workspace profiles add a separate repeat-read path, not a new XPC grant type. A request with no one-use UUID can match a fresh-auth, active Data Protection Keychain profile only when its launch evidence, full Team/bundle/role/all-CDHash identity, and complete recomputed plan are equal. This path uses the same record scope, pre-wire audit and transport gates once per actual request. Lock and reload suspend matching and revalidation runs after unlock. Pause, resume, grant, and revoke are trusted-host fresh-auth calls only; revocation also clears ephemeral operation approvals. There is no durable credential-write scope. See [MACOS_WORKSPACE_PROFILES.md](MACOS_WORKSPACE_PROFILES.md).

One `SerializedVault` owns the serving instance on a dedicated `Thread` with a condition-variable executor. Core construction, use, reload, close and executor shutdown stay on that thread; a serial dispatch queue is not sufficient because it can move work between threads. The executor runs synchronous operations and drains queued work during shutdown. It installs the active session in the shared authorization callback with deferred cleanup for every operation return. Successful mutations seal for all retained recipients, preflight revision floors, and write durably before the Keychain commit. Remote merge uses the same order and adopts staged records only after that commit. A seal, write, discard, or post-write commit failure during a local mutation or merge closes the serving instance and leaves the broker in `reloadRequired`. A merge disk failure advances no floor and adopts no records. A post-write Keychain failure can leave disk newer than the local floor, so reload opens the durable envelope to converge.

`SerializedVault.paletteMetadata` uses owner-specific authorization scope with deferred cleanup on the same executor. The palette reads all live record metadata without creating client grants or reading values. The operation does not appear on an XPC protocol. [MACOS_MENU_APP.md](MACOS_MENU_APP.md) documents the metadata-only lifecycle.

`SerializedVault.search` first requires the session's live exact metadata grant. It uses a separate owner-metadata-search authorization scope to list only the approved project, never a credential scope. A case-sensitive literal substring scans only the project and name fields, excludes core-filtered tombstones, and stops at 33 matches. The broker sorts by name and kind, returns the first 32, sets `truncated` from the extra match, and constructs redacted DTOs before XPC. Approving a nonexistent project can reveal an empty result; an unapproved nonexistent project has the same denial as every other unauthorized search.

`SerializedVault.merge` accepts an encrypted envelope and the expected vault UUID from the future sync host. It is not an XPC client method and does not provide network transport, peer discovery or automatic sync.

Export and pairing entry points return `uiUnavailable`. `FreshAuthenticator` supplies a new zero-reuse `LAContext` for each future metadata proof, but no export or pairing operation consumes that proof. Tests inject grants through the internal broker store independently of UI approval.

## Stdio MCP server

The `VaultMCP` product uses the persistent `XPCVaultClient` and does not create a second broker. Before reading stdio it captures its real launch directory and sends the one-time launch attestation over MCP XPC; invalid evidence or denied bootstrap terminates the helper. This binds a helper launch, not a T3 internal session GUID. No live project-scoped T3 configuration is installed by this change. The server then accepts only newline-delimited JSON-RPC 2.0 on stdin. Stdout carries only response frames. Stderr contains static bounded I/O failure text. There is no listener, TCP port, Unix socket, MCP SDK or alternate HTTP implementation.

The server supports `initialize`, `notifications/initialized`, `tools/list` and `tools/call`. It rejects calls before initialization, batches, unknown methods and unknown tools. Notifications cannot execute side effects. `http_request` accepts `service`, `method`, `path`, optional string-only `headers`, and optional string `body`. MCP accepts GET only. Rust constrains each registered service to exact read routes and exact literal or placeholder headers. Caller-supplied URL, origin, project, or record fields are not accepted. `vault_search` accepts exactly `project` and `query` and returns only `structuredContent.records` plus `structuredContent.truncated`; each record has exactly `project`, `name` and `kind`. For project `acme`, query `SUPABASE` can discover `SUPABASE_URL` without returning its value. Search and HTTP approvals are independent.

Frames must be valid UTF-8 and at most 262,144 bytes. The parser rejects duplicate object keys at every depth and excessive nesting. Overlong lines are discarded through the next newline so later frames can resume. A partial or truncated final frame produces a fixed parse error. Request objects and tool arguments reject unknown fields, nonstring values, duplicate typed keys and excessive bodies before XPC. Fixed errors do not include supplied methods, arguments, values or transport errors. Successful HTTP responses expose only status and the gateway's sanitized body; successful search responses expose only the redacted discovery schema.

## CLI input boundary

The executable accepts only:

```text
vault init
vault status
vault lock
vault set <project> <key>
vault remove <project> <key>
```

`set` rejects extra values and `--value` forms before reading. It also rejects secret-looking `VAULT...` and `OPENPASS...` environment names containing `SECRET`, `VALUE`, `TOKEN`, `PASSWORD`, or `PASSPHRASE`. No environment variable supplies a secret.

Nonterminal provisioning is refused before reading input or requesting a grant, so an agent cannot supply a value through a pipe. With terminal stdin, `/dev/tty` is opened directly; termios disables echo and newline echo, and the original flags are restored after success or error. The terminal line delimiter is not part of the value. Secret input must be valid UTF-8 and at most 4 MiB. Output is fixed status text. No command returns a record value or searches metadata, and the legacy rich list is unavailable. Agent discovery exists only through the separately approved MCP `vault_search` surface.

The host-only `VaultProvisioning` library is separate from this CLI boundary. It accepts only a path from a future trusted T3 `request_secret(delivery: "file")` wrapper, checks owner-only `0400` or `0600` regular-file provenance through `lstat` and descriptor `fstat`, caps reads at 4 MiB, calls `VaultRemote.set` once, and attempts deferred unlink plus parent-directory synchronization on every result. Fixed errors and the mutation UUID/revision are its only returned data. A failed deletion returns `cleanupFailed` rather than claiming the file is gone. It adds no XPC selector, MCP tool, CLI argument, or agent plaintext read. [SECURE_FILE_PROVISIONING.md](SECURE_FILE_PROVISIONING.md) specifies the complete checks and lifecycle limits.

The T3 wrapper itself remains external work. Production use also needs host UUID and signature verification and a signed host identity before a request result can be trusted. First-class `secretRef` handling is separate future work, not part of this file fallback.

## Signed-host work still required

SwiftPM tests verify admission order, token and requirement failures, dynamic-result rejection, and successful admission through injected evaluators. One test reaches real guest lookup with an invalid token. These tests do not prove signed-client admission, entitlements, Touch ID behavior or hardware isolation. Actual unsigned-helper rejection and the valid/tampered/re-signed helper matrix are not run. The local CLI and test binaries are unsigned development artifacts and must not be treated as successful authentication probes. [MACOS_PEER_ADMISSION.md](MACOS_PEER_ADMISSION.md) lists the remaining signed verification, including post-admission signature invalidation and why a valid helper still requires request-bound approval.

The Xcode scaffold, host composition root, and `VaultSecureEnclave` provider now exist, and encrypted persistence uses `AtomicVaultStore`. Production integration still needs signed CLI/MCP helpers with one real Team ID, actual Mach-service registration, and verified hardware provider and trust configuration injected into that root. The entry point remains unavailable without them. Fresh-auth export and pairing, trusted workspace-profile approval UX, live project-scoped T3 launch verification, provisioning profiles, Data Protection Keychain verification, release packaging, and lifecycle verification on macOS remain open. Device add and remove commands, `vault.lock`, Syncthing service discovery and sync transport remain absent. `init` remains explicitly unavailable. [MACOS_HOST_PACKAGING.md](MACOS_HOST_PACKAGING.md) lists the exact release blockers.
