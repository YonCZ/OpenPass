# V1 agent surfaces

V1 is agent-only. An agent can cause protected internal use of a stored value but cannot obtain that value through a repository interface. This document describes the boundary before metadata-only agent search lands.

## Agent-invokable operations

| Surface | Allowed operations | Result |
| :--- | :--- | :--- |
| MCP stdio | `initialize`, `tools/list`, and `tools/call` for `http_request` | Typed HTTP status and sanitized body only |
| CLI status | `vault status`, `vault lock` | Fixed status text; no records |
| CLI provisioning | `vault set <project> <key>` after the existing record grant flow | UUID and revision through the broker; fixed `ok` text at the terminal |
| CLI removal | `vault remove <project> <key>` after the existing record grant flow | UUID and revision through the broker; fixed `ok` text at the terminal |

MCP accepts no project, record, URL, origin, method, caller header, or arbitrary transport target. Rust selects the bound record internally, constructs the configured request, injects its value inside `AgentGateway`, and scrubs both that value and the full injected header from raw responses before producing text. The record remains internal to `VaultRecords`; there is no preceding fetch into Swift or the MCP process.

The CLI has no plaintext read command and no legacy rich list command. Agent metadata search has not landed yet. Project and record names supplied for provisioning or removal are operation inputs, not a discovery interface.

A nonterminal CLI `set` fails before secret reading or a grant request. Terminal stdin causes `FDSecretReader` to open `/dev/tty` directly, disable echo and newline echo, bound the line to 4 MiB, and restore the original terminal flags after success or failure. Secret-looking `VAULT...` and `OPENPASS...` environment variables are also refused. No value can arrive through `argv`, a pipe, or a supported environment variable.

A future trusted adapter may provision through T3 `request_secret`. That adapter is separate external host work and is not implemented in this repository. The current local path is only the no-echo terminal flow above.

## Owner-only metadata UI

`op_core_palette_metadata`, `VaultCore.paletteMetadata`, and `SerializedVault.paletteMetadata` are host-internal metadata calls. They return no value, notes, conflict body, version vector, DEK, encrypted payload, or recovery passphrase. They do not create client grants and are not XPC selectors.

The menu app filters and displays project, name, and URL metadata only after a trusted host loads a vault. It starts locked because no production provider or service composition root exists. Manual, sleep, screen-lock, session-resignation, termination, and idle locking clear the UI records, advance the vault epoch, reject pending approvals, and erase grants. There is no copy action and no pasteboard access.

## Internal secret paths retained

- Authorized record creation and update inputs for protected provisioning.
- `VaultRecords` access by the typed HTTP gateway for request construction and response scrubbing.
- Encrypted seal, open, merge, storage, and recovery implementations.
- Host callbacks for hybrid key material, signing, time, authorization, and revision durability.

These paths do not form a general plaintext read API. Internal decrypted records and HTTP requests remain subject to the existing process-compromise boundary.

## Post-V1 exclusions

- Agent metadata-only search, which is planned separately.
- Human browser login, browser extensions, native messaging, candidate tickets, and selected-password retrieval.
- Palette password copying and clipboard management.
- Human environment execution that injects values into a child process.
- General-purpose plaintext output for local command-line users.

No disabled feature flag or development convenience entry point preserves these V1 removals.

## Signed-host and hardware status

SwiftPM products are unsigned development artifacts. A signed broker application, production key provider, matching helper identities, registered Mach services, Data Protection Keychain entitlement checks, Touch ID behavior, and secure lifecycle verification remain unimplemented. The XPC requirement builder exists, but unsigned tests do not establish signed-client admission.

Secure Enclave ML-KEM, production P-256 key agreement, hardware writer signing, and production daily unlock are absent. Tests use software callbacks and fake Keychain backends. None of these constraints is a claim of hardware isolation or production readiness.
