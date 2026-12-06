# V1 agent surfaces

V1 is agent-only. An agent can discover approved record names and cause protected internal use of a stored value, but cannot obtain that value through a repository interface. Metadata discovery and credential use require separate approvals.

## Agent-invokable operations

| Surface | Allowed operations | Result |
| :--- | :--- | :--- |
| MCP stdio | `initialize`, `tools/list`, and `tools/call` for `vault_search` | Approved project/name/kind metadata only |
| MCP stdio | `initialize`, `tools/list`, and `tools/call` for `http_request` | Typed HTTP status and sanitized body only |
| CLI status | `vault status`, `vault lock` | Fixed status text; no records |
| CLI provisioning | `vault set <project> <key>` after the existing record grant flow | UUID and revision through the broker; fixed `ok` text at the terminal |
| CLI removal | `vault remove <project> <key>` after the existing record grant flow | UUID and revision through the broker; fixed `ok` text at the terminal |

`http_request` accepts no project, record, URL, origin, method, caller header, or arbitrary transport target. Rust selects the bound record internally, constructs the configured request, injects its value inside `AgentGateway`, and scrubs both that value and the full injected header from raw responses before producing text. The record remains internal to `VaultRecords`; there is no preceding fetch into Swift or the MCP process.

A missing HTTP credential grant causes the client to request approval for the binding previously registered by trusted `configureGitHub` or `configureSupabase` configuration, then retry once. GitHub uses one exact record grant. A `supabase.<alias>` approval names the service, vault project, project reference, and both fixed records, `SUPABASE_URL` and `SUPABASE_KEY`. One approval inserts both service-scoped grants together. An existing grant for only one record does not satisfy execution or remove the other record from the request. The UI never shows record values or a constructed project URL. Exact live grants for every required record avoid a duplicate prompt. A metadata grant cannot authorize this operation.

The CLI has no plaintext read command and no legacy rich list command. Project and record names supplied for provisioning or removal are operation inputs, not a discovery interface.

## Metadata-only discovery

`vault_search` requires an exact nonempty `project` of at most 256 UTF-8 bytes and a nonempty literal `query` of at most 128 UTF-8 bytes. Matching is case-sensitive and applies only to the project and record name fields within that exact project. The broker stops after finding 33 matches, returns at most 32 sorted by name and kind, and sets `truncated` when another match exists. Tombstones do not appear.

The result has only `records` and `truncated`. Each record has only `project`, `name`, and `kind`; there is no ID, URL, username, notes, value, timestamp, revision, or version vector. For example, after approval for project `acme`, a query for `SUPABASE` can return:

```json
{"records":[{"project":"acme","name":"SUPABASE_URL","kind":"env"}],"truncated":false}
```

This approves discovery of that name, not access to the URL's value, provisioning, removal, or outbound HTTP. Search approval uses a separate per-session metadata store with a five-minute default and maximum TTL and a 60-second prompt deadline. Missing, unapproved, nonexistent, and expired scopes receive the same denial until approval exists; an approved nonexistent project returns an empty result. Lock, sleep-triggered lock, reload, and disconnect erase pending and issued grants.

Approval is never a wildcard and never promotes into execution. The MCP client may request metadata approval after one denial and retry once. `VaultSearchRequest`, `VaultSearchRecord`, and `VaultSearchReply` are independent secure-coded DTOs, so rich owner metadata and mutation replies cannot cross the search selector.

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

- Human browser login, browser extensions, native messaging, candidate tickets, and selected-password retrieval.
- Palette password copying and clipboard management.
- Human environment execution that injects values into a child process.
- General-purpose plaintext output for local command-line users.

No disabled feature flag or development convenience entry point preserves these V1 removals.

## Signed-host and hardware status

SwiftPM products are unsigned development artifacts. A signed broker application, production key provider, matching helper identities, registered Mach services, Data Protection Keychain entitlement checks, Touch ID behavior, and secure lifecycle verification remain unimplemented. The XPC requirement builder exists, but unsigned tests do not establish signed-client admission.

Secure Enclave ML-KEM, production P-256 key agreement, hardware writer signing, and production daily unlock are absent. Tests use software callbacks and fake Keychain backends. None of these constraints is a claim of hardware isolation or production readiness.
