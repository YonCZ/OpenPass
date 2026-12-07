# V1 agent surfaces

V1 is agent-only. An agent can discover approved record names and cause protected internal use of a stored value, but cannot obtain that value through a repository interface. Metadata discovery and credential use require separate approvals.

## Agent-invokable operations

| Surface | Allowed operations | Result |
| :--- | :--- | :--- |
| MCP stdio | `initialize`, `tools/list`, and `tools/call` for `vault_search` | Approved project/name/kind metadata only |
| MCP stdio | `initialize`, `tools/list`, and `tools/call` for `http_request` | Typed HTTP status and sanitized body, or fixed missing-record metadata and next actions |
| CLI status | `vault status`, `vault lock` | Fixed status text; no records |
| CLI provisioning | `vault set <project> <key>` after the existing record grant flow | UUID and revision through the broker; fixed `ok` text at the terminal |
| CLI removal | `vault remove <project> <key>` after the existing record grant flow | UUID and revision through the broker; fixed `ok` text at the terminal |

`http_request` accepts exactly `service`, `method`, `path`, optional `headers`, and optional `body`. It accepts no origin, URL, project, record binding, grant, or arbitrary transport target. MCP currently permits GET only. Rust matches the method and path against trusted routes and requires each header to equal a registered literal or one approved expression such as `${SUPABASE_KEY}` or `Bearer ${SUPABASE_KEY}`. Unknown variables, actual values, concatenation, suffixes, and unregistered prefixes fail before record access. Rust selects the named record internally and substitutes it only after every route, header, endpoint, and grant check. It scrubs the value and full injected header from raw responses before producing text. No value is fetched into Swift, the MCP process, a child environment, or a shell.

Denied agent HTTP causes the client to request one-use approval for the full immutable request, then retry once with the returned UUID. Pure Rust planning binds trusted origin, normalized target, method, exact headers, body presence and bytes, unique project/record bindings, session, role, vault epoch, and a one-minute expiry. The UI shows origin, target, method, project, and record names without secret values, injected headers, or body data. A REST plan binds `SUPABASE_URL` and `SUPABASE_KEY` together and consumes once for the outbound request. Changed fields, legacy service grants, replays, expiry, lock, and disconnection cannot authorize transport. A metadata grant cannot authorize this operation.

The generic REST binding retains exact endpoint matching. `SUPABASE_URL` must equal the trusted origin byte-for-byte before `SUPABASE_KEY` is authorized or retrieved. Both `apikey` and bearer authorization share one key authorization and retrieval. Read paths support bounded table identifiers, `select`, `limit`, `offset`, `order`, and one equality filter. There is no Supabase row API or arbitrary PostgREST expression. Returned rows and error bodies can still contain sensitive database fields. Key privileges, RLS policies, exposed schemas, and the decision to return row data to an agent remain outside the gateway's protection. TLS uses rustls and WebPKI roots without pinning or DNS-rebinding defense.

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

`VaultProvisioning` is a host-only fallback for a future trusted T3 `request_secret(delivery: "file")` wrapper. It is not agent-invokable and adds no XPC, MCP, query, or CLI interface. The adapter validates an owner-only regular file and reads at most 4 MiB through a no-follow descriptor. Save-and-use makes one `VaultRemote.set` call, finishes deletion, and then runs the immutable agent request once. One-use consumes its operation approval before reading the file and injects without `set` or vault persistence. Both modes wipe host staging and return fixed outcomes. A missing credential exposes only project, record name, kind, `missing:true`, and the two constant next actions. The protected wrapper chooses the mode later, not the model. The T3 wrapper, host UUID/signature verification, and signed identity are not implemented. [SECURE_FILE_PROVISIONING.md](SECURE_FILE_PROVISIONING.md) distinguishes this fallback from future first-class `secretRef` integration.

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
