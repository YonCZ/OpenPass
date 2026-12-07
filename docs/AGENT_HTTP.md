# Grant-authorized agent HTTP

The `openpass_core::agent` module executes approved outbound HTTP requests for trusted service specifications. The C ABI, Mach-XPC broker, and `VaultMCP` stdio executable use the same gateway. This work is development-only and is not production-ready. It starts no TCP or Unix-domain listener and provides no free-form origin selector.

## Request and execution model

`AgentGateway::execute` accepts vault records, an immutable `ServiceSpec`, a method, a path with an optional query, approved request headers, an optional body, an `Authorization` policy, and the current time. The gateway owns its transport and audit sink. The agent supplies no origin, project, record binding, grant, or timestamp.

Execution follows this order:

1. Find a configured route that exactly matches the method and path template.
2. Check audit readiness and capacity with an upper-bound event before secret access.
3. Validate the complete service, path identifiers, query, body policy, and request sizes.
4. Match every caller header against a registered literal value or one registered placeholder expression. Require the complete configured set and reject missing or extra headers.
5. Resolve an optional endpoint record through `VaultRecords::get`, require an exact live grant, and compare its value byte-for-byte with the configured origin.
6. Resolve every named placeholder record through the same exact-grant path. Multiple headers that name the same project and record share one authorization and retrieval.
7. Validate the stored secret and combined header length. Substitute each value only after all route, header, endpoint, and record checks succeed.
8. Construct the target only from the configured origin and validated path.
9. Call `Transport` with an `AgentRequest`.
10. Refuse invalid responses and every 3xx status.
11. Scrub raw response bytes before lossy UTF-8 conversion.
12. Append an `AgentRequest` audit event and return status plus sanitized body.

A route, argument, header-expression, body-policy, origin, or audit-preflight failure occurs before vault record access. A full or unavailable required sink permits no network call. Grant and record failures also prevent transport. Method and path selection never overrides the route's configured method.

`AgentRequestPlan::new` performs only service, route, method, canonical target, exact header, and body-policy validation. It does not access records, call an authorization policy, write audit events, or invoke transport. The plan returns the registered service and origin, canonical target and method, operation name, sorted unique project/record bindings, and SHA-256 digests for the exact header set, body presence and bytes, and full request. Bodies are never included in plan output or debug text. Invalid routes, headers, and bodies stop here without a prompt, vault read, audit event, or network call.

`Transport` receives only the constructed request. `AgentRequest` debug output omits the URL and body and redacts every header value. `TransportError` debug and display output are static. Its private adapter error and source strings are zeroized on drop. The gateway never returns a raw request, response headers, adapter message, or adapter error source.

## Bindings and placeholder expressions

A `ServiceSpec` has a bounded name, one exact HTTPS origin, bounded routes, an optional endpoint `RecordBinding`, and a bounded nonempty list of `SecretBinding` values. Each secret binding names a vault project, a record, one header name, and an optional literal prefix.

A placeholder name is the bound record name and matches `[A-Za-z_][A-Za-z0-9_]{0,63}`. For record `SUPABASE_KEY`, an empty-prefix binding accepts exactly `${SUPABASE_KEY}`. A binding with the configured prefix `Bearer ` accepts exactly `Bearer ${SUPABASE_KEY}`. Unknown names, actual secret text, a different prefix, suffixes, concatenated placeholders, nested expansion, and other transformations fail before record authorization. Placeholders are not accepted in an origin, method, path, query, or body.

A `FixedHeader` is an exact literal registered in trusted configuration. Caller headers must equal the full fixed and injected header set for the selected service. The gateway rejects duplicate names at the protocol boundary and rejects a fixed-header collision with an injected header during registration. Reusing one record under distinct headers is valid and does not duplicate its grant check or retrieval.

Origins contain only `https://`, a lowercase DNS-style host, and an optional nonzero port without leading zeroes. IPv4 literals, `localhost`, and hosts under `.localhost` are rejected. Paths, trailing slashes, userinfo, queries, fragments, percent encoding, backslashes, and uppercase hosts are rejected. There is no automatic origin rewriting or URL joining. DNS resolution can still select a private address. An endpoint record, when configured, requires its own exact live grant and must contain exactly the configured origin before placeholder-record authorization or transport. Its URL is public endpoint configuration and is not treated as a bearer credential.

## Safe paths and queries

A `PathTemplate` contains literal, typed segment, and numeric-id segments. Empty segments, repeated argument names, absolute URLs, `.` and `..`, encoded separators, slashes, backslashes, controls, userinfo, and unsupported characters are rejected. Query keys must be unique. Query values are percent-decoded once as UTF-8, validated, and encoded again with uppercase hexadecimal escapes. Raw percent signs in path segments and malformed or invalid-UTF-8 escapes are rejected. Request targets are limited to 8,192 bytes.

`BodyPolicy::Forbidden` rejects every nonempty caller body. `BodyPolicy::Optional` permits a body only on that configured route. Request bodies are limited to 65,536 bytes. Route, segment, query-key, and header counts have separate bounds in `agent.rs`.

The generic read-only REST route accepts `GET /rest/v1/{table}`. Its table identifier matches `[A-Za-z_][A-Za-z0-9_]{0,63}`. The query supports these forms:

- `select=*` or a comma-separated list of bounded identifiers.
- `limit` from 1 through 100, with a default of 100.
- `offset` from 0 through 1,000,000.
- `order=<column>.asc` or `order=<column>.desc`.
- One `<column>=eq.<value>` filter.

The gateway rejects schema-qualified names, joins, aliases, arbitrary operators, logical expressions, multiple equality filters, unknown query keys, mutations, RPC paths, storage paths, custom origins, and bodies. These query rules are shared path validation in the gateway, not a table-specific row API.

## C registration and execution

`op_core_register_github(core, project, project_length, record, record_length)` builds the GitHub specification. `op_core_register_rest(core, alias, alias_length, origin, origin_length, project, project_length)` registers a trusted generic REST binding. The REST binding fixes the endpoint record name to `SUPABASE_URL`, fixes the placeholder record name to `SUPABASE_KEY`, and registers `apikey: ${SUPABASE_KEY}` plus `authorization: Bearer ${SUPABASE_KEY}`. The endpoint must equal the trusted origin exactly. Only the trusted host calls either registration function. Registration stores configuration and record names, never record values. Duplicate aliases return `OP_STATUS_INVALID_STATE`. Each registered gateway clones the same `SharedAudit`, including a configured persistent sink.

`op_core_agent_plan` accepts the same request fields as execution and returns an owned `OpAgentRequestPlan`. The plan contains service, operation, origin, canonical target, method, unique record bindings, and three 32-byte digests. It contains no secret values, injected header values, raw headers, or body bytes. Planning does not read records, call the clock or authorization callbacks, mark agent activity, write audit events, or call transport. Call `op_agent_request_plan_free` after every attempt.

`op_core_agent_execute` accepts a service name, method, path, an array of `OpAgentHeader` pairs, and an optional bounded body. Service names are limited to 64 UTF-8 bytes, methods to 8 bytes, and paths to 8,192 bytes. At most 16 headers are accepted. Header names are limited to 64 bytes, values to 1,024 bytes, and bodies to 65,536 bytes. The ABI checks lengths before allocation and rejects invalid UTF-8, duplicate pairs, null pointers, and limit failures with no response body. Unknown aliases, methods, routes, literal headers, and placeholder expressions fail before transport.

Execution obtains `trusted_now`, constructs `BrokerAuthorization`, and calls the registered `AgentGateway::execute`. Exact record grants, path validation, body policy, redirects, response checks, sanitization, and audit behavior match direct Rust calls. Caller input contains no origin or record project binding.

`OpAgentResponse` contains a `uint16_t status`, an `OpBuffer body`, and optional missing-record project, name, and kind metadata. Success returns upstream status and sanitized UTF-8 text with no missing-record metadata. Other errors leave status zero and body empty. Status 36 identifies a missing registered record after authorization; it does not cover denial. Call `op_agent_response_free` after every call. Agent statuses 29 through 33 cover denial, transport failure, redirect refusal, invalid response, and audit failure with fixed messages.

## Swift, XPC, and approvals

`VaultCore.configureGitHub` and `VaultCore.configureRest(alias:origin:project:)` wrap trusted registration. `VaultCore.agentPlan` returns a `VaultAgentRequestPlan`, while `VaultCore.agentRequest` executes the same fields and returns `VaultAgentResponse`. `CoreVaultServing` retains only service, project, and static record-name metadata for configuration. The host composition root calls `SerializedVault.configureGitHub` or `SerializedVault.configureRest`. XPC has no registration selector.

`VaultAgentRequest` has exactly `service`, `method`, `path`, `headers`, and optional `body`. Secure coding uses allowlisted classes and copies bridged text and collections into Swift value types. `VaultAgentReply` carries a fixed wire outcome plus HTTP status and sanitized body on success. A `notFound` reply instead carries only `VaultMissingSecret` metadata and fixed next actions. Request and reply descriptions contain no field contents.

`SerializedVault.agent` computes a fresh plan and passes it with the session, role, vault epoch, and optional approval UUID to `OperationGrantStore.consume`. Consumption matches and removes the complete approval in one lock before any credential access. Missing IDs, changed plans, wrong sessions, and wrong epochs leave the entry unused. Expiry and valid execution consume it. Lock, reload, and disconnection erase it. The returned approved record set is the only agent authorization scope. Legacy service grants and CLI TTL grants cannot authorize transport.

After a denial or expired grant, `XPCVaultClient.agent` calls `requestAgentGrant` with the original immutable request. A successful dedicated grant reply contains one approval UUID. The client retries once with that UUID and the same request object. The UUID never appears in MCP arguments, general `VaultReply` values, or `VaultGrantCapability` state. There is no duration picker for HTTP. Approval lasts one minute, applies once, and shows origin, canonical target, method, project, and record names without header values, bodies, secrets, or injected contents. An endpoint record and two headers that share one key require one consumption for the outbound request. Metadata-search grants stay in a separate store and never authorize HTTP.

A trusted workspace profile can authorize the same full read plan without that prompt only when the complete admitted helper build and launch workspace also match. Such a repeat still creates one Core approved-record scope per request and passes the normal pre-wire audit and transport gates; it does not widen routes or persist credential writes. Supplying a one-use UUID never falls back to this path. [MACOS_WORKSPACE_PROFILES.md](MACOS_WORKSPACE_PROFILES.md) defines storage, revalidation, pause, revoke, and unverified signed/T3 runtime gates.

## Host-only ephemeral injection

`op_core_agent_injected_use_once` accepts the normal request fields, an expected request digest, project and record metadata, and a borrowed secret pointer. Only the trusted host may call it. The symbol is not part of XPC, stdio, or MCP. Agents never receive an `OpCore` handle, and an unscoped `ScopedVaultAuthorization` denies record authorization. The broker calls this entry only after operation-grant consumption. Before copying or decoding the secret, Core validates the registered alias, request shape, operation plan, expected digest, and unique registered secret binding. It copies the bytes into `Zeroizing<Vec<u8>>` and destroys that copy on every return. `VaultCore.agentInjectedUseOnce` uses project and record metadata for the binding and resets the caller's mutable staging buffer on every return.

The broker prepares this call by consuming the exact approval UUID, connection session, role, epoch, and immutable plan from `OperationGrantStore` before the provisioning layer reads the source file. The prepared operation retains only request and plan metadata. Lock, reload, disconnection, expiry, replay, or a different project or record prevents execution. Preparation does not create a second grant.

`AgentGateway::execute_injected` shares route matching, request construction, fixed-header checks, response validation, audit setup, and response scrubbing with stored execution. It resolves the bound secret from the new in-memory argument rather than `VaultRecords` and still calls `policy.authorize` for that exact project and key. Any configured endpoint record still uses normal retrieval and must equal the configured origin. A service needs one unique injected secret binding. Distinct injected records, additional aliases, nested substitutions, actual header values, origin changes, or a binding limited to the endpoint record are denied. Two headers sharing the injected key cause one authorization and one transport.

The ephemeral gateway appends one fixed audit event with `outcome=consumed status=none` before secret authorization and transport. Preflight or append failure returns `OP_STATUS_AGENT_AUDIT_FAILURE` with zero record authorization, zero transport, and zero vault mutation. Unlike normal execution, it performs no post-wire audit append, so an audit failure cannot occur after the remote call. No execution failure retries the grant or transport. [SECURE_FILE_PROVISIONING.md](SECURE_FILE_PROVISIONING.md) defines source cleanup and the remaining T3 work.

A missing registered record in stored execution returns `VaultAgentReply(status:.notFound)` with `VaultMissingSecret`. MCP renders only `project`, `recordName`, `kind`, `missing:true`, and `nextActions:["saveAndUse","useOnce"]`. These values describe options for the later protected host wrapper; they are not new model tools. Denials never produce this result.

## Responses and scrubbing

A transport result contains only a status and raw body. Statuses outside 100 through 599 and raw bodies larger than 65,536 bytes fail closed. Every 300 through 399 response is refused, including when the adapter did not follow it. No redirect target is read, returned, or audited. Other HTTP statuses return normally after sanitization and do not imply upstream operation success.

For every nonempty placeholder record value, the gateway scrubs the raw secret and every complete injected header value derived from it. Longer complete headers win overlapping matches. Scrubbing runs directly on raw bytes, including bodies containing invalid UTF-8, and its output remains within the response limit. Conversion to a public `String` happens afterward with replacement characters for malformed UTF-8. Empty secrets do not trigger scrubbing. The separately authorized endpoint record is not a credential, so the public origin can remain in a response.

The scrubber recognizes raw bytes, percent escapes, and standard JSON string escapes for each secret byte. Percent escapes accept either hexadecimal case and can mix with raw bytes. JSON matching accepts short escapes and `\u00XX`, also mixed with raw bytes. This matching does not require valid JSON or valid UTF-8. Base64, HTML entities, compression, encryption, and representations interrupted by unrelated bytes are not decoded.

Gateway-owned injected header buffers, request bodies, request URLs, raw transport responses, and raw transport errors use zeroizing storage. Buffers allocated inside ureq, rustls, DNS resolvers, and the operating system are outside that guarantee. Response headers are never returned. The real adapter caps response headers at 16,384 bytes and reads bodies through a 65,537-byte bounded reader.

## Audit events

Every checked execution completion attempts to append `AuditKind::AgentRequest` with the gateway's fixed actor and trusted timestamp. Detail contains only:

```text
service=<configured-name> operation=<matched-route-audit-name> method=<configured-method> outcome=<fixed-outcome> status=<status-or-fixed-marker>
```

Unknown routes are represented as `UNKNOWN`. Invalid service labels become `INVALID`. Denials have no status. Audit entries contain no origin, URL, path, query, body, header, project, record id, secret, raw error, or redirect location. Audit labels and details remain bounded, and normal hash-chain verification applies.

`AgentGateway::new` retains the bounded in-memory `AuditLog` for development. `PersistentAuditLog::open` is the durable Rust sink. Before transport, the gateway checks capacity with an event at least as large as the final event. A later append can still fail after the external service receives the request. That failure returns `AgentError::AuditFailure` and withholds response data, but it cannot undo HTTP or make the request and audit append atomic.

## GitHub binding

`github_service(project, record)` fixes the origin to `https://api.github.com`. A caller supplies `authorization: Bearer ${RECORD}` using the actual configured record name and exact registered `accept`, `x-github-api-version`, and `user-agent` literals. All routes are GET and reject bodies:

| Audit operation | Method and path |
| --- | --- |
| `issues.list` | `GET /repos/{owner}/{repo}/issues` |
| `issues.detail` | `GET /repos/{owner}/{repo}/issues/{number}` |
| `issues.comments` | `GET /repos/{owner}/{repo}/issues/{number}/comments` |
| `pulls.list` | `GET /repos/{owner}/{repo}/pulls` |
| `pulls.detail` | `GET /repos/{owner}/{repo}/pulls/{number}` |
| `pulls.comments` | `GET /repos/{owner}/{repo}/pulls/{number}/comments` |

`owner` and `repo` are single validated path segments. `number` contains only ASCII digits. Routes have explicit query allowlists. No POST, PUT, PATCH, DELETE, arbitrary subpath, or unregistered header is accepted.

## REST example and row-data boundary

For a trusted alias `supabase.acme`, origin `https://abcdefghijklmnopqrst.supabase.co`, and vault project `acme`, the exact endpoint record `SUPABASE_URL` must contain that origin. A valid agent request is:

```json
{
  "service": "supabase.acme",
  "method": "GET",
  "path": "/rest/v1/people?select=id,name&limit=25",
  "headers": {
    "apikey": "${SUPABASE_KEY}",
    "authorization": "Bearer ${SUPABASE_KEY}"
  }
}
```

The actual key exists only in the trusted transport path after authorization. The two headers share one `SUPABASE_KEY` authorization and retrieval.

Rows and error bodies can contain sensitive database contents even after credential scrubbing. The gateway cannot infer which returned fields are secrets. Users remain responsible for key privileges, Row Level Security policies, grants, exposed schemas, table selection, and whether row contents may cross the agent boundary. The binding does not bypass RLS or add service-role behavior. It has no elevated CRUD API.

## Stdio MCP boundary

`VaultMCP` reads newline-delimited JSON-RPC 2.0 from stdin and writes only JSON-RPC responses to stdout. Standard input and output are the only channels. It supports `initialize`, `notifications/initialized`, `tools/list`, and `tools/call`.

`tools/list` exposes `http_request` and `vault_search`. HTTP arguments contain `service`, `method`, `path`, optional string-to-string `headers`, and optional string `body`. MCP currently accepts only `GET`. Unknown aliases are resolved only from broker registration. Exact methods, routes, header literals, and placeholder expressions are validated again in Rust. Requests have no `origin`, `url`, `project`, `record`, or grant field. Search stays separate and returns only project/name/kind metadata plus `truncated`.

The parser accepts valid UTF-8 only, rejects duplicate keys at every object depth, and limits nesting and line sizes. Errors use fixed messages and never echo supplied methods, paths, headers, bodies, secrets, or transport errors. Successful results contain `structuredContent.status` and `structuredContent.body`, plus the same sanitized body as text content.

The fixture transport is compiled only with `ffi-test-fixtures` and built under `target/ffi-fixtures`. Swift tests select that archive only through an explicit absolute `OPENPASS_FFI_FIXTURE_ARCHIVE` path. Production builds use `target/debug/libopenpass_core.a` and `UreqTransport`. No test makes an internet request.

## Real transport and remaining boundaries

`UreqTransport` uses ureq 3.1.0 with default features disabled and rustls enabled. It configures HTTPS-only requests, zero redirects, no environment proxy, a five-second connect timeout, a fifteen-second global timeout, and response-header limits. TLS uses rustls and the compiled WebPKI root set. There is no certificate pinning, application-specific revocation policy, DNS rebinding defense, private-address filtering, protocol capture, packet-inspection guarantee, or independent TLS interoperability test. No live-network or production-security claim is made.

XPC agent HTTP requires a one-use approval bound to the exact request, session, role, vault epoch, and one-minute expiry. Replays, changed requests, and stale approvals receive no transport. Execution and audit failure consume the approval before their fixed reply. CLI credentials retain separate exact project/key/TTL grants. XPC connection approvals are erased on interruption or invalidation. Fresh Touch ID approval, rate limiting, and a production grant UI do not exist. Unsigned SwiftPM tests do not prove signed-client admission, hardware isolation, or production readiness.
