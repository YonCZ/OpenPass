# Grant-authorized agent HTTP

The `openpass_core::agent` module provides typed outbound HTTP execution for trusted service specifications. The C ABI, Mach-XPC broker and `VaultMCP` stdio executable expose the same gateway. This work is not production-ready. It starts no TCP or Unix-domain listener and provides no free-form HTTP request method.

## Execution model

`AgentGateway::execute` accepts vault records, an immutable `ServiceSpec`, an operation name, typed arguments, an optional body, an `Authorization` policy and the current time. The gateway owns its transport and audit sink.

Execution follows this order:

1. Check audit readiness and capacity with an upper-bound event before secret access.
2. Validate the service, route, typed arguments, body policy and sizes.
3. Construct the target only from the configured origin and matched route template.
4. Resolve an optional endpoint record through `VaultRecords::get`, require an exact live grant and compare its value byte-for-byte with the configured origin.
5. Resolve each injection record through the same exact-grant path, sharing one retrieval and authorization when multiple headers use the same project/record pair.
6. Validate injected secrets as header content, then add fixed service headers and each injected header.
7. Call `Transport` with an `AgentRequest`.
8. Refuse invalid responses and every 3xx status.
9. Scrub raw response bytes before lossy UTF-8 conversion.
10. Append an `AgentRequest` audit event and return status plus sanitized body.

A route, argument, body-policy, origin or audit-preflight failure occurs before vault record access. A full or unavailable required sink permits no network call. Grant and record failures also prevent transport. An operation is selected by exact name, not by a caller-supplied method or path. The public execution call has no origin, URL, method, or header parameters. Callers cannot add headers or override fixed headers.

`Transport` receives only the constructed request. `AgentRequest` debug output omits the URL and body and redacts every header value. `TransportError` debug and display output are static. Its private adapter error and source strings are zeroized on drop. The gateway never returns a raw request, response headers, adapter message, or adapter error source.

## Service validation

A `ServiceSpec` has a bounded name, one exact HTTPS origin, bounded routes, an optional endpoint `RecordBinding` and a bounded nonempty list of `SecretBinding` values. The original single-binding constructor and accessor retain GitHub behavior. Origins contain only `https://`, a lowercase DNS-style host and an optional nonzero port without leading zeroes. IPv4 literals, `localhost` and hosts under `.localhost` are rejected. Paths, trailing slashes, userinfo, queries, fragments, percent encoding, backslashes and uppercase hosts are rejected. There is no automatic origin rewriting or URL joining. DNS names remain allowed with custom ports, and DNS resolution can still select a private address. An endpoint record, when configured, requires its own exact live grant and must contain exactly the configured origin before any injected-key authorization or transport. Its URL is treated as public endpoint configuration, not as a bearer credential or scrub value.

A `PathTemplate` contains literal, typed segment and numeric-id segments. Empty segments, repeated argument names, absolute URLs, `.` and `..`, encoded separators, slashes, backslashes, controls and unsupported characters are rejected. Typed arguments must exactly cover the template plus optionally supplied route-allowlisted query keys. Unknown or missing arguments fail closed. Query values are percent encoded by the gateway, with uppercase hexadecimal escapes.

Header names must already be canonical lowercase HTTP token names. Fixed values and injection prefixes accept only ASCII space through tilde, with the configured length limit. This preserves visible punctuation such as quotes and backslashes while rejecting tabs, all other controls and non-ASCII text. After the exact grant succeeds, each stored injected secret is validated with the same grammar, and each prefix plus secret must fit the combined 1,024-byte header-value limit. Invalid stored content returns `AgentError::Denied` rather than blaming caller arguments. A fixed header cannot collide with an injected header, and duplicate injected names make the service invalid even when they reference the same record. Reusing a record under distinct headers is allowed and causes one exact authorization and record retrieval per request. Project and record names remain nonempty and limited to 256 bytes. Duplicate operations, duplicate query keys and duplicate fixed headers are rejected. There is no regex route matching.

`BodyPolicy::Forbidden` rejects every nonempty caller body. `BodyPolicy::Optional` permits a body only on that configured route. Request bodies are limited to 65,536 bytes. Request targets are limited to 8,192 bytes. Route, segment, argument, query-key and fixed-header counts and sizes also have explicit limits in `agent.rs`.

## C registration and execution

`op_core_register_github(core, project, project_length, record, record_length)` builds the GitHub specification. `op_core_register_supabase(core, alias, alias_length, project_ref, project_ref_length, project, project_length)` builds a Supabase specification under the trusted alias. Supabase fixes its key and endpoint record names to `SUPABASE_KEY` and `SUPABASE_URL`; C callers cannot select alternate record names. Only the trusted host calls either registration function. Registration stores configuration and record names, never record values. Duplicate aliases across either service return `OP_STATUS_INVALID_STATE`. Each registered gateway clones the same `SharedAudit`, including a configured persistent sink. `reject_unknown_service` uses that same sink for unknown C service names.

`op_core_agent_execute` accepts only a service name, operation name, an array of `OpAgentArgument` pairs and an optional bounded body. The array contains typed names and values, not methods, URLs, origins, projects, records or headers. Service and operation names are limited to 64 and 128 UTF-8 bytes. There are at most 32 arguments. Argument names and values are limited to 1,024 bytes each, and bodies are limited to 65,536 bytes. The ABI checks every length before allocating decoded strings. Invalid UTF-8, duplicate pairs, null pointers and limit failures return no response body.

Execution obtains `trusted_now`, constructs `BrokerAuthorization` and calls the registered `AgentGateway::execute` unchanged. Exact record grants, route arguments, body policy, redirects, response checks, sanitization and audit behavior therefore match direct Rust calls. Unknown services and operations, expired or wrong grants, invalid arguments and invalid bodies make no transport call.

`OpAgentResponse` contains only a `uint16_t status` and an `OpBuffer body`. Success returns upstream status and sanitized UTF-8 text. Errors leave status zero and body empty. Call `op_agent_response_free` after every call. Response headers, redirect targets, raw adapter errors, audit entries and service registration data are not returned. Agent statuses 29 through 33 cover denial, transport failure, redirect refusal, invalid response and audit failure with fixed messages.

## Swift and XPC boundary

`VaultCore.configureGitHub` and `VaultCore.configureSupabase(alias:projectRef:project:)` wrap trusted registration. Swift Supabase aliases use the form `supabase.<alias>`, retain the project reference and vault project, and fix their record names to `SUPABASE_URL` and `SUPABASE_KEY`. `VaultCore.agentRequest` wraps execution and returns `VaultAgentResponse`. `CoreVaultServing` forwards these operations and retains only static service, project, reference, and record-name metadata for approval resolution. The host composition root calls `SerializedVault.configureGitHub` or `SerializedVault.configureSupabase`; XPC has no registration selector and cannot supply that binding.

`VaultAgentRequest` carries only immutable service, operation, string-to-string arguments and optional body bytes. Secure coding uses explicitly allowlisted classes and copies bridged collections into Swift value types. The DTO checks UTF-8, argument counts and the same external byte limits before the broker call. Argument names are limited to 64 bytes at this boundary. `VaultAgentReply` carries a fixed wire outcome plus HTTP status and sanitized body only on success. Its descriptions never include request or response content.

`SerializedVault.agent` resolves the trusted service binding and requires an exact service/project/record grant for every configured credential before installing the active connection scope or entering the core gateway. Supabase execution therefore needs both `SUPABASE_URL` and `SUPABASE_KEY`; a missing, wrong-project, wrong-service, or expired grant prevents transport. The authorization callback checks both records against the actual configured alias. No request carries a session grant, timestamp, project or record binding. Session invalidation erases grants, and inactive sessions receive a fixed denial.

After a denial or expired grant, `XPCVaultClient.agent` calls `requestAgentGrant(service)` once and retries only after approval. The broker resolves the registered binding rather than trusting caller metadata. Existing exact live grants for all required records return success without a duplicate prompt. Supabase uses one immutable approval for both records and inserts both grants as one serialized operation. An existing grant for only one record cannot make the request appear fully covered. Approval carries only the resolved service, project, project reference, and static record names; no record value or raw project URL enters the request, prompt metadata, logs or reply. Metadata-search grants occupy a separate store and cannot satisfy this pre-transport check.

## Responses and scrubbing

A transport result contains only a status and raw body. Statuses outside 100 through 599 and raw bodies larger than 65,536 bytes fail closed. Every 300 through 399 response is refused, including when the adapter did not follow it. No redirect target is read, returned or audited. Other HTTP statuses, including 4xx and 5xx, return normally after sanitization; they do not imply upstream operation success.

For every nonempty injected record value, the gateway scrubs the raw secret and every complete injected header value derived from it. Longer complete headers win overlapping matches. Scrubbing runs directly on raw bytes, including bodies containing invalid UTF-8, and its output remains within the response limit. Conversion to a public `String` happens afterward with replacement characters for malformed UTF-8. Empty secrets do not trigger scrubbing, matching the existing policy behavior. The separately authorized endpoint record is not treated as a credential, so the public project origin can remain in an upstream response.

The scrubber recognizes raw bytes, percent escapes and standard JSON string escapes for each secret byte. Percent escapes accept either hexadecimal case and can mix with raw bytes. JSON matching accepts short escapes such as `\"`, `\\`, `\/`, `\t` and `\u00XX` with either hexadecimal case, also mixed with raw bytes. This matching does not require a valid JSON document or valid UTF-8 response. Stored secrets cannot contain tabs or other controls, so those credentials fail before transport instead of relying on control-escape scrubbing.

Base64, HTML entities, compression, encryption and representations interrupted by unrelated bytes are not decoded. Multi-code-point Unicode spellings are irrelevant to accepted header secrets because non-ASCII credentials are rejected. Gateway-owned injected header buffers, request bodies, request URLs, raw transport responses and raw transport errors use zeroizing storage. Buffers allocated inside ureq, rustls, DNS resolvers and the operating system are outside that guarantee.

Response headers are never returned. The real adapter configures ureq with a 16,384-byte response-header limit. Response bodies are read through a 65,537-byte bounded reader so oversize data is detected rather than retained without limit. Sanitized text, redaction-marker expansion and UTF-8 replacement are also bounded.

## Audit events

Every checked execution completion attempts to append `AuditKind::AgentRequest` with the gateway's fixed actor and caller-supplied timestamp. Detail contains only:

```text
service=<configured-name> operation=<matched-operation> method=<configured-method> outcome=<fixed-outcome> status=<status-or-fixed-marker>
```

Unknown operations are represented as `UNKNOWN`. Invalid service labels become `INVALID`. Denials have no status. Redirect refusals include the numeric 3xx status. Audit entries contain no origin, URL, path, typed argument, body, header, project, record id, secret, raw error or redirect location. Audit labels and details remain bounded, and normal hash-chain verification applies.

`AgentGateway::new` retains the bounded in-memory `AuditLog` for development and existing callers. It does not persist events. `PersistentAuditLog::open` is the durable Rust sink. It stores canonical CBOR in one file, verifies the chain when reopened and preserves sequence and hash links across recreation. Appends clone the bounded log, serialize the candidate, write and sync a same-directory temporary file, atomically rename it and sync the parent directory on Unix. The temporary file uses owner-only permissions on Unix. The parent directory must exist, and one writer must own a file. `AgentGateway::with_audit_sink` accepts this sink or another `AuditSink` implementation.

Before transport, the gateway checks capacity with an event at least as large as the final event. The file sink also checks candidate serialization and confirms that the current file can be atomically replaced. These checks stop known full and unavailable sinks before secret access and HTTP. A later `append` can still fail after the external service receives the request. That failure returns `AgentError::AuditFailure` and withholds response data, but it cannot undo HTTP or make the request and audit append atomic. After a late external-sink failure, treat the sink state as uncertain and reconcile it before further use.

## GitHub template

`github_service(project, record)` fixes the origin to `https://api.github.com`, injects `authorization: Bearer <secret>`, and supplies fixed nonsecret `accept`, `x-github-api-version` and `user-agent` headers.

It exposes only these GET operations:

| Operation | Path |
| --- | --- |
| `issues.list` | `/repos/{owner}/{repo}/issues` |
| `issues.detail` | `/repos/{owner}/{repo}/issues/{number}` |
| `issues.comments` | `/repos/{owner}/{repo}/issues/{number}/comments` |
| `pulls.list` | `/repos/{owner}/{repo}/pulls` |
| `pulls.detail` | `/repos/{owner}/{repo}/pulls/{number}` |
| `pulls.comments` | `/repos/{owner}/{repo}/pulls/{number}/comments` |

`owner` and `repo` are single validated path segments. `number` must contain only ASCII digits. List, detail and comments routes use explicit per-route query allowlists. There is no POST, PUT, PATCH or DELETE route, arbitrary subpath, caller header, or caller body.

## Supabase V1 template

`supabase_service(alias, project_ref, project)` requires exactly 20 lowercase ASCII letters or digits in `project_ref`. It constructs only `https://<project_ref>.supabase.co`; callers cannot supply an origin, trailing slash, path, userinfo, port, custom host or alternate reference. The trusted alias is the configured service identity. `SUPABASE_URL` in the selected vault project must equal that constructed origin exactly under its own exact live grant. A mismatch fails before key authorization or transport. The gateway injects `apikey: <SUPABASE_KEY>` and `authorization: Bearer <SUPABASE_KEY>`. Both headers share one exact `SUPABASE_KEY` grant and record retrieval per request.

V1 has only two read-only GET routes, both beneath `/rest/v1/{table}` and both rejecting nonempty bodies:

| Operation | Required arguments | Optional arguments |
| --- | --- | --- |
| `rows.list` | `table` | `select`, `limit`, `offset`, `order` |
| `rows.eq` | `table`, `column`, `value` | `select`, `limit`, `offset`, `order` |

`table`, `column`, order columns and every comma-separated select column match `[A-Za-z_][A-Za-z0-9_]{0,63}`. Schema-qualified, quoted, embedded or expression syntax is not accepted. `select` is either `*` or a comma-separated identifier list. `limit` is an ASCII decimal from 1 through 100 and defaults to 100 on both routes. `offset` is an ASCII decimal from 0 through 1,000,000. `order` is exactly one `<column>.asc` or `<column>.desc`. For `rows.eq`, the filter is `<column>=eq.<percent-encoded-value>`; the operator is fixed and only the typed value is encoded. Select lists and other query strings also pass through the existing uppercase percent encoder. There are no arbitrary filters, logical operators, joins, mutations, RPC calls, storage endpoints, custom headers or custom bodies.

Rows and error bodies can contain sensitive database contents even after credential scrubbing. In particular, the gateway cannot infer which returned table fields are secrets. Users remain responsible for the API key's privileges, Row Level Security policies, grants, exposed schemas, table selection and whether row contents may cross the agent boundary. This template makes no `service_role` or elevated-privilege claim and provides no elevated CRUD API. V1 does not bypass RLS or add service-role behavior.

Swift retains trusted `supabase.<alias>` registrations and resolves both required record grants before XPC execution. The owner approval shows the alias, vault project, project reference, `SUPABASE_URL`, and `SUPABASE_KEY` without displaying either value. Both grants share the approval expiry and session lifecycle. A missing alias receives the same denial as other unauthorized execution and creates no permission prompt.

## Stdio MCP boundary

`VaultMCP` reads newline-delimited JSON-RPC 2.0 from stdin and writes only JSON-RPC responses to stdout. It owns one `XPCVaultClient`, which retains one Mach connection until explicit close. Standard input and output are the only channels. There is no TCP, HTTP or Unix-socket server, second Rust broker or alternate HTTP policy.

The server supports `initialize`, `notifications/initialized`, `tools/list` and `tools/call`. Initialization must complete before tools are available. Batches and notifications with side effects are rejected without client execution. `tools/list` exposes `http_request` and `vault_search`. HTTP arguments contain `service`, `operation`, optional `arguments` as an object of string values, and optional `body` as a string. Execution accepts `github` with the six documented operations, or a trusted `supabase.<alias>` with `rows.list` and `rows.eq`. MCP cannot supply a project reference, origin, URL, record name, method, or caller header. Search accepts only `project` and `query`, requires separate metadata approval, and returns only project/name/kind records plus `truncated`. Any other method, tool, service or operation fails with a fixed error. [V1_AGENT_SURFACES.md](V1_AGENT_SURFACES.md) defines the search bounds, result schema and grant separation.

The parser accepts valid UTF-8 only, rejects duplicate keys at every object depth and limits nesting. Input lines are limited to 262,144 bytes. Overlong input is discarded through the next newline, after which parsing resumes. Unterminated input at EOF produces a parse error. Unknown request fields, nonstring argument values, excessive fields and bodies above 65,536 bytes fail before XPC. Error responses use fixed messages and never include supplied methods, arguments, secrets or transport errors. Stderr is limited to static I/O failure text.

Successful HTTP results contain `structuredContent.status` and `structuredContent.body`, plus the same sanitized body as MCP text content. No HTTP result contains response headers, grant details, project or record bindings, raw transport errors or audit values. Search results contain only `structuredContent.records` and `structuredContent.truncated`; every record has exactly `project`, `name` and `kind`.

The test transport is compiled only with the existing `ffi-test-fixtures` feature and built under `target/ffi-fixtures`. It echoes request details to exercise typed execution and puts the injected credential in its fake response so the real scrubber must remove it. Swift tests select that archive only through an explicit absolute `OPENPASS_FFI_FIXTURE_ARCHIVE` path; otherwise the echo test skips. Production builds use `target/debug/libopenpass_core.a` and `UreqTransport`. Authorization and XPC doubles cover client mediation, and no test makes an internet request.

## Real transport and remaining boundaries

`UreqTransport` uses ureq 3.1.0 with default features disabled and rustls enabled. It configures HTTPS-only requests, zero redirects, no environment proxy, a five-second connect timeout, a fifteen-second global timeout and the response-header cap before request execution. The gateway independently refuses all 3xx statuses. Unit and integration tests use fake transports and do not need the internet.

TLS uses rustls and the compiled WebPKI root set. There is no certificate pinning, application-specific revocation policy, DNS rebinding defense, private-address filtering, protocol capture, packet-inspection guarantee or independent TLS interoperability test in this slice. Enforcement is limited to the configured ureq behavior covered by code inspection and compilation; no live-network claim is made.

A record grant does not approve an individual operation or request body. A live exact grant permits every configured operation for its bound record until `now >= expires_at`. XPC connection grants already belong to one persistent session and are erased on interruption or invalidation. Fresh Touch ID approval, per-operation GUI consent, operation-specific grants and rate limiting do not exist. macOS code-signing requirements are configured, but unsigned SwiftPM tests do not prove signed-client admission. Tests also exercise immutable UI approval requests and revocation, while release authentication and signed-helper admission remain unestablished.
