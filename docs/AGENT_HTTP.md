# Grant-authorized agent HTTP

The `openpass_core::agent` module provides typed outbound HTTP execution for trusted service specifications. It is development-only and is not production-ready. It does not start a listener, expose a C ABI, add an XPC method, or provide a stdio MCP server.

## Execution model

`AgentGateway::execute` accepts vault records, an immutable `ServiceSpec`, an operation name, typed arguments, an optional body, an `Authorization` policy and the current time. The gateway owns its transport and audit log.

Execution follows this order:

1. Validate the service, route, typed arguments, body policy and sizes.
2. Construct the target only from the configured origin and matched route template.
3. Resolve the single project/record pair in the service's injection binding through `VaultRecords::get`, which requires an exact live grant.
4. Validate the stored secret as header content, then add the fixed service headers and the injected header.
5. Call `Transport` with an `AgentRequest`.
6. Refuse invalid responses and every 3xx status.
7. Scrub raw response bytes before lossy UTF-8 conversion.
8. Append an `AgentRequest` audit event and return status plus sanitized body.

A route, argument, body-policy, origin, grant or record failure occurs before transport and before vault record access. An operation is selected by exact name, not by a caller-supplied method or path. The public execution call has no origin, URL, method, or header parameters. Callers cannot add headers or override fixed headers.

`Transport` receives only the constructed request. `AgentRequest` debug output omits the URL and body and redacts every header value. `TransportError` debug and display output are static. Its private adapter error and source strings are zeroized on drop. The gateway never returns a raw request, response headers, adapter message, or adapter error source.

## Service validation

A `ServiceSpec` has a bounded name, one exact HTTPS origin, bounded routes and one `SecretBinding`. Origins contain only `https://`, a lowercase DNS-style host and an optional nonzero port. Paths, trailing slashes, userinfo, queries, fragments, percent encoding, backslashes and uppercase hosts are rejected. There is no automatic origin rewriting or URL joining.

A `PathTemplate` contains literal, typed segment and numeric-id segments. Empty segments, repeated argument names, absolute URLs, `.` and `..`, encoded separators, slashes, backslashes, controls and unsupported characters are rejected. Typed arguments must exactly cover the template plus optionally supplied route-allowlisted query keys. Unknown or missing arguments fail closed. Query values are percent encoded by the gateway, with uppercase hexadecimal escapes.

Header names must already be canonical lowercase HTTP token names. Fixed values and injection prefixes reject CR, LF, NUL, disallowed controls and excessive lengths. After the exact grant succeeds, the stored secret is validated with the same header-content rules, and prefix plus secret must fit the combined 1,024-byte header-value limit. Horizontal tab remains valid in fixed values, prefixes and secrets; all other controls are rejected. A fixed header cannot collide with the one injection binding. Duplicate operations, duplicate query keys and duplicate fixed headers are rejected. There is no regex route matching.

`BodyPolicy::Forbidden` rejects every nonempty caller body. `BodyPolicy::Optional` permits a body only on that configured route. Request bodies are limited to 65,536 bytes. Request targets are limited to 8,192 bytes. Route, segment, argument, query-key and fixed-header counts and sizes also have explicit limits in `agent.rs`.

## Responses and scrubbing

A transport result contains only a status and raw body. Statuses outside 100 through 599 and raw bodies larger than 65,536 bytes fail closed. Every 300 through 399 response is refused, including when the adapter did not follow it. No redirect target is read, returned or audited. Other HTTP statuses, including 4xx and 5xx, return normally after sanitization; they do not imply upstream operation success.

For a nonempty record value, the gateway scrubs both the raw secret and the complete injected header value. The longer complete header wins overlapping matches. Scrubbing runs directly on raw bytes, including bodies containing invalid UTF-8, and its output remains within the response limit. Conversion to a public `String` happens afterward with replacement characters for malformed UTF-8. Empty secrets do not trigger scrubbing, matching the existing policy behavior.

The scrubber handles exact raw byte occurrences. It does not recognize encoded, encrypted, transformed or split representations of a secret. Gateway-owned injected header buffers, request bodies, request URLs, raw transport responses and raw transport errors use zeroizing storage. Buffers allocated inside ureq, rustls, DNS resolvers and the operating system are outside that guarantee.

Response headers are never returned. The real adapter configures ureq with a 16,384-byte response-header limit. Response bodies are read through a 65,537-byte bounded reader so oversize data is detected rather than retained without limit. Sanitized text, redaction-marker expansion and UTF-8 replacement are also bounded.

## Audit events

Every execution completion attempts to append `AuditKind::AgentRequest` with the gateway's fixed actor and caller-supplied timestamp. Detail contains only:

```text
service=<configured-name> operation=<matched-operation> method=<configured-method> outcome=<fixed-outcome> status=<status-or-fixed-marker>
```

Unknown operations are represented as `UNKNOWN`. Denials have no status. Redirect refusals include the numeric 3xx status. Audit entries contain no origin, URL, path, typed argument, body, header, project, record id, secret, raw error or redirect location. Audit labels and details remain bounded, and normal hash-chain verification applies. An audit append failure returns `AgentError::AuditFailure` instead of returning response data.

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

## Real transport and remaining boundaries

`UreqTransport` uses ureq 3.1.0 with default features disabled and rustls enabled. It configures HTTPS-only requests, zero redirects, no environment proxy, a five-second connect timeout, a fifteen-second global timeout and the response-header cap before request execution. The gateway independently refuses all 3xx statuses. Unit and integration tests use fake transports and do not need the internet.

TLS uses rustls and the compiled WebPKI root set. There is no certificate pinning, application-specific revocation policy, DNS rebinding defense, private-address filtering, protocol capture, packet-inspection guarantee or independent TLS interoperability test in this slice. Enforcement is limited to the configured ureq behavior covered by code inspection and compilation; no live-network claim is made.

A record grant does not approve an individual operation or request body. Any caller holding the grant, service specification and gateway can execute every configured operation until the grant expires at `now >= expires_at`. Fresh Touch ID approval, per-prompt consent, operation-specific grant issuance, caller authentication, rate limiting, replay prevention and broker mediation remain host responsibilities. These controls are not implemented here.
