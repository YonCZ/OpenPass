# macOS peer admission

`VaultListenerDelegate` uses `SecurityPeerValidator` before it creates a broker session or exports an XPC object. The immutable `XPCClientIdentity` requirement contains an Apple generic anchor, the exact signing certificate Team ID (`certificate leaf[subject.OU]`), and one exact helper bundle identifier. It contains no PID, executable path, user-supplied process name, or alternative identity.

## Admission sequence

1. The listener receives a new, inactive `NSXPCConnection`.
2. `SecurityPeerValidator` checks for the runtime `auditToken` selector with `responds(to:)` before using key-value coding to obtain its `NSValue`. An unsupported selector, absent value, non-`NSValue`, or byte count other than `MemoryLayout<audit_token_t>.size` rejects the connection.
3. `SecRequirementCreateWithString` compiles the immutable Team-plus-bundle requirement. Any syntax or API failure rejects the connection.
4. `SecCodeCopyGuestWithAttributes` receives the audit-token bytes under `kSecGuestAttributeAudit`. Failure to obtain the guest `SecCode` rejects the connection.
5. `SecCodeCheckValidity` dynamically checks that guest against the same requirement with `kSecCSCheckAllArchitectures`. Only `errSecSuccess` admits the peer.
6. On success, admission calls `setCodeSigningRequirement` with the same exact requirement as defense in depth, creates a fresh session, sets the role interface and exported object, installs interruption and invalidation cleanup, and activates the connection.
7. On any failure, admission returns no session and performs no requirement configuration, export, handler installation, or activation. `VaultListenerDelegate` returns `false`. No grant request or grant metadata can exist for the rejected connection.

The dynamic Security-framework check is the admission decision. `setCodeSigningRequirement` remains an additional NSXPC boundary, not a substitute for checking the peer before export. Admission never calls `SecStaticCodeCreateWithPath` and never derives trust from a process ID, path, bundle name supplied by the peer, or executable filesystem state.

## Test coverage and limits

`PeerAdmissionTests.swift` proves validation ordering, unsupported-selector handling, absent and malformed tokens, wrong Team and wrong bundle rejection through injected identity evaluators, dynamic-check failure, valid identity success, listener rejection, invalid requirement syntax, and a real `SecCodeCopyGuestWithAttributes` failure for a zero-value token. The token and evaluator doubles do not authenticate a signed process. Existing broker tests use an explicitly injected accepting validator so they continue to test grant and session behavior rather than machine code signatures.

**Not run:** unsigned executable rejection, genuinely signed helper acceptance, and the signed negative matrix below. SwiftPM development binaries and injected evaluators are not production code-signing verification.

## Required signed Xcode release gate

A release host must provide an Xcode application signed by the intended Team with a matching Developer ID or appropriate distribution signer, embedded provisioning profiles where required, hardened runtime, Data Protection Keychain entitlements, and registered CLI and MCP Mach services. The CLI and MCP helpers need valid signatures, the exact expected Team and distinct bundle identifiers, matching provisioning and entitlements, hardened runtime without `get-task-allow` or dynamic-loader bypass entitlements, and installation in the locations expected by the signed host. Service registration and launch must be tested through the final app bundle and Mach-service configuration, not SwiftPM alone.

The release gate must exercise all of these against the final signed host:

| Probe | Required result |
| :--- | :--- |
| Valid CLI or MCP helper with its expected Team and bundle | Admitted only to its assigned role listener |
| Expected bundle signed by another Team | Rejected before export and activation |
| Same Team with another bundle | Rejected before export and activation |
| Unsigned or malformed-signature helper | Rejected before export and activation |
| Tampered helper, ad-hoc re-sign, or replacement signed by an untrusted signer | Rejected before export and activation |
| Missing or malformed audit token and Security-framework API errors | Rejected; covered with unit doubles and API failure, with signed-host confirmation still required |
| Signature invalidation after admission | Existing session must cease service and a subsequent connection must be revalidated; this lifecycle behavior is not yet verified |
| Valid helper launched by a rogue parent or with attacker-controlled stdio | Request-bound user approval remains mandatory |

Post-admission code invalidation has no separate monitor in this implementation. Interruption and invalidation handlers erase the session's grants, but a signed release must establish how macOS reports or terminates invalidated peers and verify that no request survives that transition. Every new connection is evaluated independently and never inherits a prior session.

A valid code signature proves only the connecting process identity. A rogue local process can launch a legitimate signed helper and drive its CLI arguments or MCP stdio. Consequently Team-plus-bundle admission cannot establish that a person intended a particular secret operation. Existing nonce-bound, capability-scoped, session-bound approval with exact project, record, service, role, epoch, and expiry checks remains essential for every protected grant.

Until the signed Xcode gate passes, this code is a fail-closed implementation with unit coverage, not a claim that production XPC code-signing verification is complete.
