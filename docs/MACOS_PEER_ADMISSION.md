# macOS peer admission

`VaultListenerDelegate` uses `SecurityPeerValidator` before it creates a broker session or exports an XPC object. The immutable `XPCClientIdentity` requirement contains an Apple generic anchor, the exact signing certificate Team ID (`certificate leaf[subject.OU]`), and one exact helper bundle identifier. Successful admission also retains the validated Team ID, bundle ID, role, and one through eight canonical, unique, 20-byte all-architecture CDHashes in `VaultAdmittedIdentity`. It contains no PID, executable path, user-supplied process name, alternative identity, or Team/bundle-only fallback.

## Admission sequence

1. The listener receives a new, inactive `NSXPCConnection`.
2. `SecurityPeerValidator` checks for the runtime `auditToken` selector with `responds(to:)` before using key-value coding to obtain its `NSValue`. An unsupported selector, absent value, non-`NSValue`, or byte count other than `MemoryLayout<audit_token_t>.size` rejects the connection.
3. `SecRequirementCreateWithString` compiles the immutable Team-plus-bundle requirement. Any syntax or API failure rejects the connection.
4. `SecCodeCopyGuestWithAttributes` receives the audit-token bytes under `kSecGuestAttributeAudit`. Failure to obtain the guest `SecCode` rejects the connection.
5. `SecCodeCheckValidity` dynamically checks that guest against the same requirement with `kSecCSCheckAllArchitectures`. Only `errSecSuccess` proceeds to signing-information admission.
6. `SecCodeCopyStaticCode` derives the static object from that validated guest. `SecCodeCopySigningInformation` supplies Team ID, bundle identifier, and `kSecCodeInfoCdHashes`; expected Team/bundle mismatch, absent values, wrong-width hashes, duplicates, excess architectures, or API failure rejects the peer. Admission does not construct trust from a signing-information response for a different process.
7. On success, admission calls `setCodeSigningRequirement` with the same exact requirement as defense in depth, creates a fresh session carrying the immutable identity, sets the role interface and exported object, installs interruption and invalidation cleanup, and activates the connection. Persistent workspace matching re-evaluates the original audit-token guest and requires exactly the same complete identity after every unlock.
8. On any failure, admission returns no session and performs no requirement configuration, export, handler installation, or activation. `VaultListenerDelegate` returns `false`. No grant request or grant metadata can exist for the rejected connection.

The dynamic Security-framework check is the admission decision. `setCodeSigningRequirement` remains an additional NSXPC boundary, not a substitute for checking the peer before export. Admission never calls `SecStaticCodeCreateWithPath` and never derives trust from a process ID, path, bundle name supplied by the peer, or executable filesystem state.

## Test coverage and limits

`PeerAdmissionTests.swift` proves validation ordering, identity retention, unsupported-selector handling, absent and malformed tokens, wrong Team and wrong bundle rejection through injected identity evaluators, dynamic-check failure, changed-build revalidation failure, valid identity success, listener rejection, invalid requirement syntax, a real `SecCodeCopyGuestWithAttributes` failure for a zero-value token, and CDHash width/order/count/duplicate bounds. The token and evaluator doubles do not authenticate a signed process. Existing broker tests use an explicitly injected accepting validator so they continue to test grant and session behavior rather than machine code signatures. [MACOS_WORKSPACE_PROFILES.md](MACOS_WORKSPACE_PROFILES.md) documents the separate launch and persistent-match gates.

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
| Signature invalidation after admission | Persistent workspace matching must fail identity and launch revalidation; a subsequent connection must be revalidated; signed lifecycle behavior remains unverified |
| Valid helper launched by a rogue parent or with attacker-controlled stdio | New operations require request-bound user approval unless the exact plan matches a fresh-auth workspace profile |

Post-admission code invalidation has no separate monitor in this implementation. Interruption and invalidation handlers erase the session's grants. Persistent workspace authorization revalidates the audit-token guest per match, but ephemeral requests retain their existing short-lived behavior. A signed release must establish how macOS reports or terminates invalidated peers and verify that no request survives that transition. Every new connection is evaluated independently and never inherits a prior session.

A valid code signature proves only the connecting process identity. A rogue local process can launch a legitimate signed helper and drive its CLI arguments or MCP stdio. Consequently Team-plus-bundle admission cannot establish that a person intended a particular secret operation. Existing nonce-bound, capability-scoped, session-bound approval with exact project, record, service, role, epoch, and expiry checks remains essential for new grants. A prompt-free repeat additionally requires the exact fresh-auth workspace profile, full CDHash identity, and live launch evidence described in the workspace lifecycle document.

Until the signed Xcode gate passes, this code is a fail-closed implementation with unit coverage, not a claim that production XPC code-signing verification is complete.
