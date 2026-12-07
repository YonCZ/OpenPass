# Trusted workspace profiles

Workspace profiles allow an exact, previously owner-approved read operation to run without another prompt from a matching MCP helper build and project launch. They do not create a general workspace trust level, an agent-selected identity, or a durable credential-write grant. Provisioning, removal, export, recovery, and pairing keep their existing protected flows. A one-use approval still executes once and is still consumed before a failed request can be retried or a one-use secret can be read.

## Identity and launch binding

`SecurityPeerValidator` first validates the audit-token guest against the exact Team ID, bundle ID, and role requirement with `kSecCSCheckAllArchitectures`. Only after that succeeds does it derive a static code object from the same guest and read signing information. Admission retains the expected Team and bundle plus every reported architecture-specific CDHash. Each hash is exactly 20 bytes; one through eight unique hashes are sorted into canonical order. Missing signing information, malformed hashes, failures, and identity mismatches reject the connection before export. PID, executable path, and a process name supplied by the peer are not identity inputs. `VaultListenerDelegate` receives this immutable identity, not a boolean.

Before `VaultMCP` processes stdio, it opens the actual current directory and derives its canonical real path. It requires a non-root current user, a directory owned by that user, no group/other write permission, a bounded non-root path, no final symlink, and consistent device/inode metadata. Environment variables and MCP JSON cannot supply the path. The narrow `bootstrapWorkspace` XPC call carries only this launch attestation once on the MCP role. A second call, a call on another role, malformed evidence, or changed filesystem evidence is denied.

T3 can use its supported project-scoped MCP launch configuration to start this helper in the intended project. No such live configuration has been installed or verified here. The attestation binds the helper process launch directory; it is not a signed T3 session GUID and makes no claim about T3's internal session model. In particular, a legitimate signed helper driven by a hostile parent still proves only the helper's build and launch evidence, so only an exact owner-approved plan can bypass a prompt.

## Persistent profile contents

`KeychainWorkspaceProfileStore` uses the Data Protection Keychain with the same access-group, nonsynchronizable, `WhenUnlockedThisDeviceOnly` semantics as the other owner stores. Profile and index service names are distinct. The account is scoped by vault UUID and a SHA-256 key derived from the canonical workspace path, device/inode, Team ID, bundle ID, MCP role, and sorted all-architecture CDHashes. The stored versioned value repeats and validates that scope, explicit sorted project names, and the complete approved operation plans. It contains no credential values or host approval objects.

Each saved operation includes the `VaultAgentRequestPlan` service, operation name, registered origin, canonical target, method, record bindings, and header/body/request digests. Current profiles allow nonempty GET read plans only. At most 64 operations and 128 profiles are stored. Empty operations, unknown states or versions, malformed hex, duplicate bindings, noncanonical ordering, oversized values, backend errors, and corrupt index data fail closed. A Team-plus-bundle comparison is never used in place of the full signing identity.

Trusted host code constructs `VaultWorkspaceConfiguredPlan` from launch evidence, admitted identity, and Core-derived plans. `VaultWorkspaceProfileAuthority` is not an XPC or MCP protocol. Grant, pause, resume, and revoke each require a new zero-reuse device-owner authentication. Test-only internal injection does not exist in the agent surface. Existing export and pairing entry points remain `uiUnavailable`; no host UI or live signed profile approval flow is claimed complete by this development implementation.

## Match and lifecycle

On an ordinary agent request without an approval UUID, the broker recomputes the Core plan. It loads the indexed profile and requires all of the following before entering the existing approved-record scope:

- the vault is loaded and persistent matching is not suspended;
- the session is active MCP with an admitted identity and one-time launch binding;
- the audit-token guest still validates to exactly the same Team, bundle, role, and architecture hashes;
- the canonical directory still has the same owner, device, inode, and safe metadata;
- the stored profile is valid, active, and contains the complete recomputed plan, including origin and exact request digest.

Only then does execution enter the normal Core gateway, authorization, audit, redaction, and one-call transport path. A changed service, route, method, fixed header expression, body, project, record binding, workspace, role, or build denies without transport. No match creates or updates a profile. A supplied one-use UUID takes the existing ephemeral path and cannot fall back to persistent matching.

Lock, sleep, screen sleep, session resignation, idle locking, and reload suspend persistent matching and erase the existing ephemeral authorizations. Durable approval data is not deleted. A successful unlock/load resumes only the ability to attempt matching; every request still revalidates its own session signing identity and launch binding and rereads active durable state. Locked behavior and statuses are unchanged. Pause keeps a durable nonmatching state until fresh-auth resume. Revoke stores a denied tombstone, cancels pending and issued ephemeral operation approvals, and survives reconnects and recycled session UUIDs. Missing storage, malformed saved data, and revoked entries never become approval.

The tests use memory and fake Security backends only. They do not use real Keychain items, credentials, signed T3 processes, or real biometric prompts. Final gates still require a genuinely signed host/helper matrix, Data Protection entitlement checks, hardware unlock validation, a project-scoped live T3 launch test, profile approval UX, and lifecycle verification on macOS.
