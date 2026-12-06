# macOS menu app foundation

`macos/VaultApp` builds an `OpenPass` executable with SwiftPM. It uses `MenuBarExtra(.window)`, the keyway and two-tone wordmark, and the Ink, Bone, and Brass colors. The executable starts with a locked `VaultBroker`. It has no production key provider and does not register a Mach service, so it cannot unlock a vault or serve the CLI or MCP without a trusted host composition root.

Build and test it with the other package products:

```sh
cargo build -p openpass-core
swift test --package-path macos/VaultApp --arch arm64
swift build --package-path macos/VaultApp --arch arm64 --product OpenPass
```

The resulting executable is a development artifact. SwiftPM resource bundling is not an app bundle, code signature, entitlement configuration, or production installation.

## Scoped grant approval

Only the CLI protocol exposes `requestGrant(VaultKeyRequest)`. The broker derives the role and connection session. The caller supplies only the project and key. `GrantCoordinator` creates a single-use UUID and an immutable request with role, session, project, key, grant duration, vault epoch, and approval deadline. No request carries a record value.

A prompt remains valid for 60 seconds. The app offers grant durations of 60, 300, and 900 seconds and defaults to 300 seconds. Approval revalidates the session, exact request fields, deadline, ready vault state, vault epoch, and duration arithmetic on the dedicated core executor before inserting a grant. The grant starts at approval time and excludes its expiry boundary.

Denial, dismissal, replacement, connection interruption or invalidation, sleep, manual lock, and reload finish a pending XPC reply without creating a grant. Each pending reply finishes once. Replayed nonce approval has no effect. Closing a menu window or dismissing its sheet never approves access. The menu view has no grant-store access.

`XPCVaultClient` retains a denied provisioning or removal request while approval is pending. After one successful grant reply it retries that operation once. A provisioning value never enters the grant request or pending app state. MCP calls do not use this prompting flow. The core executor is never held while a person considers a prompt.

## Owner metadata palette

`paletteMetadata` uses owner-specific scope on the dedicated executor. `op_core_palette_metadata` is available only to the trusted host that owns the core. It returns metadata for every live record without creating `ConnectionGrantStore` grants. The operation is not an XPC selector.

Metadata contains record UUID, project, name, kind, optional URL, optional username, modification time, and vault revision. Values, notes, deleted bodies, conflict bodies, and version vectors are not present. The palette filters project, record name, and URL and has loading, locked, empty, error, and no-match presentations.

V1 has no copy button, plaintext record callback, clipboard controller, or pasteboard access. Human copy and browser password flows are post-V1 work.

## Lifecycle and metadata proof

`VaultLifecycleController` requests a broker lock for manual requests, system or display sleep, screen lock, session resignation, application termination, and input idle time of at least 900 seconds. Idle monitoring uses `CGEventSource`. No wake handler unlocks the vault. A lock advances the vault epoch, rejects pending approvals, erases grants, and clears the metadata shown by the app.

`FreshAuthenticator` creates one `LAContext` for each metadata proof. It sets `touchIDAuthenticationAllowableReuseDuration` to zero, evaluates `.deviceOwnerAuthentication`, and invalidates the context after evaluation. Export and pairing remain `.uiUnavailable`. No proof is connected to an export or pairing operation.

## Required signed-host verification

A production release still needs an Xcode app target with an app icon and asset catalog, `LSUIElement`, a bundle identifier, hardened runtime, entitlements, and a Developer ID signature. The two SwiftPM SVG resources are source assets for that target, not a completed asset catalog.

The signed host must compose a real `CoreVaultServing`, a production unlock provider, persistent encrypted storage, and the CLI and MCP listener delegates. It must register those Mach services with exact Team ID and helper bundle requirements. Helpers need matching signatures and installation. Login-item registration and service lifecycle require explicit testing.

The global palette hotkey is not implemented or verified. Sleep, display sleep, screen lock, session resignation, and actual `CGEventSource` input accounting need verification on signed macOS installations. Unit tests cover state transitions through doubles; they do not establish those hardware or operating-system results.
