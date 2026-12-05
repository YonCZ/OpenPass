# Native browser autofill

The extension and `VaultNativeHost` in this repository are development fixtures. Do not use them with real credentials until the broker has a production unlock flow, a signed application bundle, and UI-created grants.

## Message and origin rules

Chromium and Firefox send Native Messaging frames as a four-byte little-endian length followed by UTF-8 JSON. The host accepts request bodies up to 262,144 bytes and only these request shapes:

```json
{"method":"candidates","origin":"https://example.com"}
{"method":"fetch","ticket":"UUID","id":"UUID"}
```

A response frame is limited to 1,048,576 bytes, including its four-byte prefix. The host replaces an oversized JSON response with `{"error":"limit_exceeded","ok":false}` instead of sending any of the original response.

The service worker derives `origin` from `tabs.query`, not from page or popup input. Candidate responses contain only `ticket`, `id`, `name`, and `username`. Fetch returns the password once. The worker injects the content script into frame 0 after a second explicit selection and fresh tab checks. The popup never receives the password.

Rust parses both record URLs and the requested origin with `url` 2.5. Matching compares the canonical HTTPS scheme, host, and effective port. Paths, queries, and fragments do not affect matching. Default port 443 and an omitted port compare equal. Custom ports differ. HTTP, credentials, percent-encoded authorities, non-ASCII input authorities, trailing-dot hosts, and malformed URLs fail. ASCII punycode hosts are valid; browser URL parsing converts a Unicode active-tab hostname to punycode before the Rust check. Host prefix and suffix changes do not match.

A native connection session holds at most one candidate set. Its ticket expires after 60 seconds and is consumed before Rust revalidates the selection. A later candidate request, lock, interruption, or invalidation clears it. Tickets and grants cannot cross connections or roles. The XPC services and signing checks are separate for `com.openpass.broker.cli`, `.mcp`, and `.native`. The native role has no agent execution, service configuration, audit path or audit event methods; those agent operations belong only to the MCP role and trusted host configuration.

## Build and install a signed host

The committed host manifests have empty browser allowlists and grant no extension access. During a production install, set each allowlist in the installed copy to the exact extension ID assigned by the browser publisher's signing process. Do not use an unpacked development ID or a wildcard. Replace the example host path with the final signed helper path if the application layout changes.

For an unpacked development override, run:

```sh
OPENPASS_NATIVE_HOST=/absolute/path/to/VaultNativeHost node native-messaging/prepare-unpacked-dev.js
```

Load `native-messaging/.unpacked-dev/extension/` instead of the source extension. Install the appropriate generated host manifest as `com.openpass.native.json`. The generator stores its RSA private key at `${XDG_CONFIG_HOME:-$HOME/.config}/openpass/unpacked-dev/chromium-private-key.pem`, derives only the public key for the local extension copy, and reuses that identity on later runs. Override the key location with `OPENPASS_UNPACKED_DEV_KEY`. The generated directory is gitignored and contains no private key.

For production, the application owner must:

1. Sign `VaultNativeHost` with the same Team ID used by the broker and give it the exact bundle ID configured for `XPCClientIdentity(role: .native)`. Place it inside the signed OpenPass app bundle. Enable the hardened runtime and preserve the required XPC signing requirement.
2. Configure the three listener delegates with distinct exact bundle IDs and expose the three role-specific Mach service names through the signed broker's Mach service configuration.
3. Run the signed broker, create exact live project/key grants through its user interface, and verify unsigned helpers are rejected before granting access.
4. Package the source extension through the browser publisher's signing process. Set the installed host manifest's allowlist to that signed identity, rename the manifest to `com.openpass.native.json`, and install it in the current user's browser Native Messaging directory. On macOS these are `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/` and `~/Library/Application Support/Mozilla/NativeMessagingHosts/` for the standard browser distributions. Other distributions use their own directory.
5. Verify that the installed extension's signed publisher identity exactly matches the allowlist. A local unpacked override does not satisfy this check.

These steps have not been performed by the development fixtures. There is no signed app bundle, production grant UI, browser registration, or claim that a production-signed host is running.
