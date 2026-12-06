# Local Secret Vault — Implementation Plan (v1.0)

**Target:** Portfolio-grade, hardware-backed, post-quantum local secret broker and coding-agent gateway. Browser autofill is post-V1.
**Platforms:** macOS 26+ first (Apple Silicon Secure Enclave); portable Rust core designed for Windows 11 (TPM 2.0 + Windows Hello) in Phase 4.  
**Constraints:** No cloud at rest. No localhost TCP listeners. No mandatory recovery key (multi-device sync + offline passphrase export).

**V1 boundary:** Agents receive no plaintext record output. Separately approved metadata search returns only project, name, and kind; it grants no credential-use right. Palette copying, browser password flow, and environment execution are post-V1. Local CLI provisioning uses only no-echo `/dev/tty`. A separate host-only library accepts a future T3 secret-request file and calls the existing granted mutation path. The T3 wrapper and verified production host identity remain unimplemented.

---

## 1. System Architecture

Split the repository into a **portable Rust core** and **thin OS-specific shells** from Day 1. Never leak macOS APIs into the vault format, crypto, merge logic, or policy engine.

```text
┌──────────────────────────────────────────────────────────────────────┐
│                         macOS App Bundle (Swift)                     │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  ┌──────────┐  │
│  │ Menu Bar UI  │  │  CLI Client  │  │  stdio MCP   │  │ Post-V1  │  │
│  │ & Palette    │  │  (vault)     │  │ Agent Server │  │ Browser  │  │
│  │ Metadata     │  │ Provisioning │  │ (Secretless) │  │ Login    │  │
│  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘  └────┬─────┘  │
│         │                 └────────┬────────┴───────────────┘        │
│         │                    Mach XPC (XPCPeerRequirement)           │
│         ▼                          ▼                                 │
│  ┌────────────────────────────────────────────────────────────────┐  │
│  │                  Policy Broker (Swift / macOS)                 │  │
│  │  • Data Protection Keychain & Secure Enclave (ML-KEM + P-256)  │  │
│  │  • Touch ID / LAContext session & fresh-auth pairing prompts   │  │
│  │  • Idle / sleep / screen-lock lifecycle                        │  │
│  └───────────────────────────────┬────────────────────────────────┘  │
│                                  │ Static Lib (UniFFI / C ABI)       │
│  ┌───────────────────────────────▼────────────────────────────────┐  │
│  │                  vault-core (Portable Rust)                    │  │
│  │  • Algorithm-agile vault.bin envelope & PQ KEM combiner        │  │
│  │  • ChaCha20-Poly1305 AEAD & zeroize memory scrubbing           │  │
│  │  • Deterministic CBOR schema, version vectors & merge engine   │  │
│  │  • Project-scoped capability grants & secret-echo scrubber     │  │
│  │  • Hash-chained audit log                                      │  │
│  └───────────────────────────────┬────────────────────────────────┘  │
└──────────────────────────────────┼───────────────────────────────────┘
                                   ▼
                     vault.bin (Single Encrypted File)
                                   │
                                   ▼
               Syncthing over Tailscale (No global discovery/relays)
```

### Repository Layout
```text
local-vault/
├── core/                      # Rust workspace (vault-core)
│   ├── src/
│   │   ├── crypto/            # PQ combiner, ChaCha20-Poly1305, Ed25519, zeroize
│   │   ├── format/            # Fixed binary header + deterministic CBOR
│   │   ├── merge/             # Per-record version vectors, tombstones, conflicts
│   │   ├── policy/            # Project grants, MCP allowlists, secret scrubbing
│   │   └── audit/             # Hash-chained audit log
│   └── test-vectors/          # Published deterministic JSON/hex test vectors
├── macos/                     # Swift / Xcode project (Developer ID signed)
│   ├── VaultBroker/           # Menu bar app, XPC listener, CryptoKit SEP, Keychain
│   ├── VaultCLI/              # Thin CLI binary talking over XPC
│   └── VaultMCP/              # Thin stdio MCP server talking over XPC
└── docs/
    ├── FORMAT.md              # Binary & CBOR wire spec
    └── THREAT_MODEL.md        # Honest security boundaries
```

---

## 2. Non-Negotiable Security Invariants

The coding agent **must** enforce these rules across every milestone. Violating any of them is a build-blocking bug:

1. **No external crypto subprocesses:** Never shell out to `age` or `age-plugin-se` for daily unlock/save. All encryption/decryption runs in-process via `CryptoKit` + `vault-core`. (`age` v1.4 passphrase format is allowed *only* for `vault export` offline backups.)
2. **No localhost TCP ports:** Zero HTTP/TCP listeners.
   * CLI / MCP -> Broker: **Mach XPC** with `XPCPeerRequirement` (macOS 26) or `NSXPCListener.setConnectionCodeSigningRequirement` (Team ID + hardened runtime). Never use Unix domain sockets.
   * Coding Agent -> `VaultMCP`: **stdio** JSON-RPC.
   * Browser stdio transport is post-V1.
3. **No secrets in `argv`, pipes, or environment injection:** `vault set <project> <key>` reads exclusively through no-echo `/dev/tty` when stdin is a terminal. It refuses nonterminal input and secret-looking environment variables. `VaultProvisioning` is a separate host-only library for future T3 secret requests; it does not add a CLI file argument or agent interface. Its requested file is owner-only, bounded, read through a descriptor, and removed after the single granted mutation attempt. The T3 wrapper and production host authentication remain unimplemented.
4. **Strict project scoping:** Unlocking the owner metadata palette does not authorize agent search, provisioning, removal, or typed HTTP across projects. Metadata search requires its own exact project grant. Provisioning, removal, and typed HTTP require exact record grants, with HTTP additionally bound to its configured service. A search grant never authorizes a record operation or network call, and V1 exposes no general plaintext command or environment executor.
5. **Fresh-auth gate for pairing & export:** `vault device add` and `vault export` must ignore any active unlocked session, require a fresh hardware prompt (`touchIDAuthenticationAllowableReuseDuration = 0`), and display a 6-digit verification code in the broker GUI.
6. **Hardware key isolation:** Store Secure Enclave `dataRepresentation` handles exclusively in the **macOS Data Protection Keychain** (`kSecUseDataProtectionKeychain: true`, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, scoped `keychain-access-groups`). Requires a paid Apple Developer Program certificate + embedded provisioning profile.
7. **Memory hygiene:** Keep the 32-byte Vault DEK and plaintext record values inside Rust `vault-core` using `zeroize::Zeroizing`. Disable core dumps (`setrlimit(RLIMIT_CORE, 0)`). Never log secret values (`os_log` with `%{private}`).

---

## 3. Cryptography & Vault File Format (`vault.bin`)

### 3.1 Algorithm-Agile Envelope
Every save writes a single atomic file (`vault.bin.tmp` -> `fsync` -> atomic rename, retaining rolling `.bak.1`..`.bak.10` locally outside the sync folder).

**Outer Fixed Binary Header (unencrypted, authenticated as AEAD AAD and signed):**
* `magic`: 4 bytes (`"LVLT"`)
* `version`: `u16` (`1`)
* `vault_id`: 16-byte UUID
* `writer_device_id`: 16-byte UUID
* `stanza_count`: `u16`
* `stanzas[]`: Typed recipient wraps of the **same 32-byte Vault DEK**:
  * `Type 0x01 — MacSepPqHybrid`: `SecureEnclave.MLKEM768` + `SecureEnclave.P256` (Touch ID).
  * `Type 0x02 — WinTpmHelloPq` *(Phase 4)*: Windows TPM 2.0 CNG `NCrypt` (`MS_PLATFORM_CRYPTO_PROVIDER`) wrapping a device key + sealed `ML-KEM-768` key.
  * `Type 0x03 — PassphraseArgon2id`: Offline disaster recovery / export.
* `nonce`: 12 bytes (fresh CSPRNG per save)
* `ciphertext_len`: `u64`
* `ciphertext`: `ChaCha20-Poly1305(key=DEK, nonce, aad=header_bytes, plaintext=cbor_payload)`
* `writer_signature`: 64-byte `Ed25519` signature over `SHA-256("LVLT-SIG-v1" || header_bytes || ciphertext)`

**Verification Order (Mandatory before decryption):**
1. Parse fixed header (bound all lengths before allocation).
2. Look up `writer_device_id` in the local Data Protection Keychain's **trusted device allowlist**. Reject immediately if unknown or revoked.
3. Verify `writer_signature` over header + ciphertext. (Prevents anyone holding your public recipient from forging a poisoned vault.)
4. Unwrap the 32-byte DEK using the local device's matching stanza.
5. Decrypt `ciphertext` with `ChaCha20-Poly1305` using `header_bytes` as AAD.

### 3.2 Post-Quantum Hybrid Combiner (`MacSepPqHybrid`)
Do not invent an ad-hoc KDF. Use the standardized hybrid KEM combiner construction (NIST SP 800-227 / C2SP style):
```text
KEK = SHA3-256(ss_mlkem768 || ss_p256 || ct_mlkem768 || ct_p256 || pk_mlkem768 || pk_p256 || "LVLT-HYBRID-MLKEM768-P256-v1")
wrapped_dek = ChaCha20-Poly1305.seal(key=KEK, nonce=0x00..00, aad=stanza_header, plaintext=DEK)
```
* On macOS 26, instantiate **one** `LAContext`, call `evaluatePolicy(.deviceOwnerAuthentication, localizedReason:)` **once**, and pass that context to both `SecureEnclave.MLKEM768.PrivateKey` and `SecureEnclave.P256.KeyAgreement.PrivateKey` decapsulation so unlock is always **exactly one prompt**.
* Default access control: `any-biometry-or-passcode` (`.userPresence`) so fingerprint re-enrollment never causes self-lockout.

### 3.3 Inner Deterministic CBOR Payload (RFC 8949 §4.2)
```json
{
  "vault_id": "uuid",
  "records": [
    {
      "id": "uuid",
      "project": "acme",
      "name": "DATABASE_URL",
      "kind": "env",              // "env" | "api_key" | "login" | "note"
      "url": "https://...",       // optional, used for browser autofill
      "username": "",             // optional
      "value": "postgres://...",
      "notes": "",
      "deleted": false,           // tombstone flag (never hard-delete)
      "vclock": { "devA": 4 },    // per-record version vector
      "modified": 1765000000
    }
  ],
  "conflicts": [                  // preserved incompatible concurrent edits
    {
      "record_id": "uuid",
      "reason": "concurrent_edit | name_collision",
      "competing_record": { ... }
    }
  ]
}
```

---

## 4. Platform Abstraction (Mac First, Windows Ready)

Keep platform-specific code behind three small interfaces so Windows can be added in Phase 4 without touching `vault-core`:

| Interface | macOS 26 (Phases 1–3) | Windows 11 (Phase 4) |
| :--- | :--- | :--- |
| **`KeyProvider`** | `CryptoKit` `SecureEnclave.MLKEM768` + `P256` stored in Data Protection Keychain. Touch ID / login password via `LAContext`. | CNG `NCrypt` (`MS_PLATFORM_CRYPTO_PROVIDER` TPM 2.0) + sealed `ML-KEM-768`. Unlock via **Windows Hello** (`UserConsentVerifier`: biometrics if present, local TPM PIN on desktops without sensors, or optional "Sign-in unlocks vault" mode when BitLocker is active). |
| **`IpcTransport`** | Mach XPC (`XPCPeerRequirement` / `NSXPCListener.setConnectionCodeSigningRequirement`). | Named Pipes with strict per-user DACL + caller token/signature verification. |
| **`UiAndAutofill`** | V1: SwiftUI metadata-only menu app. Browser integration is post-V1. | V1: metadata-only tray design. Browser integration is post-V1. |

---

## 5. Implementation Milestones

### Milestone 0 — Hardware, Keychain & FFI Gate (1 Week)
**Goal:** Prove every risky OS boundary before writing product code.
- [ ] Configure paid Apple Developer ID + provisioning profile with `keychain-access-groups` and Hardened Runtime (no `get-task-allow`, no DYLD env entitlement).
- [ ] Verify `SecureEnclave.MLKEM768` + `SecureEnclave.P256` creation and persistence in Data Protection Keychain (`kSecUseDataProtectionKeychain: true`).
- [ ] **Prompt-count test:** Verify 1 `LAContext` unwraps both SEP keys with **exactly 1** Touch ID/passcode prompt.
- [ ] **Isolation test:** Verify an unsigned CLI binary gets `-25300` / `-34018` trying to read the Keychain item, and is rejected by the broker's XPC listener.
- [x] **FFI test:** Build `openpass-core` in Rust, expose seal/open through a C ABI, and pass fixture round trips from SwiftPM. This uses software callbacks only and does not satisfy the hardware checks above.

### Milestone 1 — Single-Mac Vault, CLI & Palette (3–4 Weeks)
- [ ] Implement `vault-core`: fixed binary header, PQ combiner + published test vectors, `ChaCha20-Poly1305`, `Ed25519` outer signing, deterministic CBOR, `zeroize` cleanup, and hash-chained audit log.
- [ ] Implement `VaultBroker` (macOS menu bar app):
  * Auto-start via `SMAppService.mainApp.register()`.
  * Lock on sleep, screen lock, 15-minute idle, or manual `vault lock`.
  * Local high-water-mark check in Keychain to detect file rollback.
  * Owner palette: show and filter project/name/URL metadata with no value access or copy action. Palette copying is post-V1.
- [ ] Implement `VaultCLI`: `init`, `unlock`, `lock`, protected `set` through no-echo `/dev/tty`, and `remove` (tombstone). Recovery `export` and `import` require separate fresh interactive authentication.
- [ ] Enforce **capability-scoped grants** through immutable approvals bound to capability, project, session, vault epoch, and TTL. Metadata search uses a separate project grant with a 300-second maximum. Provisioning and removal retain exact CLI record grants; typed HTTP resolves the trusted service registration and requires its exact service-bound record grant.

### Milestone 2 — Secretless Agent Execution (2–3 Weeks)
- [ ] **Post-V1:** Evaluate environment execution for human local development with explicit approval and full disclosure that child processes can read their environment. It is not an included V1 goal.
- [x] Implement a development **`VaultMCP` stdio server with zero TCP ports** and role-scoped agent XPC.
  * `initialize`, `tools/list` and `tools/call` expose `vault_search` for separately approved metadata discovery and `http_request` for typed service execution. Search output is limited to 32 project/name/kind records plus `truncated` and never includes a value, ID, URL, username, notes, or timestamp. The signed broker and release helper identities remain unimplemented.
- [x] Implement the portable typed HTTP core and expose it through C, Swift, XPC and MCP:
  * `AgentGateway::execute(records, service, method, path, headers, body, policy, now)` matches method and path against an immutable service specification. Callers cannot supply origins or unregistered headers.
  * Each service defines an exact HTTPS origin, typed path templates, per-route methods, allowlisted query keys, fixed nonsecret headers, and named placeholder bindings. Placeholder substitution follows route, header, endpoint, and exact-grant validation. Redirects are always disabled and every 3xx status is rejected.
  * The core enforces exact live record grants, bounded requests and responses, raw-byte secret scrubbing before UTF-8 conversion, sanitized public errors and structured audit events without request paths, queries, or headers.
  * One core-owned `SharedAudit` connects every service gateway and unknown-service rejection to the same chain. Trusted C and Swift hosts can configure a persistent sink before agent activity; XPC clients cannot select its path or read events.
  * The built-in **read-only GitHub API** template covers only issue and pull list, detail and comments GET routes beneath `/repos/{owner}/{repo}`. A ureq/rustls adapter handles production execution, but live-network interoperability and production TLS policy are not established. Fixture transport builds under `target/ffi-fixtures` and requires an explicit absolute archive path for Swift tests. See `AGENT_HTTP.md` and `FFI.md`.

### Post-V1 — Browser Autofill
- [ ] Reassess browser login only after the agent-only V1 boundary is complete.
- [ ] Design any future browser transport and selected-login flow without restoring an agent-accessible plaintext path.
- [ ] Sign the native helper inside the app bundle, register browser manifests and verify production extension identity and code-signing requirements.
- [ ] Complete the production security rules for autofill:
  * Require an explicit user gesture (click extension icon or hotkey) — **never** autofill silently on page load.
  * Enforce **exact HTTPS origin matching** (scheme + host + port) against the record's `url` field.
  * Block autofill into cross-origin `<iframe>` elements.
  * Never expose the full vault list to browser clients; any future candidate design must minimize metadata and keep password output outside agent interfaces.

### Milestone 4 — Multi-Device Sync (Tailscale + Syncthing) & Windows Prep (2 Weeks)
- [ ] **No `vault.lock` file.** Sync `vault.bin` directly via **Syncthing over Tailscale** (global discovery OFF, relays OFF, static Tailscale IPs).
- [ ] Implement `vault device add <pubkey-bundle>`:
  * Requires fresh Touch ID (`touchIDAuthenticationAllowableReuseDuration = 0`) + GUI 6-digit verification code confirmation.
  * Adds the new device's recipient stanza and `Ed25519` public key to the allowlist, re-wraps the DEK, and saves `vault.bin`.
- [ ] Implement `vault device remove <device-id>`:
  * Rotates the 32-byte Vault DEK, removes the device's stanza and `Ed25519` key from the allowlist, re-encrypts `vault.bin`, and calls Syncthing's local REST API (`DELETE /rest/config/devices/<id>`) to eject the peer.
- [ ] Implement `vault merge <conflict-file>` (and automatic detection of `*.sync-conflict-*` files):
  * Verify outer signature against allowlist, decrypt both files, and merge records using per-record `vclock` + `deleted` tombstones.
  * Incomparable `vclock`s or duplicate `(project, name)` with different UUIDs -> preserve both in `conflicts[]` and resolve via `vault resolve`.
- [ ] Document and stub the Phase 4 Windows `KeyProvider` (CNG TPM 2.0 + Windows Hello PIN).

---

## 6. Verification Checklist (Must Pass Before Real Secrets)

1. **Test vectors:** `vault-core` passes deterministic unit tests for PQ combiner, AEAD, outer signature verification, and CBOR canonicalization.
2. **Canary leak test:** Store a unique canary string, unlock, provision through TTY, invoke typed HTTP, and exercise every remaining public operation. Grep output, logs, history, metadata, and process surfaces for unintended record-value exposure. Copy and browser flows are post-V1 and absent from the V1 test surface.
3. **Negative security tests:**
   * Unsigned binary fails to read Data Protection Keychain and fails XPC connection.
   * Unlocking the palette exposes only metadata and creates no client grant. Piped provisioning is rejected before reading input, and no public interface returns a record value.
   * Forging `vault.bin` with a valid public recipient but an untrusted/missing signature is rejected before decryption.
   * `VaultMCP` strips the secret value if an upstream server echoes request headers back in the response body.
4. **Conflict & rollback tests:** Simulate offline edit-vs-delete (tombstone wins or flags conflict, never resurrects), same-name collision, and replayed older `vault.bin` (caught by Keychain high-water mark).
5. **Disaster recovery drill:** Wipe a test macOS user account, restore exclusively from `vault export`, and verify all records recover intact.