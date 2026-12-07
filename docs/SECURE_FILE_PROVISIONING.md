# Secure file provisioning provenance

`VaultProvisioning` is a host-only Swift library for a future trusted T3 wrapper. It accepts a path returned by a secret request and supports three operations. `provision` validates and reads the file, calls `VaultRemote.set` once, and removes the source. `saveAndUse` also invokes one approved agent request after the mutation and cleanup finish. `useOnce` reads the same protected file but injects its value without calling `set` or storing a record. Failures use `SecureFileProvisionError` with fixed cases and no source text, path, or underlying error description.

The package does not implement T3 communication. It has no executable, XPC listener, MCP tool, metadata query, plaintext getter, or command-line file argument. Only `VaultBrokerCore` links the product so the trusted host can bind an approved operation. `VaultCLI` and `VaultMCP` do not link it. The ordinary CLI remains a no-echo terminal path and continues to refuse piped input, secret-looking environment variables, and value-bearing arguments.

## Save and use

A future wrapper obtains the file through its protected request, then calls `saveAndUse(path:project:key:request:)` with the immutable `VaultAgentRequest` that reported the missing binding. The adapter validates the request and performs the existing provision operation once. `VaultRemote.set` retains the exact project/key grant flow and API-key kind. Cleanup must succeed before the adapter calls `remote.agent(request)`. The XPC client applies its normal one-use operation approval and retries only that approval exchange. The adapter adds no second agent call, grant, transport, or retry.

A `.full` result contains the saved mutation, upstream HTTP status, and sanitized response body. A `.partial` result contains the saved mutation and the fixed wire failure. A denial, transport error, invalid response, audit error, or other agent failure after a successful save produces `.partial`. The adapter never deletes or rolls back the saved record. Provisioning and cleanup failures return an error without calling the agent.

The remote service receives the approved request headers and body. The agent receives only the requested response data after credential scrubbing. Neither flow returns the secret plaintext to the agent, puts it in an error string, or includes it in a debug description.

## Use once without persistence

`VitalAgentInjected` is an in-process host protocol, not an XPC or MCP protocol. A bound implementation contains the immutable request, approval UUID, and connection session for one exact operation plan. `useOnce(path:project:key:injected:)` calls `prepareUseOnce` before reading the file. Preparation recomputes the plan, consumes the matching approval from `OperationGrantStore`, and verifies the project and record against that approval. A wrong role, session, epoch, plan, operation, approval, or binding returns a fixed failure without source ingestion, vault mutation, or transport. Lock or reload after preparation prevents execution.

After preparation, the adapter reads and validates the file as UTF-8. `injectedUseOnce` passes the mutable host buffer only to the scoped broker wrapper. Rust receives a borrowed pointer from `VaultCore.agentInjectedUseOnce`, validates the plan digest and registered secret binding, copies the bytes into `Zeroizing`, and destroys that copy on return. An unscoped authorization callback denies direct calls that did not pass through this broker path. The gateway authorizes the exact bound project and record even though it does not read that record from `VaultRecords`. It keeps stored endpoint verification when a service has an endpoint record. Two headers sharing one key use one authorization and one transport. The gateway appends the fixed ephemeral audit event before authorizing the secret or calling the transport, so every audit failure stops the operation before a wire call. Replays cannot consume another approval.

The scoped wrapper and the provisioner both reset and truncate the mutable staging buffer. `useOnce` returns only HTTP status and sanitized response data on success. It calls no `set`, creates no record, and commits no vault envelope. No secret-bearing field exists in `VaultAgentRequest`, XPC, stdio, MCP, or `VaultAgentRequestPlan`.

After `cleanupFailed`, the trusted host must arrange owner removal of any remaining file without printing its path or bytes. A failed `unlink` or parent-directory `fsync` returns that error even when the vault mutation or ephemeral transport finished. Cleanup failure overrides every earlier result and does not claim the source is absent. Save-and-use never starts its agent call after this failure.

The missing production work is the T3 request wrapper, host UUID and signature verification, signed host identity checks, and host admission that restricts these calls to that wrapper. The T3 wrapper must choose `saveAndUse` or `useOnce` from the missing-credential result through its protected request flow. The model does not see or supply that choice value. Until this integration and the signed host exist, the module is not a production T3 integration and tests must use nonsecret fixtures only.

## Missing-credential result

After normal agent approval and record lookup, a missing registered record returns only this metadata in `structuredContent`:

```json
{
  "project": "acme",
  "recordName": "GITHUB_TOKEN",
  "kind": "apiKey",
  "missing": true,
  "nextActions": ["saveAndUse", "useOnce"]
}
```

`VaultMissingSecret` carries the same fixed values through secure coding. The next actions are constants; the agent cannot select or invoke either mode through MCP. There is no `value`, secret choice, file path, approval UUID, origin, or response body in this result. Unauthorized lookups and unknown aliases remain fixed denials instead of missing-credential results.

## File checks

The adapter performs real POSIX calls on the supplied path and descriptor:

1. `lstat` must find a regular file, not a symbolic link, directory, FIFO, socket, device, or other file type.
2. `st_uid` must equal `getuid()`, and `st_nlink` must be one.
3. The permission bits must be exactly `0400` or `0600`. Setuid, setgid, sticky, owner-execute, group, and other permission bits are rejected.
4. `st_size` must be between zero and `VaultWireLimits.secretBytes`, currently 4 MiB.
5. The file opens with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`. `fstat` must describe the same device and inode as `lstat` and pass the same type, owner, link, mode, and size checks.
6. A single bounded `NSMutableData` allocation receives bytes through the descriptor. Reads never use `cat`, a shell, an environment variable, `argv`, a child process, or a file-content string. One extra-byte read and a final `fstat` reject growth or replacement; a short read fails rather than expanding the allocation.
7. The bytes must decode as UTF-8 before the one `VaultRemote.set` call. This matches the existing mutation request's 4 MiB and UTF-8 checks.

Extended attributes do not replace these checks. macOS `stat` metadata establishes the regular-file, owner, mode, link-count, and size requirements without `getxattr`. A same-user attacker can still race another path or retain another copy, so the wrapper must use the exact path returned by its trusted secret request.

## Cleanup and returned data

Cleanup runs in `defer` after every operation result, including invalid scope, rejected source, invalid UTF-8, remote denial, malformed reply, success, and caught read errors. It calls `unlink` exactly once. `ENOENT` counts as already absent. After an actual unlink, it opens the parent directory, verifies the directory descriptor with `fstat`, and calls `fsync`. Parent components may include normal macOS path aliases such as `/tmp`; the secret file itself still requires `lstat` and `O_NOFOLLOW`. Close errors do not change an already determined result.

Successful replies require a valid mutation status and return only a copied UUID and revision. Invalid or non-success replies map to fixed errors. `cleanupFailed` overrides every earlier result because a silent leftover file would violate the one-shot contract. The adapter writes nothing to stdout, stderr, logs, `.env` files, grants, or agent responses, and it has no plaintext read method. `VaultRemote` likewise has no plaintext record getter.

## Memory and file lifecycle limits

The adapter calls `NSMutableData.resetBytes` over the full staging allocation and then sets its length to zero on success and error. Swift and Foundation may create copies for UTF-8 validation, `Data` bridging, XPC encoding, and the existing CLI grant retry. Rust's `zeroize` does not control those copies. The code cannot promise complete erasure of compiler temporaries, autoreleased objects, memory snapshots, swap, crash reports, debuggers, or copies retained by a remote implementation.

`unlink` and directory synchronization do not securely erase flash storage or remove snapshots, clones, backups, or copies made before provisioning. File size and permission checks cannot repair an untrusted producer. The trusted secret request must create the file without exposing its bytes and return only an owner-only regular file. A future first-class `secretRef` integration should pass an opaque reference into protected handling instead of staging bytes in a file. This adapter is the bounded file fallback, not that integration.

## Verification

The separate `VaultProvisioningTests` target uses self-owned nonsecret fixture files. It covers `0400` and `0600`, unsafe modes, ownership mismatch, missing paths, symbolic and hard links, directories, FIFOs, oversized data, invalid UTF-8, invalid scope, remote denial and failure statuses, malformed replies, exactly one `set`, cleanup on every outcome, deletion failure, fixed results, and the absence of `.env` artifacts. Save-and-use tests check one store and one agent invocation, partial persistence after agent failure, and no agent call after provisioning or cleanup failure. Use-once tests check preparation before ingestion, zero `set` calls, one injection, cleanup override, and fixed results. The real POSIX cleanup test also exercises parent-directory synchronization. No test contacts T3 or uses a temporary credential.
