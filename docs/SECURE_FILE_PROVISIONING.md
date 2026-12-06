# Secure file provisioning provenance

`VaultProvisioning` is a host-only Swift library for a future trusted T3 wrapper. It accepts a path returned by a secret request, validates and reads that file, calls `VaultRemote.set` once, and removes the source path. It returns `SecureFileMutation` with a UUID and revision on success. Failures use `SecureFileProvisionError` with fixed cases and no source text, path, or underlying error description.

The package does not implement T3 communication. It has no executable, XPC listener, MCP tool, metadata query, plaintext getter, or command-line file argument. `VaultCLI`, `VaultMCP`, and `OpenPass` do not link this product. The ordinary CLI remains a no-echo terminal path and continues to refuse piped input, secret-looking environment variables, and value-bearing arguments.

## Wrapper flow

The following pseudocode describes host work, not a repository API or a complete T3 integration:

```text
path = request_secret(delivery: "file")
adapter = SecureFileProvisioner(remote: existingCLIVaultRemote)
result = adapter.provision(
    path: path,
    project: hostSelectedProject,
    key: hostSelectedRecord
)
return result
```

Only the trusted host composition root may call the adapter. It selects the project and record names as operation inputs, not through a discovery query. `VaultRemote.set` retains the existing exact project/key grant flow and API-key kind. The adapter creates no additional grant, performs no post-write elevation, and never calls an agent operation.

After `cleanupFailed`, the trusted host must arrange owner removal of any remaining file without printing its path or bytes. A failed `unlink` or parent-directory `fsync` returns that error even when the vault mutation succeeded. That result means cleanup did not complete; it does not claim the source is absent. A production wrapper must expose this state to its owner without printing the path or file bytes.

The missing production work is the T3 request wrapper, host UUID and signature verification, signed host identity checks, and host admission that restricts this call to that wrapper. Until those exist, this module is not a production T3 integration and tests must use nonsecret fixtures only.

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

The separate `VaultProvisioningTests` target uses self-owned nonsecret fixture files. It covers `0400` and `0600`, unsafe modes, ownership mismatch, missing paths, symbolic and hard links, directories, FIFOs, oversized data, invalid UTF-8, invalid scope, remote denial and failure statuses, malformed replies, exactly one `set`, cleanup on every outcome, deletion failure, fixed results, and the absence of `.env` artifacts. The real POSIX cleanup test also exercises parent-directory synchronization. No test contacts T3 or uses a temporary credential.
