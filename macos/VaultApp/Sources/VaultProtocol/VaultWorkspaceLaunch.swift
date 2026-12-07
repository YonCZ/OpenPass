import Darwin
import Foundation

public enum VaultWorkspaceLaunchError: Error {
    case invalidDirectory
    case unavailable
}

public enum VaultWorkspaceLaunch {
    public static func captureCurrentDirectory() throws -> VaultWorkspaceLaunchAttestation {
        let descriptor = Darwin.open(".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        guard descriptor >= 0 else { throw VaultWorkspaceLaunchError.unavailable }
        defer { _ = Darwin.close(descriptor) }
        var launch = stat()
        guard fstat(descriptor, &launch) == 0,
              validMetadata(launch),
              launch.st_dev != 0,
              launch.st_ino != 0
        else { throw VaultWorkspaceLaunchError.invalidDirectory }
        guard let resolved = realpath(".", nil) else { throw VaultWorkspaceLaunchError.unavailable }
        defer { Darwin.free(resolved) }
        let path = String(cString: resolved)
        guard path.utf8.count <= VaultWorkspaceLimits.pathUTF8Bytes,
              path != "/",
              path.hasPrefix("/")
        else { throw VaultWorkspaceLaunchError.invalidDirectory }
        var linked = stat()
        guard lstat(path, &linked) == 0,
              (linked.st_mode & S_IFMT) == S_IFDIR,
              (linked.st_mode & S_IFLNK) == 0,
              linked.st_dev == launch.st_dev,
              linked.st_ino == launch.st_ino
        else { throw VaultWorkspaceLaunchError.invalidDirectory }
        let attestation = VaultWorkspaceLaunchAttestation(
            canonicalPath: path,
            device: UInt64(launch.st_dev),
            inode: UInt64(launch.st_ino)
        )
        guard attestation.validationFailure() == nil,
              isCurrent(attestation)
        else { throw VaultWorkspaceLaunchError.invalidDirectory }
        return attestation
    }

    public static func isCurrent(_ attestation: VaultWorkspaceLaunchAttestation) -> Bool {
        guard attestation.validationFailure() == nil else { return false }
        let descriptor = attestation.canonicalPath.withCString {
            Darwin.open($0, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        }
        guard descriptor >= 0 else { return false }
        defer { _ = Darwin.close(descriptor) }
        var current = stat()
        guard fstat(descriptor, &current) == 0,
              validMetadata(current),
              UInt64(current.st_dev) == attestation.device,
              UInt64(current.st_ino) == attestation.inode
        else { return false }
        var linked = stat()
        return lstat(attestation.canonicalPath, &linked) == 0 &&
            (linked.st_mode & S_IFMT) == S_IFDIR &&
            (linked.st_mode & S_IFLNK) == 0 &&
            linked.st_dev == current.st_dev && linked.st_ino == current.st_ino
    }

    private static func validMetadata(_ value: stat) -> Bool {
        let owner = getuid()
        return owner != 0 &&
            (value.st_mode & S_IFMT) == S_IFDIR &&
            value.st_uid == owner &&
            (value.st_mode & S_IWGRP) == 0 &&
            (value.st_mode & S_IWOTH) == 0
    }
}
