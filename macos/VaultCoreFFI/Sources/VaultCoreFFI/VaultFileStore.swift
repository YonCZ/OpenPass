import CVaultCore
import Foundation

public final class VaultFileStore {
    public static var backupCount: Int {
        op_vault_storage_backup_count()
    }

    public let syncDirectory: URL
    public let backupDirectory: URL
    public let vaultURL: URL

    public init(syncDirectory: URL, backupDirectory: URL) throws {
        guard syncDirectory.isFileURL, backupDirectory.isFileURL else {
            throw VaultCoreError.operation(code: OP_STATUS_INVALID_ARGUMENT, message: "invalid argument")
        }
        let syncPath = syncDirectory.path
        let backupPath = backupDirectory.path
        guard !syncPath.isEmpty, !backupPath.isEmpty else {
            throw VaultCoreError.operation(code: OP_STATUS_INVALID_ARGUMENT, message: "invalid argument")
        }
        guard syncPath.utf8.count <= Int(OP_VAULT_STORAGE_PATH_MAX_BYTES),
              backupPath.utf8.count <= Int(OP_VAULT_STORAGE_PATH_MAX_BYTES)
        else {
            throw VaultCoreError.operation(code: OP_STATUS_LIMIT_EXCEEDED, message: "limit exceeded")
        }
        self.syncDirectory = syncDirectory
        self.backupDirectory = backupDirectory
        vaultURL = syncDirectory.appendingPathComponent("vault.bin", isDirectory: false)
    }

    public func backupURL(index: Int) -> URL? {
        guard (1...Self.backupCount).contains(index) else { return nil }
        return backupDirectory.appendingPathComponent("vault.bin.bak.\(index)", isDirectory: false)
    }

    public func save(_ envelope: Data) throws {
        guard !envelope.isEmpty else {
            throw VaultCoreError.operation(code: OP_STATUS_INVALID_ARGUMENT, message: "invalid argument")
        }
        try withStoragePath(syncDirectory) { syncPointer, syncLength in
            try withStoragePath(backupDirectory) { backupPointer, backupLength in
                try envelope.withUnsafeBytes { bytes in
                    try VaultCore.check(
                        op_vault_storage_save(
                            syncPointer,
                            syncLength,
                            backupPointer,
                            backupLength,
                            bytes.bindMemory(to: UInt8.self).baseAddress,
                            bytes.count
                        )
                    )
                }
            }
        }
    }

    public func load() throws -> Data? {
        var output = OpBuffer(data: nil, length: 0)
        defer { op_buffer_free(&output) }
        try withStoragePath(syncDirectory) { syncPointer, syncLength in
            try withStoragePath(backupDirectory) { backupPointer, backupLength in
                try VaultCore.check(
                    op_vault_storage_load_maybe(
                        syncPointer,
                        syncLength,
                        backupPointer,
                        backupLength,
                        &output
                    )
                )
            }
        }
        guard let pointer = output.data else { return nil }
        return Data(bytes: pointer, count: output.length)
    }
}

private func withStoragePath<Result>(
    _ url: URL,
    _ body: (UnsafePointer<UInt8>?, Int) throws -> Result
) rethrows -> Result {
    try Array(url.path.utf8).withUnsafeBytes { bytes in
        try body(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
    }
}
