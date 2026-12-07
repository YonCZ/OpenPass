import CVaultCore
import Foundation
import Testing
@testable import VaultCoreFFI

private func encryptedStoreFixture(_ marker: UInt8) -> Data {
    Data([0x4c, 0x56, 0x4c, 0x54, 0, 1, marker, 0xa5, 0x5a, 0x81, 0x18])
}

private func storeDirectory() throws -> URL {
    let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("openpass-file-store-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    return root
}

private func posixMode(_ url: URL) throws -> Int {
    let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
    return try #require(attributes[.posixPermissions] as? NSNumber).intValue
}

@Test
func fileStoreRoundTripUsesOwnerOnlyFilesAndExternalBackups() throws {
    let root = try storeDirectory()
    defer { try? FileManager.default.removeItem(at: root) }
    let sync = root.appendingPathComponent("sync", isDirectory: true)
    let backups = root.appendingPathComponent("backups", isDirectory: true)
    let store = try VaultFileStore(syncDirectory: sync, backupDirectory: backups)
    let first = encryptedStoreFixture(1)
    let second = encryptedStoreFixture(2)

    #expect(try store.load() == nil)
    try store.save(first)
    #expect(try store.load() == first)
    try store.save(second)
    #expect(try store.load() == second)
    #expect(try Data(contentsOf: try #require(store.backupURL(index: 1))) == first)
    #expect(store.backupURL(index: 0) == nil)
    #expect(store.backupURL(index: VaultFileStore.backupCount + 1) == nil)
    #expect(!FileManager.default.fileExists(atPath: sync.appendingPathComponent("vault.bin.bak.1").path))
    #expect(!FileManager.default.fileExists(atPath: sync.appendingPathComponent("vault.bin.tmp").path))
    #expect(try posixMode(store.vaultURL) & 0o777 == 0o600)
    #expect(try posixMode(try #require(store.backupURL(index: 1))) & 0o777 == 0o600)
    #expect(try posixMode(sync) & 0o777 == 0o700)
    #expect(try posixMode(backups) & 0o777 == 0o700)
}

@Test
func fileStoreRejectsInvalidLayoutWithoutReturningBytes() throws {
    let root = try storeDirectory()
    defer { try? FileManager.default.removeItem(at: root) }
    let sync = root.appendingPathComponent("sync", isDirectory: true)
    let nested = sync.appendingPathComponent("backups", isDirectory: true)
    let store = try VaultFileStore(syncDirectory: sync, backupDirectory: nested)
    #expect(throws: VaultCoreError.operation(
        code: OP_STATUS_INVALID_STORAGE_CONFIG,
        message: "invalid storage configuration"
    )) {
        _ = try store.load()
    }
    #expect(throws: VaultCoreError.operation(code: OP_STATUS_INVALID_ARGUMENT, message: "invalid argument")) {
        try store.save(Data())
    }
}

@Test
func failedFileStoreSaveLeavesPreviousEncryptedEnvelopeCurrent() throws {
    let root = try storeDirectory()
    defer { try? FileManager.default.removeItem(at: root) }
    let sync = root.appendingPathComponent("sync", isDirectory: true)
    let backups = root.appendingPathComponent("backups", isDirectory: true)
    let store = try VaultFileStore(syncDirectory: sync, backupDirectory: backups)
    let current = encryptedStoreFixture(7)
    try store.save(current)
    try FileManager.default.createDirectory(
        at: try #require(store.backupURL(index: 1)),
        withIntermediateDirectories: false
    )
    #expect(throws: VaultCoreError.operation(
        code: OP_STATUS_INVALID_STORAGE_CONFIG,
        message: "invalid storage configuration"
    )) {
        try store.save(encryptedStoreFixture(8))
    }
    #expect(try store.load() == current)
    #expect(!FileManager.default.fileExists(atPath: sync.appendingPathComponent("vault.bin.tmp").path))
}
