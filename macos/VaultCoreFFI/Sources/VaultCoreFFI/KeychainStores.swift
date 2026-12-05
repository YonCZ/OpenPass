import Foundation
import Security

public protocol VaultRevisionStore {
    func validateAndAdvance(vaultID: UUID, to revision: UInt64) throws
    func validateAndAdvance(vaultID: UUID, remoteRevision: UInt64, mergedRevision: UInt64) throws
}

public enum KeychainStoreError: Error, Equatable {
    case malformedPublicKey
    case malformedRevision
    case revisionRegression(stored: UInt64, requested: UInt64)
    case invalidMergeRevision(remote: UInt64, merged: UInt64)
    case security(OSStatus)
}

protocol SecurityBackend: Sendable {
    func add(_ attributes: [String: Any]) -> OSStatus
    func copy(_ query: [String: Any]) -> (status: OSStatus, value: Any?)
    func update(_ query: [String: Any], attributes: [String: Any]) -> OSStatus
    func delete(_ query: [String: Any]) -> OSStatus
}

struct SystemSecurityBackend: SecurityBackend {
    func add(_ attributes: [String: Any]) -> OSStatus {
        SecItemAdd(attributes as CFDictionary, nil)
    }

    func copy(_ query: [String: Any]) -> (status: OSStatus, value: Any?) {
        var value: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &value)
        return (status, value)
    }

    func update(_ query: [String: Any], attributes: [String: Any]) -> OSStatus {
        SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
    }

    func delete(_ query: [String: Any]) -> OSStatus {
        SecItemDelete(query as CFDictionary)
    }
}

private enum KeychainQuery {
    static let writerService = "com.openpass.writer-trust"
    static let revisionService = "com.openpass.vault-revision"

    static func base(service: String, account: String, accessGroup: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessGroup as String: accessGroup,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: false,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
    }

    static func copy(service: String, account: String, accessGroup: String) -> [String: Any] {
        var query = base(service: service, account: account, accessGroup: accessGroup)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        return query
    }
}

public final class KeychainWriterTrustStore: WriterTrustStore, Sendable {
    private let vaultID: UUID
    private let accessGroup: String
    private let backend: any SecurityBackend
    private let lock = NSLock()

    public init(vaultID: UUID, accessGroup: String) {
        self.vaultID = vaultID
        self.accessGroup = accessGroup
        self.backend = SystemSecurityBackend()
    }

    init(vaultID: UUID, accessGroup: String, backend: any SecurityBackend) {
        self.vaultID = vaultID
        self.accessGroup = accessGroup
        self.backend = backend
    }

    public func publicKey(for writerDeviceID: UUID) throws -> Data? {
        lock.lock()
        defer { lock.unlock() }
        let result = backend.copy(copyQuery(for: writerDeviceID))
        switch result.status {
        case errSecSuccess:
            guard let publicKey = result.value as? Data, publicKey.count == 32 else {
                throw KeychainStoreError.malformedPublicKey
            }
            return publicKey
        case errSecItemNotFound:
            return nil
        default:
            throw KeychainStoreError.security(result.status)
        }
    }

    public func addPublicKey(_ publicKey: Data, for writerDeviceID: UUID) throws {
        try validate(publicKey)
        lock.lock()
        defer { lock.unlock() }
        var attributes = query(for: writerDeviceID)
        attributes[kSecValueData as String] = publicKey
        try check(backend.add(attributes))
    }

    public func replacePublicKey(_ publicKey: Data, for writerDeviceID: UUID) throws {
        try validate(publicKey)
        lock.lock()
        defer { lock.unlock() }
        let attributes = [kSecValueData as String: publicKey]
        try check(backend.update(query(for: writerDeviceID), attributes: attributes))
    }

    public func revokePublicKey(for writerDeviceID: UUID) throws {
        lock.lock()
        defer { lock.unlock() }
        try check(backend.delete(query(for: writerDeviceID)))
    }

    private func query(for writerDeviceID: UUID) -> [String: Any] {
        KeychainQuery.base(
            service: KeychainQuery.writerService,
            account: "\(vaultID.uuidString)/\(writerDeviceID.uuidString)",
            accessGroup: accessGroup
        )
    }

    private func copyQuery(for writerDeviceID: UUID) -> [String: Any] {
        KeychainQuery.copy(
            service: KeychainQuery.writerService,
            account: "\(vaultID.uuidString)/\(writerDeviceID.uuidString)",
            accessGroup: accessGroup
        )
    }

    private func validate(_ publicKey: Data) throws {
        guard publicKey.count == 32 else {
            throw KeychainStoreError.malformedPublicKey
        }
    }

    private func check(_ status: OSStatus) throws {
        guard status == errSecSuccess else {
            throw KeychainStoreError.security(status)
        }
    }
}

public final class KeychainVaultRevisionStore: VaultRevisionStore, Sendable {
    private let accessGroup: String
    private let backend: any SecurityBackend
    private let lock = NSLock()

    public init(accessGroup: String) {
        self.accessGroup = accessGroup
        self.backend = SystemSecurityBackend()
    }

    init(accessGroup: String, backend: any SecurityBackend) {
        self.accessGroup = accessGroup
        self.backend = backend
    }

    public func validateAndAdvance(vaultID: UUID, to revision: UInt64) throws {
        lock.lock()
        defer { lock.unlock() }
        let storedRevision = try storedRevision(for: vaultID)
        let baseRevision = storedRevision ?? 0
        guard revision >= baseRevision else {
            throw KeychainStoreError.revisionRegression(
                stored: baseRevision,
                requested: revision
            )
        }
        try advance(vaultID: vaultID, storedRevision: storedRevision, to: revision)
    }

    public func validateAndAdvance(
        vaultID: UUID,
        remoteRevision: UInt64,
        mergedRevision: UInt64
    ) throws {
        lock.lock()
        defer { lock.unlock() }
        guard mergedRevision > remoteRevision else {
            throw KeychainStoreError.invalidMergeRevision(
                remote: remoteRevision,
                merged: mergedRevision
            )
        }
        let storedRevision = try storedRevision(for: vaultID)
        let baseRevision = storedRevision ?? 0
        guard remoteRevision >= baseRevision else {
            throw KeychainStoreError.revisionRegression(
                stored: baseRevision,
                requested: remoteRevision
            )
        }
        guard mergedRevision > max(remoteRevision, baseRevision) else {
            throw KeychainStoreError.invalidMergeRevision(
                remote: remoteRevision,
                merged: mergedRevision
            )
        }
        try advance(vaultID: vaultID, storedRevision: storedRevision, to: mergedRevision)
    }

    private func storedRevision(for vaultID: UUID) throws -> UInt64? {
        let result = backend.copy(query(for: vaultID, copying: true))
        switch result.status {
        case errSecSuccess:
            guard let data = result.value as? Data, data.count == 8 else {
                throw KeychainStoreError.malformedRevision
            }
            return data.reduce(UInt64.zero) { ($0 << 8) | UInt64($1) }
        case errSecItemNotFound:
            return nil
        default:
            throw KeychainStoreError.security(result.status)
        }
    }

    private func advance(vaultID: UUID, storedRevision: UInt64?, to revision: UInt64) throws {
        guard revision > (storedRevision ?? 0) else { return }
        let value = withUnsafeBytes(of: revision.bigEndian) { Data($0) }
        if storedRevision == nil {
            var attributes = query(for: vaultID, copying: false)
            attributes[kSecValueData as String] = value
            try check(backend.add(attributes))
        } else {
            let attributes = [kSecValueData as String: value]
            try check(backend.update(query(for: vaultID, copying: false), attributes: attributes))
        }
    }

    private func query(for vaultID: UUID, copying: Bool) -> [String: Any] {
        if copying {
            return KeychainQuery.copy(
                service: KeychainQuery.revisionService,
                account: vaultID.uuidString,
                accessGroup: accessGroup
            )
        }
        return KeychainQuery.base(
            service: KeychainQuery.revisionService,
            account: vaultID.uuidString,
            accessGroup: accessGroup
        )
    }

    private func check(_ status: OSStatus) throws {
        guard status == errSecSuccess else {
            throw KeychainStoreError.security(status)
        }
    }
}
