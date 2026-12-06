import Foundation
import Security

public protocol VaultRevisionStore {
    func preflight(vaultID: UUID, writerDeviceID: UUID, to revision: UInt64) throws
    func commit(vaultID: UUID, writerDeviceID: UUID, to revision: UInt64) throws
    func preflight(
        vaultID: UUID,
        remoteWriterDeviceID: UUID,
        remoteRevision: UInt64,
        mergedRevision: UInt64
    ) throws
    func commit(
        vaultID: UUID,
        remoteWriterDeviceID: UUID,
        remoteRevision: UInt64,
        mergedRevision: UInt64
    ) throws
}

public enum KeychainStoreError: Error, Equatable {
    case malformedPublicKey
    case malformedRevision
    case revisionRegression(stored: UInt64, requested: UInt64)
    case invalidMergeRevision(remote: UInt64, merged: UInt64)
    case writerLimitExceeded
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
    static let writerRevisionService = "com.openpass.writer-revision"
    static let writerIndexService = "com.openpass.writer-revision-index"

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
    private static let writerLimit = 16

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

    public func preflight(vaultID: UUID, writerDeviceID: UUID, to revision: UInt64) throws {
        lock.lock()
        defer { lock.unlock() }
        _ = try validateLocal(vaultID: vaultID, revision: revision)
    }

    public func commit(vaultID: UUID, writerDeviceID: UUID, to revision: UInt64) throws {
        lock.lock()
        defer { lock.unlock() }
        let stored = try validateLocal(vaultID: vaultID, revision: revision)
        try advance(
            service: KeychainQuery.revisionService,
            account: vaultID.uuidString,
            storedRevision: stored,
            to: revision,
            writeZero: false
        )
    }

    public func preflight(
        vaultID: UUID,
        remoteWriterDeviceID: UUID,
        remoteRevision: UInt64,
        mergedRevision: UInt64
    ) throws {
        lock.lock()
        defer { lock.unlock() }
        _ = try validateMerge(
            vaultID: vaultID,
            remoteWriterDeviceID: remoteWriterDeviceID,
            remoteRevision: remoteRevision,
            mergedRevision: mergedRevision
        )
    }

    public func commit(
        vaultID: UUID,
        remoteWriterDeviceID: UUID,
        remoteRevision: UInt64,
        mergedRevision: UInt64
    ) throws {
        lock.lock()
        defer { lock.unlock() }
        let (local, remote, writerIDs) = try validateMerge(
            vaultID: vaultID,
            remoteWriterDeviceID: remoteWriterDeviceID,
            remoteRevision: remoteRevision,
            mergedRevision: mergedRevision
        )
        if !writerIDs.contains(remoteWriterDeviceID) {
            try storeWriterIDs(writerIDs + [remoteWriterDeviceID], vaultID: vaultID)
        }
        try advance(
            service: KeychainQuery.writerRevisionService,
            account: writerAccount(vaultID: vaultID, writerDeviceID: remoteWriterDeviceID),
            storedRevision: remote,
            to: remoteRevision,
            writeZero: true
        )
        try advance(
            service: KeychainQuery.revisionService,
            account: vaultID.uuidString,
            storedRevision: local,
            to: mergedRevision,
            writeZero: false
        )
    }

    public func removeRevision(vaultID: UUID, writerDeviceID: UUID) throws {
        lock.lock()
        defer { lock.unlock() }
        let writerIDs = try storedWriterIDs(vaultID: vaultID)
        if writerIDs.contains(writerDeviceID) {
            try storeWriterIDs(writerIDs.filter { $0 != writerDeviceID }, vaultID: vaultID)
        }
        try check(
            backend.delete(
                query(
                    service: KeychainQuery.writerRevisionService,
                    account: writerAccount(vaultID: vaultID, writerDeviceID: writerDeviceID),
                    copying: false
                )
            )
        )
    }

    private func validateLocal(vaultID: UUID, revision: UInt64) throws -> UInt64? {
        let storedRevision = try storedRevision(
            service: KeychainQuery.revisionService,
            account: vaultID.uuidString
        )
        let baseRevision = storedRevision ?? 0
        guard revision >= baseRevision else {
            throw KeychainStoreError.revisionRegression(
                stored: baseRevision,
                requested: revision
            )
        }
        return storedRevision
    }

    private func validateMerge(
        vaultID: UUID,
        remoteWriterDeviceID: UUID,
        remoteRevision: UInt64,
        mergedRevision: UInt64
    ) throws -> (local: UInt64?, remote: UInt64?, writerIDs: [UUID]) {
        guard mergedRevision > remoteRevision else {
            throw KeychainStoreError.invalidMergeRevision(
                remote: remoteRevision,
                merged: mergedRevision
            )
        }
        let local = try storedRevision(
            service: KeychainQuery.revisionService,
            account: vaultID.uuidString
        )
        let remote = try storedRevision(
            service: KeychainQuery.writerRevisionService,
            account: writerAccount(vaultID: vaultID, writerDeviceID: remoteWriterDeviceID)
        )
        let writerIDs = try storedWriterIDs(vaultID: vaultID)
        let remoteFloor = remote ?? 0
        guard remoteRevision >= remoteFloor else {
            throw KeychainStoreError.revisionRegression(
                stored: remoteFloor,
                requested: remoteRevision
            )
        }
        guard mergedRevision > max(remoteRevision, local ?? 0) else {
            throw KeychainStoreError.invalidMergeRevision(
                remote: remoteRevision,
                merged: mergedRevision
            )
        }
        let knownWriter = remote != nil || writerIDs.contains(remoteWriterDeviceID)
        guard knownWriter || writerIDs.count < Self.writerLimit else {
            throw KeychainStoreError.writerLimitExceeded
        }
        return (local, remote, writerIDs)
    }

    private func storedRevision(service: String, account: String) throws -> UInt64? {
        let result = backend.copy(query(service: service, account: account, copying: true))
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

    private func storedWriterIDs(vaultID: UUID) throws -> [UUID] {
        let account = vaultID.uuidString
        let result = backend.copy(
            query(
                service: KeychainQuery.writerIndexService,
                account: account,
                copying: true
            )
        )
        switch result.status {
        case errSecSuccess:
            guard let data = result.value as? Data,
                  data.count % 16 == 0,
                  data.count / 16 <= Self.writerLimit
            else { throw KeychainStoreError.malformedRevision }
            let ids = stride(from: 0, to: data.count, by: 16).compactMap { offset in
                let bytes = data.subdata(in: offset..<(offset + 16))
                return bytes.withUnsafeBytes { rawBytes -> UUID? in
                    guard let pointer = rawBytes.bindMemory(to: UInt8.self).baseAddress else {
                        return nil
                    }
                    return UUID(uuid: (
                        pointer[0], pointer[1], pointer[2], pointer[3],
                        pointer[4], pointer[5], pointer[6], pointer[7],
                        pointer[8], pointer[9], pointer[10], pointer[11],
                        pointer[12], pointer[13], pointer[14], pointer[15]
                    ))
                }
            }
            guard ids.count == data.count / 16, Set(ids).count == ids.count else {
                throw KeychainStoreError.malformedRevision
            }
            return ids
        case errSecItemNotFound:
            return []
        default:
            throw KeychainStoreError.security(result.status)
        }
    }

    private func storeWriterIDs(_ writerIDs: [UUID], vaultID: UUID) throws {
        guard writerIDs.count <= Self.writerLimit, Set(writerIDs).count == writerIDs.count else {
            throw KeychainStoreError.writerLimitExceeded
        }
        let value = writerIDs.reduce(into: Data()) { data, id in
            withUnsafeBytes(of: id.uuid) { data.append(contentsOf: $0) }
        }
        let stored = backend.copy(
            query(
                service: KeychainQuery.writerIndexService,
                account: vaultID.uuidString,
                copying: true
            )
        )
        switch stored.status {
        case errSecSuccess:
            try check(
                backend.update(
                    query(
                        service: KeychainQuery.writerIndexService,
                        account: vaultID.uuidString,
                        copying: false
                    ),
                    attributes: [kSecValueData as String: value]
                )
            )
        case errSecItemNotFound:
            var attributes = query(
                service: KeychainQuery.writerIndexService,
                account: vaultID.uuidString,
                copying: false
            )
            attributes[kSecValueData as String] = value
            try check(backend.add(attributes))
        default:
            throw KeychainStoreError.security(stored.status)
        }
    }

    private func advance(
        service: String,
        account: String,
        storedRevision: UInt64?,
        to revision: UInt64,
        writeZero: Bool
    ) throws {
        let shouldWrite = storedRevision.map { revision > $0 } ?? (writeZero || revision > 0)
        guard shouldWrite else { return }
        let value = withUnsafeBytes(of: revision.bigEndian) { Data($0) }
        if storedRevision == nil {
            var attributes = query(service: service, account: account, copying: false)
            attributes[kSecValueData as String] = value
            try check(backend.add(attributes))
        } else {
            let attributes = [kSecValueData as String: value]
            try check(
                backend.update(
                    query(service: service, account: account, copying: false),
                    attributes: attributes
                )
            )
        }
    }

    private func writerAccount(vaultID: UUID, writerDeviceID: UUID) -> String {
        "\(vaultID.uuidString)/\(writerDeviceID.uuidString)"
    }

    private func query(service: String, account: String, copying: Bool) -> [String: Any] {
        if copying {
            return KeychainQuery.copy(
                service: service,
                account: account,
                accessGroup: accessGroup
            )
        }
        return KeychainQuery.base(
            service: service,
            account: account,
            accessGroup: accessGroup
        )
    }

    private func check(_ status: OSStatus) throws {
        guard status == errSecSuccess else {
            throw KeychainStoreError.security(status)
        }
    }
}
