import Foundation
import Security

public struct SecureEnclavePublicIdentity: Equatable, Sendable {
    public let mlkemPublicKey: Data
    public let p256PublicKey: Data
    public let writerPublicKey: Data
}

struct SecureEnclavePrivateHandles: Equatable, Sendable {
    let mlkem: Data
    let p256: Data
}

enum SecureEnclaveProvisioningState: Equatable {
    case empty
    case complete
    case incomplete
}

enum SecureEnclaveKeyStoreError: Error, Equatable {
    case duplicate
    case malformed
    case rollbackCleanupFailure
    case security(OSStatus)
}

protocol SecureEnclaveSecurityBackend: Sendable {
    func add(_ attributes: [String: Any]) -> OSStatus
    func copy(_ query: [String: Any]) -> (status: OSStatus, value: Any?)
    func delete(_ query: [String: Any]) -> OSStatus
}

struct SystemSecureEnclaveSecurityBackend: SecureEnclaveSecurityBackend {
    func add(_ attributes: [String: Any]) -> OSStatus {
        SecItemAdd(attributes as CFDictionary, nil)
    }

    func copy(_ query: [String: Any]) -> (status: OSStatus, value: Any?) {
        var value: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &value)
        return (status, value)
    }

    func delete(_ query: [String: Any]) -> OSStatus {
        SecItemDelete(query as CFDictionary)
    }
}

protocol SecureEnclaveKeyStoring: Sendable {
    func publicIdentity(
        vaultID: UUID,
        deviceID: UUID,
        recipientID: UUID
    ) throws -> SecureEnclavePublicIdentity?
    func privateHandles(
        vaultID: UUID,
        deviceID: UUID,
        recipientID: UUID
    ) throws -> SecureEnclavePrivateHandles?
    func signingSeed(
        vaultID: UUID,
        deviceID: UUID,
        recipientID: UUID
    ) throws -> Data?
    func provisioningState(
        vaultID: UUID,
        deviceID: UUID,
        recipientID: UUID
    ) throws -> SecureEnclaveProvisioningState
    func addProvisionedIdentity(
        _ identity: SecureEnclavePublicIdentity,
        handles: SecureEnclavePrivateHandles,
        signingSeed: Data,
        vaultID: UUID,
        deviceID: UUID,
        recipientID: UUID
    ) throws
}

final class SecureEnclaveKeyStore: SecureEnclaveKeyStoring, @unchecked Sendable {
    private static let publicService = "com.openpass.secure-enclave.v1.identity.public"
    private static let handlesService = "com.openpass.secure-enclave.v1.identity.handles"
    private static let seedService = "com.openpass.secure-enclave.v1.writer-signing-seed"
    private static let publicByteCount = 1184 + 65 + 32

    private let accessGroup: String
    private let backend: any SecureEnclaveSecurityBackend
    private let lock = NSLock()

    init(accessGroup: String) {
        self.accessGroup = accessGroup
        self.backend = SystemSecureEnclaveSecurityBackend()
    }

    init(accessGroup: String, backend: any SecureEnclaveSecurityBackend) {
        self.accessGroup = accessGroup
        self.backend = backend
    }

    func publicIdentity(
        vaultID: UUID,
        deviceID: UUID,
        recipientID: UUID
    ) throws -> SecureEnclavePublicIdentity? {
        try serialized {
            let data = try copy(
                service: Self.publicService,
                account: account(vaultID: vaultID, deviceID: deviceID, recipientID: recipientID)
            )
            guard let data else { return nil }
            guard data.count == Self.publicByteCount else { throw SecureEnclaveKeyStoreError.malformed }
            let mlkemEnd = 1184
            let p256End = mlkemEnd + 65
            return SecureEnclavePublicIdentity(
                mlkemPublicKey: data.subdata(in: 0..<mlkemEnd),
                p256PublicKey: data.subdata(in: mlkemEnd..<p256End),
                writerPublicKey: data.subdata(in: p256End..<data.count)
            )
        }
    }

    func privateHandles(
        vaultID: UUID,
        deviceID: UUID,
        recipientID: UUID
    ) throws -> SecureEnclavePrivateHandles? {
        try serialized {
            let data = try copy(
                service: Self.handlesService,
                account: account(vaultID: vaultID, deviceID: deviceID, recipientID: recipientID)
            )
            guard let data else { return nil }
            return try decodeHandles(data)
        }
    }

    func signingSeed(
        vaultID: UUID,
        deviceID: UUID,
        recipientID: UUID
    ) throws -> Data? {
        try serialized {
            let data = try copy(
                service: Self.seedService,
                account: account(vaultID: vaultID, deviceID: deviceID, recipientID: recipientID)
            )
            guard let data else { return nil }
            guard data.count == 32 else { throw SecureEnclaveKeyStoreError.malformed }
            return data
        }
    }

    func provisioningState(
        vaultID: UUID,
        deviceID: UUID,
        recipientID: UUID
    ) throws -> SecureEnclaveProvisioningState {
        try serialized {
            try provisioningStateUnlocked(
                vaultID: vaultID,
                deviceID: deviceID,
                recipientID: recipientID
            )
        }
    }

    func addProvisionedIdentity(
        _ identity: SecureEnclavePublicIdentity,
        handles: SecureEnclavePrivateHandles,
        signingSeed: Data,
        vaultID: UUID,
        deviceID: UUID,
        recipientID: UUID
    ) throws {
        try serialized {
            guard identity.mlkemPublicKey.count == 1184,
                  identity.p256PublicKey.count == 65,
                  identity.writerPublicKey.count == 32,
                  !handles.mlkem.isEmpty,
                  handles.mlkem.count <= 4096,
                  !handles.p256.isEmpty,
                  handles.p256.count <= 4096,
                  signingSeed.count == 32
            else { throw SecureEnclaveKeyStoreError.malformed }
            let account = account(vaultID: vaultID, deviceID: deviceID, recipientID: recipientID)
            guard try provisioningStateUnlocked(
                vaultID: vaultID,
                deviceID: deviceID,
                recipientID: recipientID
            ) == .empty else { throw SecureEnclaveKeyStoreError.duplicate }
            let publicData = identity.mlkemPublicKey + identity.p256PublicKey + identity.writerPublicKey
            var inserted: [(service: String, account: String)] = []
            do {
                try add(
                    service: Self.handlesService,
                    account: account,
                    data: encodeHandles(handles)
                )
                inserted.append((Self.handlesService, account))
                try add(service: Self.seedService, account: account, data: signingSeed)
                inserted.append((Self.seedService, account))
                try add(service: Self.publicService, account: account, data: publicData)
                inserted.append((Self.publicService, account))
            } catch {
                var cleanupFailed = false
                for item in inserted.reversed() {
                    let status = backend.delete(base(service: item.service, account: item.account))
                    if status != errSecSuccess, status != errSecItemNotFound {
                        cleanupFailed = true
                    }
                }
                if cleanupFailed { throw SecureEnclaveKeyStoreError.rollbackCleanupFailure }
                throw error
            }
        }
    }

    private func provisioningStateUnlocked(
        vaultID: UUID,
        deviceID: UUID,
        recipientID: UUID
    ) throws -> SecureEnclaveProvisioningState {
        let account = account(vaultID: vaultID, deviceID: deviceID, recipientID: recipientID)
        let services = [Self.publicService, Self.handlesService, Self.seedService]
        var present = 0
        for service in services {
            if try copy(service: service, account: account) != nil {
                present += 1
            }
        }
        switch present {
        case 0: return .empty
        case services.count: return .complete
        default: return .incomplete
        }
    }

    private func copy(service: String, account: String) throws -> Data? {
        var query = base(service: service, account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        let result = backend.copy(query)
        switch result.status {
        case errSecSuccess:
            guard let data = result.value as? Data else { throw SecureEnclaveKeyStoreError.malformed }
            return data
        case errSecItemNotFound:
            return nil
        default:
            throw SecureEnclaveKeyStoreError.security(result.status)
        }
    }

    private func add(service: String, account: String, data: Data) throws {
        var attributes = base(service: service, account: account)
        attributes[kSecValueData as String] = data
        switch backend.add(attributes) {
        case errSecSuccess:
            return
        case errSecDuplicateItem:
            throw SecureEnclaveKeyStoreError.duplicate
        case let status:
            throw SecureEnclaveKeyStoreError.security(status)
        }
    }

    private func base(service: String, account: String) -> [String: Any] {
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

    private func account(vaultID: UUID, deviceID: UUID, recipientID: UUID) -> String {
        "\(vaultID.uuidString)/\(deviceID.uuidString)/\(recipientID.uuidString)"
    }

    private func encodeHandles(_ handles: SecureEnclavePrivateHandles) -> Data {
        var data = Data([0, 1])
        data.appendBigEndian(UInt32(handles.mlkem.count))
        data.append(handles.mlkem)
        data.appendBigEndian(UInt32(handles.p256.count))
        data.append(handles.p256)
        return data
    }

    private func decodeHandles(_ data: Data) throws -> SecureEnclavePrivateHandles {
        guard data.count >= 10, data.prefix(2) == Data([0, 1]) else {
            throw SecureEnclaveKeyStoreError.malformed
        }
        let mlkemLength = try length(data, at: 2)
        let mlkemStart = 6
        let mlkemEnd = mlkemStart + mlkemLength
        guard mlkemLength > 0, mlkemEnd + 4 <= data.count else {
            throw SecureEnclaveKeyStoreError.malformed
        }
        let p256Length = try length(data, at: mlkemEnd)
        let p256Start = mlkemEnd + 4
        let p256End = p256Start + p256Length
        guard p256Length > 0, p256End == data.count else {
            throw SecureEnclaveKeyStoreError.malformed
        }
        return SecureEnclavePrivateHandles(
            mlkem: data.subdata(in: mlkemStart..<mlkemEnd),
            p256: data.subdata(in: p256Start..<p256End)
        )
    }

    private func length(_ data: Data, at offset: Int) throws -> Int {
        guard offset + 4 <= data.count else { throw SecureEnclaveKeyStoreError.malformed }
        let value = data.subdata(in: offset..<(offset + 4)).reduce(UInt32.zero) {
            ($0 << 8) | UInt32($1)
        }
        guard value <= 4096 else { throw SecureEnclaveKeyStoreError.malformed }
        return Int(value)
    }

    private func serialized<Result>(_ body: () throws -> Result) throws -> Result {
        lock.lock()
        defer { lock.unlock() }
        return try body()
    }
}

private extension Data {
    mutating func appendBigEndian(_ value: UInt32) {
        append(UInt8((value >> 24) & 0xff))
        append(UInt8((value >> 16) & 0xff))
        append(UInt8((value >> 8) & 0xff))
        append(UInt8(value & 0xff))
    }
}
