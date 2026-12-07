import Foundation
import Security

public protocol WorkspaceProfileDataStoring: Sendable {
    func loadProfile(account: String) throws -> Data?
    func saveProfile(account: String, value: Data) throws
    func deleteProfile(account: String) throws
    func profileAccounts() throws -> [String]
}

public enum WorkspaceProfileStoreError: Error, Equatable {
    case malformedProfile
    case profileLimitExceeded
    case security(OSStatus)
}

public final class KeychainWorkspaceProfileStore: WorkspaceProfileDataStoring, @unchecked Sendable {
    public static let maximumProfiles = 128
    public static let maximumValueBytes = 256 * 1_024
    private static let profileService = "com.openpass.workspace-profile"
    private static let indexService = "com.openpass.workspace-profile-index"

    private let vaultID: UUID
    private let accessGroup: String
    private let backend: any SecurityBackend
    private let lock = NSLock()

    public init(vaultID: UUID, accessGroup: String) {
        self.vaultID = vaultID
        self.accessGroup = accessGroup
        backend = SystemSecurityBackend()
    }

    init(vaultID: UUID, accessGroup: String, backend: any SecurityBackend) {
        self.vaultID = vaultID
        self.accessGroup = accessGroup
        self.backend = backend
    }

    public func loadProfile(account: String) throws -> Data? {
        try checkAccount(account)
        lock.lock()
        defer { lock.unlock() }
        let result = backend.copy(query(service: Self.profileService, account: scoped(account), copying: true))
        switch result.status {
        case errSecSuccess:
            guard let value = result.value as? Data,
                  !value.isEmpty,
                  value.count <= Self.maximumValueBytes
            else { throw WorkspaceProfileStoreError.malformedProfile }
            return value
        case errSecItemNotFound:
            return nil
        default:
            throw WorkspaceProfileStoreError.security(result.status)
        }
    }

    public func saveProfile(account: String, value: Data) throws {
        try checkAccount(account)
        guard !value.isEmpty, value.count <= Self.maximumValueBytes else {
            throw WorkspaceProfileStoreError.malformedProfile
        }
        lock.lock()
        defer { lock.unlock() }
        var accounts = try storedAccounts()
        let existing = backend.copy(query(service: Self.profileService, account: scoped(account), copying: true))
        var inserted = false
        switch existing.status {
        case errSecSuccess:
            guard accounts.contains(account),
                  let data = existing.value as? Data,
                  !data.isEmpty,
                  data.count <= Self.maximumValueBytes
            else {
                throw WorkspaceProfileStoreError.malformedProfile
            }
            try check(backend.update(
                query(service: Self.profileService, account: scoped(account), copying: false),
                attributes: [kSecValueData as String: value]
            ))
        case errSecItemNotFound:
            if !accounts.contains(account) {
                guard accounts.count < Self.maximumProfiles else {
                    throw WorkspaceProfileStoreError.profileLimitExceeded
                }
                accounts.append(account)
            }
            var attributes = query(service: Self.profileService, account: scoped(account), copying: false)
            attributes[kSecValueData as String] = value
            try check(backend.add(attributes))
            inserted = true
        default:
            throw WorkspaceProfileStoreError.security(existing.status)
        }
        do {
            try storeAccounts(accounts.sorted())
        } catch {
            if inserted {
                _ = backend.delete(query(
                    service: Self.profileService,
                    account: scoped(account),
                    copying: false
                ))
            }
            throw error
        }
    }

    public func deleteProfile(account: String) throws {
        try checkAccount(account)
        lock.lock()
        defer { lock.unlock() }
        let accounts = try storedAccounts()
        let status = backend.delete(query(service: Self.profileService, account: scoped(account), copying: false))
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw WorkspaceProfileStoreError.security(status)
        }
        try storeAccounts(accounts.filter { $0 != account })
    }

    public func profileAccounts() throws -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return try storedAccounts()
    }

    private func storedAccounts() throws -> [String] {
        let result = backend.copy(query(service: Self.indexService, account: vaultID.uuidString, copying: true))
        switch result.status {
        case errSecSuccess:
            guard let data = result.value as? Data else { throw WorkspaceProfileStoreError.malformedProfile }
            return try decodeAccounts(data)
        case errSecItemNotFound:
            return []
        default:
            throw WorkspaceProfileStoreError.security(result.status)
        }
    }

    private func storeAccounts(_ accounts: [String]) throws {
        guard accounts.count <= Self.maximumProfiles,
              Set(accounts).count == accounts.count,
              accounts.allSatisfy({ isValidAccount($0) })
        else { throw WorkspaceProfileStoreError.malformedProfile }
        var data = Data([1, UInt8(accounts.count)])
        for account in accounts.sorted() {
            let bytes = Data(account.utf8)
            guard bytes.count <= Int(UInt16.max) else { throw WorkspaceProfileStoreError.malformedProfile }
            data.append(contentsOf: [UInt8(bytes.count >> 8), UInt8(bytes.count & 0xff)])
            data.append(bytes)
        }
        let existing = backend.copy(query(service: Self.indexService, account: vaultID.uuidString, copying: true))
        switch existing.status {
        case errSecSuccess:
            try check(backend.update(
                query(service: Self.indexService, account: vaultID.uuidString, copying: false),
                attributes: [kSecValueData as String: data]
            ))
        case errSecItemNotFound:
            var attributes = query(service: Self.indexService, account: vaultID.uuidString, copying: false)
            attributes[kSecValueData as String] = data
            try check(backend.add(attributes))
        default:
            throw WorkspaceProfileStoreError.security(existing.status)
        }
    }

    private func decodeAccounts(_ data: Data) throws -> [String] {
        guard data.count >= 2, data[0] == 1 else { throw WorkspaceProfileStoreError.malformedProfile }
        let count = Int(data[1])
        guard count <= Self.maximumProfiles else { throw WorkspaceProfileStoreError.malformedProfile }
        var offset = 2
        var accounts: [String] = []
        for _ in 0..<count {
            guard offset <= data.count - 2 else { throw WorkspaceProfileStoreError.malformedProfile }
            let length = Int(data[offset]) << 8 | Int(data[offset + 1])
            offset += 2
            guard length == 64, offset <= data.count - length else {
                throw WorkspaceProfileStoreError.malformedProfile
            }
            guard let account = String(data: data.subdata(in: offset..<(offset + length)), encoding: .utf8),
                  isValidAccount(account)
            else { throw WorkspaceProfileStoreError.malformedProfile }
            accounts.append(account)
            offset += length
        }
        guard offset == data.count,
              accounts == accounts.sorted(),
              Set(accounts).count == accounts.count
        else { throw WorkspaceProfileStoreError.malformedProfile }
        return accounts
    }

    private func scoped(_ account: String) -> String {
        "\(vaultID.uuidString)/\(account)"
    }

    private func checkAccount(_ account: String) throws {
        guard isValidAccount(account) else { throw WorkspaceProfileStoreError.malformedProfile }
    }

    private func isValidAccount(_ account: String) -> Bool {
        account.utf8.count == 64 && account.utf8.allSatisfy {
            (0x30...0x39).contains($0) || (0x61...0x66).contains($0)
        }
    }

    private func query(service: String, account: String, copying: Bool) -> [String: Any] {
        if copying {
            return KeychainQuery.copy(service: service, account: account, accessGroup: accessGroup)
        }
        return KeychainQuery.base(service: service, account: account, accessGroup: accessGroup)
    }

    private func check(_ status: OSStatus) throws {
        guard status == errSecSuccess else { throw WorkspaceProfileStoreError.security(status) }
    }
}
