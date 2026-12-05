import Dispatch
import Foundation
import Security
import Testing
@testable import VaultCoreFFI

enum FakeOperation: Hashable, Sendable {
    case add
    case copy
    case update
    case delete
}

struct FakeCall {
    let operation: FakeOperation
    let query: [String: Any]
    let updateAttributes: [String: Any]?
}

final class FakeSecurityBackend: SecurityBackend, @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [String: Data] = [:]
    private var recordedCalls: [FakeCall] = []
    private var forcedStatuses: [FakeOperation: [OSStatus]] = [:]

    var calls: [FakeCall] {
        withLock { recordedCalls }
    }

    func seed(_ value: Data, service: String, account: String, accessGroup: String) {
        withLock {
            storage[key(service: service, account: account, accessGroup: accessGroup)] = value
        }
    }

    func value(service: String, account: String, accessGroup: String) -> Data? {
        withLock {
            storage[key(service: service, account: account, accessGroup: accessGroup)]
        }
    }

    func failNext(_ operation: FakeOperation, with status: OSStatus) {
        withLock {
            forcedStatuses[operation, default: []].append(status)
        }
    }

    func add(_ attributes: [String: Any]) -> OSStatus {
        withLock {
            recordedCalls.append(FakeCall(operation: .add, query: attributes, updateAttributes: nil))
            if let status = forcedStatus(for: .add) { return status }
            let key = key(for: attributes)
            guard storage[key] == nil else { return errSecDuplicateItem }
            guard let value = attributes[kSecValueData as String] as? Data else { return errSecParam }
            storage[key] = value
            return errSecSuccess
        }
    }

    func copy(_ query: [String: Any]) -> (status: OSStatus, value: Any?) {
        withLock {
            recordedCalls.append(FakeCall(operation: .copy, query: query, updateAttributes: nil))
            if let status = forcedStatus(for: .copy) { return (status, nil) }
            let key = key(for: query)
            guard let value = storage[key] else { return (errSecItemNotFound, nil) }
            return (errSecSuccess, value)
        }
    }

    func update(_ query: [String: Any], attributes: [String: Any]) -> OSStatus {
        withLock {
            recordedCalls.append(
                FakeCall(operation: .update, query: query, updateAttributes: attributes)
            )
            if let status = forcedStatus(for: .update) { return status }
            let key = key(for: query)
            guard storage[key] != nil else { return errSecItemNotFound }
            guard let value = attributes[kSecValueData as String] as? Data else { return errSecParam }
            storage[key] = value
            return errSecSuccess
        }
    }

    func delete(_ query: [String: Any]) -> OSStatus {
        withLock {
            recordedCalls.append(FakeCall(operation: .delete, query: query, updateAttributes: nil))
            if let status = forcedStatus(for: .delete) { return status }
            let key = key(for: query)
            guard storage.removeValue(forKey: key) != nil else { return errSecItemNotFound }
            return errSecSuccess
        }
    }

    private func forcedStatus(for operation: FakeOperation) -> OSStatus? {
        guard var statuses = forcedStatuses[operation], !statuses.isEmpty else { return nil }
        let status = statuses.removeFirst()
        forcedStatuses[operation] = statuses
        return status
    }

    private func key(for query: [String: Any]) -> String {
        key(
            service: query[kSecAttrService as String] as? String ?? "",
            account: query[kSecAttrAccount as String] as? String ?? "",
            accessGroup: query[kSecAttrAccessGroup as String] as? String ?? ""
        )
    }

    private func key(service: String, account: String, accessGroup: String) -> String {
        "\(service)\u{0}\(account)\u{0}\(accessGroup)"
    }

    private func withLock<Result>(_ body: () -> Result) -> Result {
        lock.lock()
        defer { lock.unlock() }
        return body()
    }
}

private final class ConcurrentErrors: @unchecked Sendable {
    private let lock = NSLock()
    private var errors: [any Error] = []

    var count: Int {
        lock.lock()
        defer { lock.unlock() }
        return errors.count
    }

    func append(_ error: any Error) {
        lock.lock()
        errors.append(error)
        lock.unlock()
    }
}

private let testVaultID = UUID(uuidString: "11111111-2222-3333-4444-555555555555")!
private let otherVaultID = UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")!
private let testWriterID = UUID(uuidString: "66666666-7777-8888-9999-000000000000")!
private let testAccessGroup = "ABCDE12345.com.openpass.tests"
private let writerService = "com.openpass.writer-trust"
private let revisionService = "com.openpass.vault-revision"
private let writerAccount = "\(testVaultID.uuidString)/\(testWriterID.uuidString)"

private func expectQuery(
    _ query: [String: Any],
    service: String,
    account: String,
    copying: Bool
) {
    #expect(query[kSecClass as String] as? String == kSecClassGenericPassword as String)
    #expect(query[kSecAttrService as String] as? String == service)
    #expect(query[kSecAttrAccount as String] as? String == account)
    #expect(query[kSecAttrAccessGroup as String] as? String == testAccessGroup)
    #expect(query[kSecUseDataProtectionKeychain as String] as? Bool == true)
    #expect(query[kSecAttrSynchronizable as String] as? Bool == false)
    #expect(
        query[kSecAttrAccessible as String] as? String
            == kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String
    )
    if copying {
        #expect(query[kSecReturnData as String] as? Bool == true)
        #expect(query[kSecMatchLimit as String] as? String == kSecMatchLimitOne as String)
    } else {
        #expect(query[kSecReturnData as String] == nil)
        #expect(query[kSecMatchLimit as String] == nil)
    }
}

private func expectCalls(
    _ calls: [FakeCall],
    operations: [FakeOperation],
    service: String,
    account: String
) {
    #expect(calls.map(\.operation) == operations)
    #expect(calls.count == operations.count)
    for call in calls {
        expectQuery(call.query, service: service, account: account, copying: call.operation == .copy)
    }
}

@Test
func writerTrustStoreAddsQueriesReplacesAndRevokes() throws {
    let backend = FakeSecurityBackend()
    let store = KeychainWriterTrustStore(
        vaultID: testVaultID,
        accessGroup: testAccessGroup,
        backend: backend
    )
    let firstKey = Data(0..<32)
    let replacementKey = Data(repeating: 0xA5, count: 32)

    try store.addPublicKey(firstKey, for: testWriterID)
    #expect(try store.publicKey(for: testWriterID) == firstKey)
    try store.replacePublicKey(replacementKey, for: testWriterID)
    #expect(try store.publicKey(for: testWriterID) == replacementKey)
    try store.revokePublicKey(for: testWriterID)
    #expect(try store.publicKey(for: testWriterID) == nil)

    let calls = backend.calls
    expectCalls(
        calls,
        operations: [.add, .copy, .update, .copy, .delete, .copy],
        service: writerService,
        account: writerAccount
    )
    #expect(calls[0].query[kSecValueData as String] as? Data == firstKey)
    #expect(calls[2].updateAttributes?.count == 1)
    #expect(calls[2].updateAttributes?[kSecValueData as String] as? Data == replacementKey)
    #expect(backend.value(service: writerService, account: writerAccount, accessGroup: testAccessGroup) == nil)
}

@Test
func writerTrustStoreReturnsNilOnlyForMissingLookup() throws {
    let backend = FakeSecurityBackend()
    let store = KeychainWriterTrustStore(
        vaultID: testVaultID,
        accessGroup: testAccessGroup,
        backend: backend
    )
    let publicKey = Data(repeating: 7, count: 32)

    #expect(try store.publicKey(for: testWriterID) == nil)
    #expect(throws: KeychainStoreError.security(errSecItemNotFound)) {
        try store.replacePublicKey(publicKey, for: testWriterID)
    }
    #expect(throws: KeychainStoreError.security(errSecItemNotFound)) {
        try store.revokePublicKey(for: testWriterID)
    }
    try store.addPublicKey(publicKey, for: testWriterID)
    #expect(throws: KeychainStoreError.security(errSecDuplicateItem)) {
        try store.addPublicKey(publicKey, for: testWriterID)
    }

    backend.failNext(.copy, with: errSecAuthFailed)
    #expect(throws: KeychainStoreError.security(errSecAuthFailed)) {
        try store.publicKey(for: testWriterID)
    }

    let calls = backend.calls
    expectCalls(
        calls,
        operations: [.copy, .update, .delete, .add, .add, .copy],
        service: writerService,
        account: writerAccount
    )
}

@Test
func writerTrustStorePropagatesMutationFailures() throws {
    let backend = FakeSecurityBackend()
    let store = KeychainWriterTrustStore(
        vaultID: testVaultID,
        accessGroup: testAccessGroup,
        backend: backend
    )
    let publicKey = Data(repeating: 9, count: 32)

    backend.failNext(.add, with: errSecParam)
    #expect(throws: KeychainStoreError.security(errSecParam)) {
        try store.addPublicKey(publicKey, for: testWriterID)
    }
    backend.seed(publicKey, service: writerService, account: writerAccount, accessGroup: testAccessGroup)
    backend.failNext(.update, with: errSecInteractionNotAllowed)
    #expect(throws: KeychainStoreError.security(errSecInteractionNotAllowed)) {
        try store.replacePublicKey(publicKey, for: testWriterID)
    }
    backend.failNext(.delete, with: errSecNotAvailable)
    #expect(throws: KeychainStoreError.security(errSecNotAvailable)) {
        try store.revokePublicKey(for: testWriterID)
    }

    expectCalls(
        backend.calls,
        operations: [.add, .update, .delete],
        service: writerService,
        account: writerAccount
    )
}

@Test
func writerTrustStoreRejectsMalformedKeys() throws {
    let backend = FakeSecurityBackend()
    let store = KeychainWriterTrustStore(
        vaultID: testVaultID,
        accessGroup: testAccessGroup,
        backend: backend
    )

    for length in [0, 31, 33] {
        #expect(throws: KeychainStoreError.malformedPublicKey) {
            try store.addPublicKey(Data(repeating: 1, count: length), for: testWriterID)
        }
        #expect(throws: KeychainStoreError.malformedPublicKey) {
            try store.replacePublicKey(Data(repeating: 1, count: length), for: testWriterID)
        }
    }
    #expect(backend.calls.isEmpty)

    backend.seed(
        Data(repeating: 2, count: 31),
        service: writerService,
        account: writerAccount,
        accessGroup: testAccessGroup
    )
    #expect(throws: KeychainStoreError.malformedPublicKey) {
        try store.publicKey(for: testWriterID)
    }
    expectCalls(backend.calls, operations: [.copy], service: writerService, account: writerAccount)
}

@Test
func revisionStoreTreatsMissingAsZeroAndAdvancesMonotonically() throws {
    let backend = FakeSecurityBackend()
    let store = KeychainVaultRevisionStore(accessGroup: testAccessGroup, backend: backend)
    let account = testVaultID.uuidString

    try store.validateAndAdvance(vaultID: testVaultID, to: 0)
    #expect(backend.value(service: revisionService, account: account, accessGroup: testAccessGroup) == nil)
    try store.validateAndAdvance(vaultID: testVaultID, to: 0x0102030405)
    #expect(
        backend.value(service: revisionService, account: account, accessGroup: testAccessGroup)
            == Data([0, 0, 0, 1, 2, 3, 4, 5])
    )
    try store.validateAndAdvance(vaultID: testVaultID, to: UInt64.max)
    #expect(
        backend.value(service: revisionService, account: account, accessGroup: testAccessGroup)
            == Data(repeating: 0xFF, count: 8)
    )

    let calls = backend.calls
    expectCalls(
        calls,
        operations: [.copy, .copy, .add, .copy, .update],
        service: revisionService,
        account: account
    )
    #expect(calls[2].query[kSecValueData as String] as? Data == Data([0, 0, 0, 1, 2, 3, 4, 5]))
    #expect(calls[4].updateAttributes?.count == 1)
    #expect(
        calls[4].updateAttributes?[kSecValueData as String] as? Data
            == Data(repeating: 0xFF, count: 8)
    )
}

@Test
func revisionStoreEqualRevisionDoesNotRewrite() throws {
    let backend = FakeSecurityBackend()
    let store = KeychainVaultRevisionStore(accessGroup: testAccessGroup, backend: backend)
    let value = withUnsafeBytes(of: UInt64(42).bigEndian) { Data($0) }
    backend.seed(
        value,
        service: revisionService,
        account: testVaultID.uuidString,
        accessGroup: testAccessGroup
    )

    try store.validateAndAdvance(vaultID: testVaultID, to: 42)

    expectCalls(
        backend.calls,
        operations: [.copy],
        service: revisionService,
        account: testVaultID.uuidString
    )
    #expect(
        backend.value(
            service: revisionService,
            account: testVaultID.uuidString,
            accessGroup: testAccessGroup
        ) == value
    )
}

@Test
func revisionStoreRejectsRegressionWithoutWriting() throws {
    let backend = FakeSecurityBackend()
    let store = KeychainVaultRevisionStore(accessGroup: testAccessGroup, backend: backend)
    let value = withUnsafeBytes(of: UInt64(42).bigEndian) { Data($0) }
    backend.seed(
        value,
        service: revisionService,
        account: testVaultID.uuidString,
        accessGroup: testAccessGroup
    )

    #expect(throws: KeychainStoreError.revisionRegression(stored: 42, requested: 41)) {
        try store.validateAndAdvance(vaultID: testVaultID, to: 41)
    }
    expectCalls(
        backend.calls,
        operations: [.copy],
        service: revisionService,
        account: testVaultID.uuidString
    )
    #expect(
        backend.value(
            service: revisionService,
            account: testVaultID.uuidString,
            accessGroup: testAccessGroup
        ) == value
    )
}

@Test
func revisionStoreRejectsMalformedValuesAndUnexpectedStatuses() throws {
    let backend = FakeSecurityBackend()
    let store = KeychainVaultRevisionStore(accessGroup: testAccessGroup, backend: backend)
    let account = testVaultID.uuidString

    backend.seed(
        Data(repeating: 0, count: 7),
        service: revisionService,
        account: account,
        accessGroup: testAccessGroup
    )
    #expect(throws: KeychainStoreError.malformedRevision) {
        try store.validateAndAdvance(vaultID: testVaultID, to: 1)
    }
    #expect(
        backend.value(service: revisionService, account: account, accessGroup: testAccessGroup)
            == Data(repeating: 0, count: 7)
    )

    backend.failNext(.copy, with: errSecAuthFailed)
    #expect(throws: KeychainStoreError.security(errSecAuthFailed)) {
        try store.validateAndAdvance(vaultID: testVaultID, to: 1)
    }
    expectCalls(
        backend.calls,
        operations: [.copy, .copy],
        service: revisionService,
        account: account
    )
}

@Test
func revisionStorePropagatesWriteFailures() throws {
    let addBackend = FakeSecurityBackend()
    let addStore = KeychainVaultRevisionStore(accessGroup: testAccessGroup, backend: addBackend)
    addBackend.failNext(.add, with: errSecDuplicateItem)
    #expect(throws: KeychainStoreError.security(errSecDuplicateItem)) {
        try addStore.validateAndAdvance(vaultID: testVaultID, to: 1)
    }
    expectCalls(
        addBackend.calls,
        operations: [.copy, .add],
        service: revisionService,
        account: testVaultID.uuidString
    )

    let updateBackend = FakeSecurityBackend()
    let updateStore = KeychainVaultRevisionStore(accessGroup: testAccessGroup, backend: updateBackend)
    updateBackend.seed(
        withUnsafeBytes(of: UInt64(1).bigEndian) { Data($0) },
        service: revisionService,
        account: otherVaultID.uuidString,
        accessGroup: testAccessGroup
    )
    updateBackend.failNext(.update, with: errSecInteractionNotAllowed)
    #expect(throws: KeychainStoreError.security(errSecInteractionNotAllowed)) {
        try updateStore.validateAndAdvance(vaultID: otherVaultID, to: 2)
    }
    expectCalls(
        updateBackend.calls,
        operations: [.copy, .update],
        service: revisionService,
        account: otherVaultID.uuidString
    )
}

@Test
func revisionStoreMergeChecksRemoteAndWritesMergedRevision() throws {
    let backend = FakeSecurityBackend()
    let store = KeychainVaultRevisionStore(accessGroup: testAccessGroup, backend: backend)
    let account = testVaultID.uuidString
    try store.validateAndAdvance(vaultID: testVaultID, remoteRevision: 4, mergedRevision: 5)
    #expect(
        backend.value(service: revisionService, account: account, accessGroup: testAccessGroup)
            == withUnsafeBytes(of: UInt64(5).bigEndian) { Data($0) }
    )
    try store.validateAndAdvance(vaultID: testVaultID, remoteRevision: 5, mergedRevision: 8)
    #expect(
        backend.value(service: revisionService, account: account, accessGroup: testAccessGroup)
            == withUnsafeBytes(of: UInt64(8).bigEndian) { Data($0) }
    )
    #expect(throws: KeychainStoreError.revisionRegression(stored: 8, requested: 7)) {
        try store.validateAndAdvance(vaultID: testVaultID, remoteRevision: 7, mergedRevision: 9)
    }
    #expect(throws: KeychainStoreError.invalidMergeRevision(remote: 8, merged: 8)) {
        try store.validateAndAdvance(vaultID: testVaultID, remoteRevision: 8, mergedRevision: 8)
    }
    #expect(
        backend.value(service: revisionService, account: account, accessGroup: testAccessGroup)
            == withUnsafeBytes(of: UInt64(8).bigEndian) { Data($0) }
    )
    expectCalls(
        backend.calls,
        operations: [.copy, .add, .copy, .update, .copy],
        service: revisionService,
        account: account
    )
}

@Test
func revisionStoreMergeLockAllowsOnlyOneAdvance() throws {
    let backend = FakeSecurityBackend()
    let store = KeychainVaultRevisionStore(accessGroup: testAccessGroup, backend: backend)
    let errors = ConcurrentErrors()
    DispatchQueue.concurrentPerform(iterations: 64) { _ in
        do {
            try store.validateAndAdvance(vaultID: testVaultID, remoteRevision: 50, mergedRevision: 51)
        } catch {
            errors.append(error)
        }
    }
    #expect(errors.count == 63)
    #expect(
        backend.value(
            service: revisionService,
            account: testVaultID.uuidString,
            accessGroup: testAccessGroup
        ) == withUnsafeBytes(of: UInt64(51).bigEndian) { Data($0) }
    )
    #expect(backend.calls.filter { $0.operation == .copy }.count == 64)
    #expect(backend.calls.filter { $0.operation == .add }.count == 1)
    #expect(backend.calls.filter { $0.operation == .update }.isEmpty)
}

@Test
func revisionStoreSerializesConcurrentCallers() throws {
    let backend = FakeSecurityBackend()
    let store = KeychainVaultRevisionStore(accessGroup: testAccessGroup, backend: backend)
    let errors = ConcurrentErrors()

    DispatchQueue.concurrentPerform(iterations: 64) { _ in
        do {
            try store.validateAndAdvance(vaultID: testVaultID, to: 50)
        } catch {
            errors.append(error)
        }
    }

    #expect(errors.count == 0)
    #expect(
        backend.value(
            service: revisionService,
            account: testVaultID.uuidString,
            accessGroup: testAccessGroup
        ) == withUnsafeBytes(of: UInt64(50).bigEndian) { Data($0) }
    )
    let calls = backend.calls
    #expect(calls.count == 65)
    #expect(calls.filter { $0.operation == .copy }.count == 64)
    #expect(calls.filter { $0.operation == .add }.count == 1)
    #expect(calls.filter { $0.operation == .update }.isEmpty)
    for call in calls {
        expectQuery(
            call.query,
            service: revisionService,
            account: testVaultID.uuidString,
            copying: call.operation == .copy
        )
    }
}
