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
func revisionPreflightIsReadOnlyAndCommitAdvancesMonotonically() throws {
    let backend = FakeSecurityBackend()
    let store = KeychainVaultRevisionStore(accessGroup: testAccessGroup, backend: backend)
    let account = testVaultID.uuidString
    let value = Data([0, 0, 0, 1, 2, 3, 4, 5])

    try store.preflight(vaultID: testVaultID, writerDeviceID: testWriterID, to: 0x0102030405)
    #expect(backend.calls.map(\.operation) == [.copy])
    #expect(backend.value(service: revisionService, account: account, accessGroup: testAccessGroup) == nil)

    try store.commit(vaultID: testVaultID, writerDeviceID: testWriterID, to: 0x0102030405)
    #expect(backend.value(service: revisionService, account: account, accessGroup: testAccessGroup) == value)
    try store.commit(vaultID: testVaultID, writerDeviceID: testWriterID, to: 0x0102030405)
    #expect(backend.calls.filter { $0.operation == .add }.count == 1)
    #expect(backend.calls.filter { $0.operation == .update }.isEmpty)
    #expect(throws: KeychainStoreError.revisionRegression(stored: 0x0102030405, requested: 4)) {
        try store.preflight(vaultID: testVaultID, writerDeviceID: testWriterID, to: 4)
    }
    #expect(backend.value(service: revisionService, account: account, accessGroup: testAccessGroup) == value)
    for call in backend.calls {
        expectQuery(call.query, service: revisionService, account: account, copying: call.operation == .copy)
    }
}

@Test
func revisionStoreRejectsMalformedValuesFailuresAndPartialWrites() throws {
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
        try store.preflight(vaultID: testVaultID, writerDeviceID: testWriterID, to: 1)
    }
    #expect(backend.calls.map(\.operation) == [.copy])

    let failedBackend = FakeSecurityBackend()
    let failedStore = KeychainVaultRevisionStore(accessGroup: testAccessGroup, backend: failedBackend)
    failedBackend.failNext(.copy, with: errSecAuthFailed)
    #expect(throws: KeychainStoreError.security(errSecAuthFailed)) {
        try failedStore.preflight(vaultID: testVaultID, writerDeviceID: testWriterID, to: 1)
    }
    failedBackend.failNext(.add, with: errSecDuplicateItem)
    #expect(throws: KeychainStoreError.security(errSecDuplicateItem)) {
        try failedStore.commit(vaultID: testVaultID, writerDeviceID: testWriterID, to: 1)
    }
    #expect(failedBackend.value(service: revisionService, account: account, accessGroup: testAccessGroup) == nil)
}

@Test
func mergeFloorsAreIndependentPerAuthenticatedWriter() throws {
    let backend = FakeSecurityBackend()
    let store = KeychainVaultRevisionStore(accessGroup: testAccessGroup, backend: backend)
    let localWriter = UUID()
    let peerB = UUID()
    let peerC = UUID()
    try store.commit(vaultID: testVaultID, writerDeviceID: localWriter, to: 12)

    try store.preflight(
        vaultID: testVaultID,
        remoteWriterDeviceID: peerB,
        remoteRevision: 11,
        mergedRevision: 13
    )
    #expect(backend.value(service: revisionService, account: testVaultID.uuidString, accessGroup: testAccessGroup) == revisionData(12))
    try store.commit(
        vaultID: testVaultID,
        remoteWriterDeviceID: peerB,
        remoteRevision: 11,
        mergedRevision: 13
    )
    #expect(backend.value(service: revisionService, account: testVaultID.uuidString, accessGroup: testAccessGroup) == revisionData(13))
    #expect(backend.value(service: writerRevisionService, account: writerAccount(testVaultID, peerB), accessGroup: testAccessGroup) == revisionData(11))

    for replay in [10, 9] {
        #expect(throws: KeychainStoreError.revisionRegression(stored: 11, requested: UInt64(replay))) {
            try store.preflight(
                vaultID: testVaultID,
                remoteWriterDeviceID: peerB,
                remoteRevision: UInt64(replay),
                mergedRevision: 14
            )
        }
    }
    #expect(throws: KeychainStoreError.invalidMergeRevision(remote: 11, merged: 12)) {
        try store.preflight(
            vaultID: testVaultID,
            remoteWriterDeviceID: peerB,
            remoteRevision: 11,
            mergedRevision: 12
        )
    }

    try store.commit(
        vaultID: testVaultID,
        remoteWriterDeviceID: peerC,
        remoteRevision: 1,
        mergedRevision: 14
    )
    #expect(backend.value(service: revisionService, account: testVaultID.uuidString, accessGroup: testAccessGroup) == revisionData(14))
    #expect(backend.value(service: writerRevisionService, account: writerAccount(testVaultID, peerC), accessGroup: testAccessGroup) == revisionData(1))
}

@Test
func writerCapacityAndRevocationAffectOnlyOneWriterFloor() throws {
    let backend = FakeSecurityBackend()
    let store = KeychainVaultRevisionStore(accessGroup: testAccessGroup, backend: backend)
    let writers = (0..<16).map { _ in UUID() }
    for writer in writers {
        backend.seed(
            revisionData(1),
            service: writerRevisionService,
            account: writerAccount(testVaultID, writer),
            accessGroup: testAccessGroup
        )
    }
    backend.seed(
        writerIDsData(writers),
        service: writerIndexService,
        account: testVaultID.uuidString,
        accessGroup: testAccessGroup
    )

    let extra = UUID()
    #expect(throws: KeychainStoreError.writerLimitExceeded) {
        try store.preflight(
            vaultID: testVaultID,
            remoteWriterDeviceID: extra,
            remoteRevision: 1,
            mergedRevision: 2
        )
    }
    try store.removeRevision(vaultID: testVaultID, writerDeviceID: writers[3])
    #expect(backend.value(
        service: writerRevisionService,
        account: writerAccount(testVaultID, writers[3]),
        accessGroup: testAccessGroup
    ) == nil)
    for writer in [writers[2], writers[4]] {
        #expect(backend.value(
            service: writerRevisionService,
            account: writerAccount(testVaultID, writer),
            accessGroup: testAccessGroup
        ) == revisionData(1))
    }
    try store.preflight(
        vaultID: testVaultID,
        remoteWriterDeviceID: extra,
        remoteRevision: 1,
        mergedRevision: 2
    )
}

@Test
func mergeCommitCanRecoverAfterAPartialStoreFailure() throws {
    let backend = FakeSecurityBackend()
    let store = KeychainVaultRevisionStore(accessGroup: testAccessGroup, backend: backend)
    try store.commit(vaultID: testVaultID, writerDeviceID: testWriterID, to: 1)
    try store.commit(
        vaultID: testVaultID,
        remoteWriterDeviceID: testWriterID,
        remoteRevision: 1,
        mergedRevision: 2
    )
    backend.failNext(.update, with: errSecSuccess)
    backend.failNext(.update, with: errSecInteractionNotAllowed)
    #expect(throws: KeychainStoreError.security(errSecInteractionNotAllowed)) {
        try store.commit(
            vaultID: testVaultID,
            remoteWriterDeviceID: testWriterID,
            remoteRevision: 2,
            mergedRevision: 3
        )
    }
    #expect(backend.value(service: revisionService, account: testVaultID.uuidString, accessGroup: testAccessGroup) == revisionData(2))
    try store.commit(vaultID: testVaultID, writerDeviceID: testWriterID, to: 3)
    #expect(backend.value(service: revisionService, account: testVaultID.uuidString, accessGroup: testAccessGroup) == revisionData(3))
}

@Test
func revisionCommitSerializesConcurrentCallers() throws {
    let backend = FakeSecurityBackend()
    let store = KeychainVaultRevisionStore(accessGroup: testAccessGroup, backend: backend)
    let errors = ConcurrentErrors()
    DispatchQueue.concurrentPerform(iterations: 64) { _ in
        do {
            try store.commit(vaultID: testVaultID, writerDeviceID: testWriterID, to: 50)
        } catch {
            errors.append(error)
        }
    }
    #expect(errors.count == 0)
    #expect(backend.value(
        service: revisionService,
        account: testVaultID.uuidString,
        accessGroup: testAccessGroup
    ) == revisionData(50))
    #expect(backend.calls.filter { $0.operation == .copy }.count == 64)
    #expect(backend.calls.filter { $0.operation == .add }.count == 1)
    #expect(backend.calls.filter { $0.operation == .update }.isEmpty)
}

private let writerRevisionService = "com.openpass.writer-revision"
private let writerIndexService = "com.openpass.writer-revision-index"

private func revisionData(_ revision: UInt64) -> Data {
    withUnsafeBytes(of: revision.bigEndian) { Data($0) }
}

private func writerAccount(_ vaultID: UUID, _ writerID: UUID) -> String {
    "\(vaultID.uuidString)/\(writerID.uuidString)"
}

private func writerIDsData(_ writerIDs: [UUID]) -> Data {
    writerIDs.reduce(into: Data()) { data, id in
        withUnsafeBytes(of: id.uuid) { data.append(contentsOf: $0) }
    }
}
