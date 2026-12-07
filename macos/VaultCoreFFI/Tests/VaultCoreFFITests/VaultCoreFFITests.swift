import CryptoKit
import CVaultCore
import Foundation
import Testing
@testable import VaultCoreFFI

private let ffiFixtureIsolationEnabled: Bool = {
    guard let archive = ProcessInfo.processInfo.environment["OPENPASS_FFI_FIXTURE_ARCHIVE"] else {
        return false
    }
    return (archive as NSString).isAbsolutePath
}()

private struct ByteRun: Decodable {
    let byte: UInt8
    let count: Int

    var data: Data { Data(repeating: byte, count: count) }
}

private struct Pattern: Decodable {
    let start: UInt8
    let count: Int

    var data: Data {
        Data((0..<count).map { start &+ UInt8(truncatingIfNeeded: $0) })
    }
}

private struct Fixture: Decodable {
    let vaultID: UUID
    let writerDeviceID: UUID
    let recipientID: UUID
    let writerSigningKeyByte: UInt8
    let mlkemSharedSecret: ByteRun
    let p256SharedSecret: ByteRun
    let mlkemCiphertext: Pattern
    let mlkemPublicKey: Pattern
    let p256Ciphertext: Pattern
    let p256PublicKey: Pattern

    var writerSigningKey: Data { Data(repeating: writerSigningKeyByte, count: 32) }
    var writerPublicKey: Data {
        get throws {
            try Curve25519.Signing.PrivateKey(rawRepresentation: writerSigningKey)
                .publicKey.rawRepresentation
        }
    }

    static func load() throws -> Fixture {
        let url = Bundle.module.url(forResource: "hybrid-fixture", withExtension: "json")!
        return try JSONDecoder().decode(Fixture.self, from: Data(contentsOf: url))
    }
}

private final class FixtureHybrid: HybridCryptography {
    let fixture: Fixture
    let recipientID: UUID
    var encapsulations = 0
    var decapsulations = 0

    init(fixture: Fixture, recipientID: UUID? = nil) {
        self.fixture = fixture
        self.recipientID = recipientID ?? fixture.recipientID
    }

    func encapsulate(vaultID: UUID, recipientID: UUID) throws -> HybridEncapsulation {
        encapsulations += 1
        #expect(vaultID == fixture.vaultID)
        #expect(recipientID == self.recipientID)
        return HybridEncapsulation(
            mlkemCiphertext: fixture.mlkemCiphertext.data,
            mlkemPublicKey: fixture.mlkemPublicKey.data,
            p256Ciphertext: fixture.p256Ciphertext.data,
            p256PublicKey: fixture.p256PublicKey.data,
            mlkemSharedSecret: fixture.mlkemSharedSecret.data,
            p256SharedSecret: fixture.p256SharedSecret.data
        )
    }

    func decapsulate(
        vaultID: UUID,
        recipientID: UUID,
        ciphertext: HybridCiphertext
    ) throws -> HybridSharedSecrets {
        decapsulations += 1
        #expect(vaultID == fixture.vaultID)
        #expect(recipientID == self.recipientID)
        #expect(ciphertext.mlkemCiphertext == fixture.mlkemCiphertext.data)
        #expect(ciphertext.mlkemPublicKey == fixture.mlkemPublicKey.data)
        #expect(ciphertext.p256Ciphertext == fixture.p256Ciphertext.data)
        #expect(ciphertext.p256PublicKey == fixture.p256PublicKey.data)
        return HybridSharedSecrets(
            mlkem: fixture.mlkemSharedSecret.data,
            p256: fixture.p256SharedSecret.data
        )
    }
}

private struct FixtureWriters: WriterTrustStore {
    let fixture: Fixture

    func publicKey(for writerDeviceID: UUID) throws -> Data? {
        guard writerDeviceID == fixture.writerDeviceID else { return nil }
        return try fixture.writerPublicKey
    }
}

private final class TestAuthorization: VaultAuthorization {
    var defaultDecision = VaultAuthorizationDecision.allowed
    var decisions: [String: VaultAuthorizationDecision] = [:]
    private(set) var calls: [(project: String, name: String)] = []
    var fails = false

    struct Failure: Error {}

    func authorize(project: String, name: String, now: UInt64) throws -> VaultAuthorizationDecision {
        calls.append((project, name))
        if fails { throw Failure() }
        return decisions["\(project)/\(name)"] ?? defaultDecision
    }

    func clearCalls() {
        calls.removeAll()
    }
}

private final class TestClock: VaultClock {
    var value: UInt64 = 100
    var fails = false

    struct Failure: Error {}

    func now() throws -> UInt64 {
        if fails { throw Failure() }
        return value
    }
}

private final class FixtureSigner: VaultWriterSigner {
    let fixture: Fixture
    var writerIDs: [UUID] = []
    var messageLengths: [Int] = []
    var fails = false

    struct Failure: Error {}

    init(fixture: Fixture) {
        self.fixture = fixture
    }

    func sign(writerDeviceID: UUID, message: UnsafeRawBufferPointer) throws -> Data {
        writerIDs.append(writerDeviceID)
        messageLengths.append(message.count)
        if fails { throw Failure() }
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: fixture.writerSigningKey)
        return try key.signature(for: Data(message))
    }
}

private final class TestRevisions: VaultRevisionStore {
    var values: [UUID: UInt64] = [:]
    var writerValues: [UUID: [UUID: UInt64]] = [:]
    var calls = 0
    var advances = 0
    var mergeCalls = 0
    var mergeAdvances = 0
    var mergeInputs: [(writer: UUID, remote: UInt64, merged: UInt64)] = []
    var fails = false
    var failCommit = false

    struct Failure: Error {}

    func preflight(vaultID: UUID, writerDeviceID: UUID, to revision: UInt64) throws {
        calls += 1
        if fails { throw Failure() }
        try validateLocal(vaultID: vaultID, revision: revision)
    }

    func commit(vaultID: UUID, writerDeviceID: UUID, to revision: UInt64) throws {
        if fails || failCommit { throw Failure() }
        try validateLocal(vaultID: vaultID, revision: revision)
        values[vaultID] = revision
        advances += 1
    }

    func preflight(
        vaultID: UUID,
        remoteWriterDeviceID: UUID,
        remoteRevision: UInt64,
        mergedRevision: UInt64
    ) throws {
        mergeCalls += 1
        mergeInputs.append((remoteWriterDeviceID, remoteRevision, mergedRevision))
        if fails { throw Failure() }
        try validateMerge(
            vaultID: vaultID,
            writer: remoteWriterDeviceID,
            remote: remoteRevision,
            merged: mergedRevision
        )
    }

    func commit(
        vaultID: UUID,
        remoteWriterDeviceID: UUID,
        remoteRevision: UInt64,
        mergedRevision: UInt64
    ) throws {
        if fails || failCommit { throw Failure() }
        try validateMerge(
            vaultID: vaultID,
            writer: remoteWriterDeviceID,
            remote: remoteRevision,
            merged: mergedRevision
        )
        values[vaultID] = mergedRevision
        writerValues[vaultID, default: [:]][remoteWriterDeviceID] = remoteRevision
        mergeAdvances += 1
    }

    private func validateLocal(vaultID: UUID, revision: UInt64) throws {
        let stored = values[vaultID] ?? 0
        if stored > revision {
            throw KeychainStoreError.revisionRegression(stored: stored, requested: revision)
        }
    }

    private func validateMerge(vaultID: UUID, writer: UUID, remote: UInt64, merged: UInt64) throws {
        let writerFloor = writerValues[vaultID]?[writer] ?? 0
        let localFloor = values[vaultID] ?? 0
        guard remote >= writerFloor else {
            throw KeychainStoreError.revisionRegression(stored: writerFloor, requested: remote)
        }
        guard merged > max(remote, localFloor) else {
            throw KeychainStoreError.invalidMergeRevision(remote: remote, merged: merged)
        }
    }
}

private final class FixtureHost {
    let fixture: Fixture
    let hybrid: FixtureHybrid
    let authorization: TestAuthorization
    let clock: TestClock
    let signer: FixtureSigner
    let revisions: TestRevisions
    let core: VaultCore

    init(
        authorization: TestAuthorization = TestAuthorization(),
        revisions: TestRevisions = TestRevisions()
    ) throws {
        let fixture = try Fixture.load()
        self.fixture = fixture
        hybrid = FixtureHybrid(fixture: fixture)
        self.authorization = authorization
        clock = TestClock()
        signer = FixtureSigner(fixture: fixture)
        self.revisions = revisions
        core = try VaultCore(
            deviceID: fixture.writerDeviceID,
            hybrid: hybrid,
            writers: FixtureWriters(fixture: fixture),
            authorization: authorization,
            clock: clock,
            signer: signer,
            revisions: revisions
        )
    }

    func createVault() throws {
        try core.createVault(id: fixture.vaultID)
    }

    func seal() throws -> Data {
        let envelope = try core.seal(recipientID: fixture.recipientID)
        try core.commitPending()
        return envelope
    }

    func hasRecord(id: UUID) throws -> Bool {
        _ = try core.recordMetadata(id: id)
        return true
    }

    func expectStatus(_ status: OpStatus, _ operation: () throws -> Void) {
        #expect(throws: VaultCoreError.operation(code: status, message: statusMessage(status))) {
            try operation()
        }
    }
}

private func statusMessage(_ status: OpStatus) -> String {
    switch status {
    case OP_STATUS_CALLBACK_FAILED: "callback failed"
    case OP_STATUS_REVISION_ROLLBACK: "revision rollback"
    case OP_STATUS_STALE_REVISION: "stale revision"
    case OP_STATUS_RECORD_DENIED: "record access denied"
    case OP_STATUS_GRANT_EXPIRED: "grant expired"
    case OP_STATUS_INVALID_STATE: "invalid state"
    case OP_STATUS_RECORD_NOT_FOUND: "record not found"
    case OP_STATUS_AGENT_DENIED: "agent operation denied"
    case OP_STATUS_AGENT_AUDIT_FAILURE: "agent audit failure"
    case OP_STATUS_INVALID_ARGUMENT: "invalid argument"
    case OP_STATUS_LIMIT_EXCEEDED: "limit exceeded"
    case OP_STATUS_REENTRANT: "reentrant call"
    default: "unexpected status"
    }
}

@Test
func fixtureSealOpenReopenAndIdempotentClose() throws {
    let host = try FixtureHost()
    try host.createVault()
    let sealed = try host.seal()
    #expect(!sealed.isEmpty)
    try host.core.open(sealed, expectedVaultID: host.fixture.vaultID, recipientID: host.fixture.recipientID)
    #expect(host.hybrid.decapsulations == 1)

    let resealed = try host.seal()
    #expect(sealed != resealed)
    try host.core.open(resealed, expectedVaultID: host.fixture.vaultID, recipientID: host.fixture.recipientID)
    #expect(host.hybrid.decapsulations == 2)
    try host.core.close()
    try host.core.close()
}

@Test
func recordMetadataExcludesRecordValues() throws {
    let host = try FixtureHost()
    try host.createVault()
    let canary = "OPENPASS-CANARY-9f42ad11"
    let created = try host.core.createRecord(
        project: "acme",
        name: "TOKEN",
        kind: .apiKey,
        value: canary
    )
    #expect(created.revision == 1)
    let metadata = try host.core.recordMetadata(id: created.id)
    #expect(metadata.id == created.id)
    #expect(metadata.project == "acme")
    #expect(metadata.name == "TOKEN")
    #expect(metadata.kind == .apiKey)
    #expect(metadata.url == nil)
    #expect(metadata.username == nil)
    #expect(metadata.modified == 100)
    #expect(metadata.revision == 1)
    #expect(!String(reflecting: metadata).contains(canary))
    let listed = try host.core.listRecords(project: "acme")
    #expect(listed == [metadata])
    #expect(!String(reflecting: listed).contains(canary))
    #expect(try host.core.listRecords(project: "other").isEmpty)
    #expect(try host.hasRecord(id: created.id))
}

@Test
func grantOwnershipDenialAndExpiryArePerConnection() throws {
    let allowed = try FixtureHost()
    let denied = try FixtureHost()
    let expired = try FixtureHost()
    denied.authorization.decisions["acme/TOKEN"] = .recordDenied
    expired.authorization.decisions["acme/TOKEN"] = .grantExpired
    for host in [allowed, denied, expired] { try host.createVault() }

    let created = try allowed.core.createRecord(project: "acme", name: "TOKEN", kind: .apiKey, value: "secret")
    denied.expectStatus(OP_STATUS_RECORD_DENIED) {
        _ = try denied.core.createRecord(project: "acme", name: "TOKEN", kind: .apiKey, value: "denied")
    }
    #expect(try denied.core.listRecords(project: "acme").isEmpty)
    expired.expectStatus(OP_STATUS_GRANT_EXPIRED) {
        _ = try expired.core.createRecord(project: "acme", name: "TOKEN", kind: .apiKey, value: "expired")
    }
    #expect(try expired.core.listRecords(project: "acme").isEmpty)
    #expect(try allowed.hasRecord(id: created.id))
}

@Test
func ownerPaletteAccessDoesNotUseClientRecordAuthorization() throws {
    let host = try FixtureHost()
    try host.createVault()
    let canary = "OPENPASS-PALETTE-FFI-CANARY-2458e0e4"
    let created = try host.core.createRecord(project: "acme", name: "TOKEN", kind: .apiKey, value: canary)
    let other = try host.core.createRecord(project: "other", name: "OTHER", kind: .apiKey, value: "other fixture value")
    host.authorization.defaultDecision = .recordDenied
    #expect(try host.core.listRecords(project: "acme").isEmpty)
    let palette = try host.core.paletteMetadata()
    #expect(Set(palette.map(\.id)) == Set([created.id, other.id]))
    #expect(!String(reflecting: palette).contains(canary))
}

@Test
func staleDeniedAndFailedCallbacksPreserveRecordRevision() throws {
    let host = try FixtureHost()
    try host.createVault()
    let created = try host.core.createRecord(project: "acme", name: "TOKEN", kind: .env, value: "original")
    host.expectStatus(OP_STATUS_STALE_REVISION) {
        _ = try host.core.updateRecord(id: created.id, baseRevision: 0, value: "stale")
    }
    #expect(try host.hasRecord(id: created.id))

    host.authorization.defaultDecision = .recordDenied
    host.expectStatus(OP_STATUS_RECORD_DENIED) {
        _ = try host.core.updateRecord(id: created.id, baseRevision: 1, value: "denied")
    }
    host.authorization.defaultDecision = .allowed
    host.authorization.fails = true
    host.expectStatus(OP_STATUS_CALLBACK_FAILED) {
        _ = try host.core.listRecords(project: "acme")
    }
    host.authorization.fails = false
    #expect(try host.hasRecord(id: created.id))
    host.clock.fails = true
    host.expectStatus(OP_STATUS_CALLBACK_FAILED) {
        _ = try host.core.updateRecord(id: created.id, baseRevision: 1, value: "clock")
    }
    host.clock.fails = false
    let updated = try host.core.updateRecord(id: created.id, baseRevision: 1, value: "updated")
    #expect(updated.revision == 2)
    #expect(try host.hasRecord(id: created.id))

    let deleted = try host.core.deleteRecord(id: created.id, baseRevision: 2)
    #expect(deleted.revision == 3)
    host.expectStatus(OP_STATUS_RECORD_NOT_FOUND) {
        _ = try host.core.recordMetadata(id: created.id)
    }
}

@Test
func sealingUsesFixedWriterAndSigningAndRevisionFailuresReturnNoEnvelope() throws {
    let host = try FixtureHost()
    try host.createVault()
    host.signer.fails = true
    host.expectStatus(OP_STATUS_CALLBACK_FAILED) {
        _ = try host.core.seal(recipientID: host.fixture.recipientID)
    }
    #expect(host.revisions.advances == 0)
    #expect(host.revisions.calls == 0)
    host.signer.fails = false
    host.revisions.fails = true
    host.expectStatus(OP_STATUS_CALLBACK_FAILED) {
        _ = try host.core.seal(recipientID: host.fixture.recipientID)
    }
    #expect(host.revisions.advances == 0)
    #expect(host.revisions.calls == 1)
    host.revisions.fails = false

    let sealed = try host.seal()
    let writerBytes = sealed.subdata(in: 22..<38)
    let writer = writerBytes.withUnsafeBytes { bytes -> UUID in
        let value = bytes.bindMemory(to: UInt8.self)
        return UUID(uuid: (
            value[0], value[1], value[2], value[3], value[4], value[5], value[6], value[7],
            value[8], value[9], value[10], value[11], value[12], value[13], value[14], value[15]
        ))
    }
    #expect(writer == host.fixture.writerDeviceID)
    #expect(host.signer.writerIDs.count == 3)
    #expect(host.signer.writerIDs.allSatisfy { $0 == host.fixture.writerDeviceID })
    #expect(host.signer.messageLengths == [32, 32, 32])
    #expect(host.revisions.advances == 1)
    #expect(host.revisions.calls == 2)
}

@Test
func rollbackAndFailedOpenAdoptionPreserveCurrentRecords() throws {
    let host = try FixtureHost()
    try host.createVault()
    let empty = try host.seal()
    let created = try host.core.createRecord(project: "acme", name: "TOKEN", kind: .apiKey, value: "current")
    let current = try host.seal()
    #expect(host.revisions.calls == 2)
    host.expectStatus(OP_STATUS_REVISION_ROLLBACK) {
        try host.core.open(empty, expectedVaultID: host.fixture.vaultID, recipientID: host.fixture.recipientID)
    }
    #expect(host.revisions.calls == 3)
    #expect(try host.hasRecord(id: created.id))
    try host.core.open(current, expectedVaultID: host.fixture.vaultID, recipientID: host.fixture.recipientID)
    #expect(host.revisions.calls == 4)

    host.revisions.values = [:]
    host.revisions.fails = true
    host.expectStatus(OP_STATUS_CALLBACK_FAILED) {
        try host.core.open(empty, expectedVaultID: host.fixture.vaultID, recipientID: host.fixture.recipientID)
    }
    #expect(host.revisions.calls == 5)
    #expect(try host.hasRecord(id: created.id))
    #expect(try host.hasRecord(id: created.id))
}

@Test
func utf8InputsPreserveEmbeddedNulAndEmptySecrets() throws {
    let host = try FixtureHost()
    try host.createVault()
    let project = "acme\u{0}broker"
    let name = "TOKEN\u{0}CANARY-NAME"
    let canary = "before\u{0}OPENPASS-CANARY-9f42ad11\u{0}after"
    let created = try host.core.createRecord(
        project: project,
        name: name,
        kind: .apiKey,
        value: canary
    )
    #expect(try host.hasRecord(id: created.id))
    let metadata = try host.core.recordMetadata(id: created.id)
    #expect(metadata.project == project)
    #expect(metadata.name == name)
    #expect(try host.core.listRecords(project: project).map(\.name) == [name])

    let emptied = try host.core.updateRecord(id: created.id, baseRevision: 1, value: "")
    #expect(emptied.revision == 2)
    #expect(try host.hasRecord(id: created.id))

    let replacement = "replacement\u{0}OPENPASS-CANARY-9f42ad11"
    let updated = try host.core.updateRecord(id: created.id, baseRevision: 2, value: replacement)
    #expect(updated.revision == 3)
    #expect(try host.hasRecord(id: created.id))
    #expect(try host.core.recordMetadata(id: created.id).name == name)
}

@Test
func createVaultCannotReplaceOpenStateAndInvalidBuffersFail() throws {
    let host = try FixtureHost()
    try host.createVault()
    let created = try host.core.createRecord(project: "acme", name: "TOKEN", kind: .note, value: "secret")
    host.expectStatus(OP_STATUS_INVALID_STATE) {
        try host.createVault()
    }
    #expect(try host.hasRecord(id: created.id))
    #expect(throws: VaultCoreError.self) {
        try host.core.open(Data(), expectedVaultID: host.fixture.vaultID, recipientID: host.fixture.recipientID)
    }
    #expect(host.hybrid.decapsulations == 0)
}

@Test
func vaultCoreUsesFakeBackedKeychainRevisionStore() throws {
    let backend = FakeSecurityBackend()
    let accessGroup = "ABCDE12345.com.openpass.tests"
    let revisions = KeychainVaultRevisionStore(accessGroup: accessGroup, backend: backend)
    let fixture = try Fixture.load()
    let hybrid = FixtureHybrid(fixture: fixture)
    let core = try VaultCore(
        deviceID: fixture.writerDeviceID,
        hybrid: hybrid,
        writers: FixtureWriters(fixture: fixture),
        authorization: TestAuthorization(),
        clock: TestClock(),
        signer: FixtureSigner(fixture: fixture),
        revisions: revisions
    )
    try core.createVault(id: fixture.vaultID)
    let empty = try core.seal(recipientID: fixture.recipientID)
    try core.commitPending()
    let created = try core.createRecord(project: "acme", name: "TOKEN", kind: .apiKey, value: "current")
    let current = try core.seal(recipientID: fixture.recipientID)
    try core.commitPending()

    let stored = backend.value(
        service: "com.openpass.vault-revision",
        account: fixture.vaultID.uuidString,
        accessGroup: accessGroup
    )
    #expect(stored?.count == 8)
    #expect(stored?.reduce(UInt64.zero) { ($0 << 8) | UInt64($1) } == 1)
    #expect(throws: VaultCoreError.operation(code: OP_STATUS_REVISION_ROLLBACK, message: "revision rollback")) {
        try core.open(empty, expectedVaultID: fixture.vaultID, recipientID: fixture.recipientID)
    }

    #expect(try core.recordMetadata(id: created.id).name == "TOKEN")
    try core.open(current, expectedVaultID: fixture.vaultID, recipientID: fixture.recipientID)
}

@Test
func retainedRecipientsUseTheirOwnProvidersAndOpenMergedOutput() throws {
    let fixture = try Fixture.load()
    let otherRecipient = UUID()
    let revisions = TestRevisions()

    func makeCore(hybrids: [FixtureHybrid], revisions: TestRevisions = TestRevisions()) throws -> VaultCore {
        let providers: [(UUID, any HybridCryptography)] = hybrids.map {
            ($0.recipientID, $0)
        }
        return try VaultCore(
            deviceID: fixture.writerDeviceID,
            hybrid: HybridCryptographyRegistry(providers: providers),
            writers: FixtureWriters(fixture: fixture),
            authorization: TestAuthorization(),
            clock: TestClock(),
            signer: FixtureSigner(fixture: fixture),
            revisions: revisions
        )
    }

    func hasRecord(core: VaultCore, id: UUID) throws -> Bool {
        _ = try core.recordMetadata(id: id)
        return true
    }

    let firstProvider = FixtureHybrid(fixture: fixture)
    let secondProvider = FixtureHybrid(fixture: fixture, recipientID: otherRecipient)
    let local = try makeCore(hybrids: [firstProvider, secondProvider], revisions: revisions)
    try local.createVault(id: fixture.vaultID)
    let localRecord = try local.createRecord(project: "acme", name: "LOCAL", kind: .apiKey, value: "local")
    let remote = try makeCore(hybrids: [
        FixtureHybrid(fixture: fixture),
        FixtureHybrid(fixture: fixture, recipientID: otherRecipient),
    ])
    try remote.createVault(id: fixture.vaultID)
    let remoteRecord = try remote.createRecord(project: "acme", name: "REMOTE", kind: .apiKey, value: "remote")
    let remoteEnvelope = try remote.seal(recipientIDs: [otherRecipient])
    let merged = try local.merge(
        remoteEnvelope,
        expectedVaultID: fixture.vaultID,
        openingRecipientID: otherRecipient,
        retainedRecipientIDs: [fixture.recipientID, otherRecipient, otherRecipient]
    )
    try local.commitPending()
    #expect(merged != remoteEnvelope)
    #expect(merged[38] == 0 && merged[39] == 2)
    #expect(secondProvider.encapsulations == 1)
    #expect(revisions.mergeCalls == 1)
    #expect(revisions.mergeAdvances == 1)
    #expect(revisions.mergeInputs.map { [$0.remote, $0.merged] } == [[1, 2]])
    #expect(try hasRecord(core: local, id: localRecord.id))
    #expect(try hasRecord(core: local, id: remoteRecord.id))

    for recipientID in [fixture.recipientID, otherRecipient] {
        let opener = try makeCore(hybrids: [FixtureHybrid(fixture: fixture, recipientID: recipientID)])
        try opener.open(merged, expectedVaultID: fixture.vaultID, recipientID: recipientID)
        #expect(try hasRecord(core: opener, id: localRecord.id))
        #expect(try hasRecord(core: opener, id: remoteRecord.id))
    }

    #expect(throws: VaultCoreError.operation(code: OP_STATUS_INVALID_STANZA, message: "invalid stanza")) {
        _ = try local.merge(
            remoteEnvelope,
            expectedVaultID: fixture.vaultID,
            openingRecipientID: otherRecipient,
            retainedRecipientIDs: []
        )
    }
    let oversized = (0..<17).map { _ in UUID() }
    #expect(throws: VaultCoreError.operation(code: OP_STATUS_LIMIT_EXCEEDED, message: "limit exceeded")) {
        _ = try local.merge(
            remoteEnvelope,
            expectedVaultID: fixture.vaultID,
            openingRecipientID: otherRecipient,
            retainedRecipientIDs: oversized
        )
    }
}

@Test
func mergeFailuresPreserveSwiftCoreStateAndRegistryRejectsLostProviders() throws {
    let host = try FixtureHost()
    try host.createVault()
    let local = try host.core.createRecord(project: "acme", name: "LOCAL", kind: .apiKey, value: "local")
    let remoteHost = try FixtureHost()
    try remoteHost.createVault()
    _ = try remoteHost.core.createRecord(project: "acme", name: "REMOTE", kind: .apiKey, value: "remote")
    let remote = try remoteHost.seal()

    host.signer.fails = true
    host.expectStatus(OP_STATUS_CALLBACK_FAILED) {
        _ = try host.core.merge(
            remote,
            expectedVaultID: host.fixture.vaultID,
            openingRecipientID: host.fixture.recipientID,
            retainedRecipientIDs: [host.fixture.recipientID]
        )
    }
    #expect(host.revisions.mergeCalls == 0)
    host.signer.fails = false
    host.revisions.fails = true
    host.expectStatus(OP_STATUS_CALLBACK_FAILED) {
        _ = try host.core.merge(
            remote,
            expectedVaultID: host.fixture.vaultID,
            openingRecipientID: host.fixture.recipientID,
            retainedRecipientIDs: [host.fixture.recipientID]
        )
    }
    #expect(host.revisions.mergeCalls == 1)
    #expect(host.revisions.mergeAdvances == 0)
    host.revisions.fails = false
    host.revisions.writerValues[host.fixture.vaultID] = [host.fixture.writerDeviceID: 99]
    host.expectStatus(OP_STATUS_REVISION_ROLLBACK) {
        _ = try host.core.merge(
            remote,
            expectedVaultID: host.fixture.vaultID,
            openingRecipientID: host.fixture.recipientID,
            retainedRecipientIDs: [host.fixture.recipientID]
        )
    }
    #expect(try host.hasRecord(id: local.id))

    let fixture = host.fixture
    let recipient = UUID()
    #expect(throws: HybridCryptographyRegistryError.unknownRecipient(recipient)) {
        _ = try HybridCryptographyRegistry(providers: [fixture.recipientID: host.hybrid])
            .encapsulate(vaultID: fixture.vaultID, recipientID: recipient)
    }
    #expect(throws: HybridCryptographyRegistryError.duplicateRecipient(fixture.recipientID)) {
        _ = try HybridCryptographyRegistry(providers: [
            (fixture.recipientID, host.hybrid),
            (fixture.recipientID, host.hybrid),
        ])
    }
}

@Test
func persistentAgentAuditReloadsWithoutExposingEventsOrSecrets() throws {
    let directory = FileManager.default.temporaryDirectory
        .appendingPathComponent("openpass-swift-audit-\(UUID().uuidString)")
    let auditURL = directory.appendingPathComponent("owner").appendingPathComponent("agent.cbor")
    defer { try? FileManager.default.removeItem(at: directory) }
    let canary = "OPENPASS-SWIFT-AUDIT-CANARY-29ca64e1"

    let first = try FixtureHost()
    try first.core.configureAgentAudit(url: auditURL)
    first.expectStatus(OP_STATUS_INVALID_STATE) {
        try first.core.configureAgentAudit(url: auditURL)
    }
    try first.createVault()
    _ = try first.core.createRecord(project: "acme", name: "TOKEN", kind: .apiKey, value: canary)
    try first.core.configureGitHub(project: "acme", record: "TOKEN")
    first.expectStatus(OP_STATUS_AGENT_DENIED) {
        _ = try first.core.agentRequest(
            service: "../../\(canary)",
            operation: "issues.list",
            arguments: [:],
            body: nil
        )
    }
    first.expectStatus(OP_STATUS_AGENT_DENIED) {
        _ = try first.core.agentRequest(service: "github", operation: canary, arguments: [:], body: nil)
    }
    try first.core.close()
    let initial = try Data(contentsOf: auditURL)
    #expect(!initial.isEmpty)
    #expect(!initial.contains(Data(canary.utf8)))

    let second = try FixtureHost()
    try second.core.configureAgentAudit(url: auditURL)
    try second.createVault()
    _ = try second.core.createRecord(project: "acme", name: "TOKEN", kind: .apiKey, value: canary)
    try second.core.configureGitHub(project: "acme", record: "TOKEN")
    second.expectStatus(OP_STATUS_AGENT_DENIED) {
        _ = try second.core.agentRequest(
            service: "missing",
            operation: "issues.list",
            arguments: [:],
            body: nil
        )
    }
    try second.core.close()
    let persisted = try Data(contentsOf: auditURL)
    #expect(persisted != initial)
    #expect(!persisted.contains(Data(canary.utf8)))

    let failed = try FixtureHost()
    let fileURL = directory.appendingPathComponent("not-a-directory")
    try Data().write(to: fileURL)
    failed.expectStatus(OP_STATUS_AGENT_AUDIT_FAILURE) {
        try failed.core.configureAgentAudit(url: fileURL.appendingPathComponent("audit.cbor"))
    }
}

func discardedSealAndMergeKeepFloorsAndAllowOldDiskReload() throws {
    let host = try FixtureHost()
    try host.createVault()
    let oldDisk = try host.seal()
    let local = try host.core.createRecord(project: "acme", name: "LOCAL", kind: .apiKey, value: "local")
    _ = try host.core.seal(recipientID: host.fixture.recipientID)
    #expect(host.revisions.advances == 1)
    host.expectStatus(OP_STATUS_INVALID_STATE) {
        _ = try host.core.createRecord(project: "acme", name: "BLOCKED", kind: .apiKey, value: "blocked")
    }
    try host.core.discardPending()
    try host.core.open(oldDisk, expectedVaultID: host.fixture.vaultID, recipientID: host.fixture.recipientID)
    host.expectStatus(OP_STATUS_RECORD_NOT_FOUND) {
        _ = try host.core.recordMetadata(id: local.id)
    }

    let localAgain = try host.core.createRecord(project: "acme", name: "LOCAL", kind: .apiKey, value: "local")
    let remoteHost = try FixtureHost()
    try remoteHost.createVault()
    _ = try remoteHost.core.createRecord(project: "acme", name: "REMOTE", kind: .apiKey, value: "remote")
    let remote = try remoteHost.seal()
    _ = try host.core.merge(
        remote,
        expectedVaultID: host.fixture.vaultID,
        openingRecipientID: host.fixture.recipientID,
        retainedRecipientIDs: [host.fixture.recipientID]
    )
    #expect(host.revisions.mergeAdvances == 0)
    #expect(host.revisions.writerValues[host.fixture.vaultID]?[host.fixture.writerDeviceID] == nil)
    try host.core.discardPending()
    #expect(try host.hasRecord(id: localAgain.id))
    try host.core.open(oldDisk, expectedVaultID: host.fixture.vaultID, recipientID: host.fixture.recipientID)
    #expect(host.revisions.writerValues[host.fixture.vaultID]?[host.fixture.writerDeviceID] == nil)
}

@Test
func commitFailureAfterDurableEnvelopeConvergesOnOpen() throws {
    let host = try FixtureHost()
    try host.createVault()
    _ = try host.seal()
    let created = try host.core.createRecord(project: "acme", name: "CURRENT", kind: .apiKey, value: "current")
    let durable = try host.core.seal(recipientID: host.fixture.recipientID)
    host.revisions.failCommit = true
    host.expectStatus(OP_STATUS_CALLBACK_FAILED) {
        try host.core.commitPending()
    }
    #expect(host.revisions.values[host.fixture.vaultID] == 0)
    try host.core.discardPending()
    host.revisions.failCommit = false
    try host.core.open(durable, expectedVaultID: host.fixture.vaultID, recipientID: host.fixture.recipientID)
    #expect(host.revisions.values[host.fixture.vaultID] == 1)
    #expect(try host.hasRecord(id: created.id))
}

@Test
func loginMetadataRoundTripsWithoutChangingLegacyCallShapes() throws {
    let host = try FixtureHost()
    try host.createVault()
    let secret = "OPENPASS-SWIFT-LOGIN-CANARY-1d6b2f0a"
    let created = try host.core.createRecord(
        project: "acme",
        name: "LOGIN",
        kind: .login,
        value: secret,
        url: "https://example.com/login",
        username: "first@example.test",
        notes: "first private note"
    )
    var metadata = try host.core.recordMetadata(id: created.id)
    #expect(metadata.url == "https://example.com/login")
    #expect(metadata.username == "first@example.test")
    #expect(!String(reflecting: metadata).contains(secret))
    #expect(!String(reflecting: metadata).contains("first private note"))

    _ = try host.core.updateRecord(id: created.id, baseRevision: 1, value: "replacement")
    metadata = try host.core.recordMetadata(id: created.id)
    #expect(metadata.url == "https://example.com/login")
    #expect(metadata.username == "first@example.test")

    _ = try host.core.updateRecord(
        id: created.id,
        baseRevision: 2,
        value: secret,
        url: nil,
        username: "",
        notes: nil
    )
    metadata = try host.core.recordMetadata(id: created.id)
    #expect(metadata.url == nil)
    #expect(metadata.username == "")
    #expect(!String(reflecting: metadata).contains(secret))
}

@Test
func restRegistrationRejectsInvalidOriginsAliasesAndDuplicates() throws {
    let host = try FixtureHost()
    try host.createVault()
    let origin = "https://abcdefghijklmnopqrst.supabase.co"
    for invalidOrigin in [
        "", "http://projectref.test", "https://projectref.test/",
        "https://user@projectref.test", "https://127.0.0.1", "https://PROJECTREF.test"
    ] {
        host.expectStatus(OP_STATUS_INVALID_ARGUMENT) {
            try host.core.configureRest(
                alias: "supabase.acme",
                origin: invalidOrigin,
                project: "acme"
            )
        }
    }
    for alias in ["", "supabase.bad alias"] {
        host.expectStatus(OP_STATUS_INVALID_ARGUMENT) {
            try host.core.configureRest(alias: alias, origin: origin, project: "acme")
        }
    }
    host.expectStatus(OP_STATUS_INVALID_ARGUMENT) {
        try host.core.configureRest(alias: "supabase.acme", origin: origin, project: "")
    }
    try host.core.configureRest(alias: "supabase.acme", origin: origin, project: "acme")
    host.expectStatus(OP_STATUS_INVALID_STATE) {
        try host.core.configureRest(alias: "supabase.acme", origin: origin, project: "other")
    }
    try host.core.configureRest(
        alias: "supabase.other",
        origin: "https://tsrqponmlkjihgfedcba.supabase.co",
        project: "other"
    )
}

@Test(.enabled(if: ffiFixtureIsolationEnabled))
func agentUsesFixtureTransportWithoutExposingSecretEcho() throws {
    let directory = FileManager.default.temporaryDirectory
        .appendingPathComponent("openpass-swift-fixture-audit-\(UUID().uuidString)")
    let auditURL = directory.appendingPathComponent("audit.cbor")
    defer { try? FileManager.default.removeItem(at: directory) }
    let host = try FixtureHost()
    try host.core.configureAgentAudit(url: auditURL)
    try host.createVault()
    let canary = "OPENPASS-AGENT-SWIFT-CANARY-29ca64e1"
    _ = try host.core.createRecord(project: "acme", name: "TOKEN", kind: .apiKey, value: canary)
    try host.core.configureGitHub(project: "acme", record: "TOKEN")
    host.expectStatus(OP_STATUS_INVALID_STATE) {
        try host.core.configureGitHub(project: "acme", record: "TOKEN")
    }
    let response = try host.core.agentRequest(
        service: "github",
        operation: "issues.list",
        arguments: ["owner": "acme", "repo": "vault", "state": "open"],
        body: nil
    )
    #expect(response.status == 200)
    #expect(response.body.contains("GET https://api.github.com/repos/acme/vault/issues?state=open"))
    #expect(response.body.contains("[REDACTED]"))
    #expect(!response.body.contains(canary))

    host.expectStatus(OP_STATUS_AGENT_DENIED) {
        _ = try host.core.agentRequest(
            service: "unknown",
            operation: "issues.list",
            arguments: [:],
            body: nil
        )
    }
    host.expectStatus(OP_STATUS_AGENT_DENIED) {
        _ = try host.core.agentRequest(
            service: "github",
            operation: "unknown",
            arguments: [:],
            body: nil
        )
    }
    host.expectStatus(OP_STATUS_INVALID_ARGUMENT) {
        _ = try host.core.agentRequest(
            service: "github",
            operation: "issues.list",
            arguments: ["owner": "acme", "repo": "vault", "url": canary],
            body: nil
        )
    }
    host.authorization.defaultDecision = .grantExpired
    host.expectStatus(OP_STATUS_AGENT_DENIED) {
        _ = try host.core.agentRequest(
            service: "github",
            operation: "issues.list",
            arguments: ["owner": "acme", "repo": "vault"],
            body: nil
        )
    }
    let audit = try Data(contentsOf: auditURL)
    #expect(audit.contains(Data("service=github operation=issues.list method=GET outcome=success status=200".utf8)))
    #expect(audit.contains(Data("service=unknown operation=UNKNOWN method=UNKNOWN outcome=denied status=none".utf8)))
    #expect(!audit.contains(Data(canary.utf8)))
}

@Test(.enabled(if: ffiFixtureIsolationEnabled))
func restFixtureTransportRequiresBothRecordsAndRedactsBothHeaders() throws {
    let host = try FixtureHost()
    try host.createVault()
    let projectRef = "abcdefghijklmnopqrst"
    let origin = "https://\(projectRef).supabase.co"
    let canary = "OPENPASS-SUPABASE-SWIFT-CANARY-8e31"
    let endpoint = try host.core.createRecord(
        project: "acme",
        name: "SUPABASE_URL",
        kind: .env,
        value: origin
    )
    _ = try host.core.createRecord(project: "acme", name: "SUPABASE_KEY", kind: .apiKey, value: canary)
    try host.core.configureRest(alias: "supabase.acme", origin: origin, project: "acme")
    host.authorization.clearCalls()
    let response = try host.core.agentRequest(
        service: "supabase.acme",
        operation: "rows.eq",
        arguments: [
            "table": "people", "column": "status", "value": "active",
            "select": "id,name", "limit": "25"
        ],
        body: nil
    )
    #expect(response.status == 200)
    #expect(response.body.contains("\(origin)/rest/v1/people"))
    #expect(response.body.contains("apikey: [REDACTED]"))
    #expect(response.body.contains("authorization: [REDACTED]"))
    #expect(!response.body.contains(canary))
    #expect(!response.body.contains("Bearer "))
    #expect(host.authorization.calls.map { "\($0.project)/\($0.name)" } == [
        "acme/SUPABASE_URL", "acme/SUPABASE_KEY"
    ])

    _ = try host.core.updateRecord(
        id: endpoint.id,
        baseRevision: 2,
        value: "https://tsrqponmlkjihgfedcba.supabase.co"
    )
    host.authorization.clearCalls()
    host.expectStatus(OP_STATUS_AGENT_DENIED) {
        _ = try host.core.agentRequest(
            service: "supabase.acme",
            operation: "rows.list",
            arguments: ["table": "people"],
            body: nil
        )
    }
    #expect(host.authorization.calls.map(\.name) == ["SUPABASE_URL"])

    _ = try host.core.updateRecord(id: endpoint.id, baseRevision: 3, value: origin)
    host.authorization.decisions["acme/SUPABASE_KEY"] = .recordDenied
    host.authorization.clearCalls()
    host.expectStatus(OP_STATUS_AGENT_DENIED) {
        _ = try host.core.agentRequest(
            service: "supabase.acme",
            operation: "rows.list",
            arguments: ["table": "people"],
            body: nil
        )
    }
    #expect(host.authorization.calls.map(\.name) == ["SUPABASE_URL", "SUPABASE_KEY"])

    host.authorization.decisions["acme/SUPABASE_KEY"] = .allowed
    host.authorization.decisions["acme/SUPABASE_URL"] = .grantExpired
    host.expectStatus(OP_STATUS_AGENT_DENIED) {
        _ = try host.core.agentRequest(
            service: "supabase.acme",
            operation: "rows.list",
            arguments: ["table": "people"],
            body: nil
        )
    }
    host.authorization.decisions["acme/SUPABASE_URL"] = .allowed
    host.expectStatus(OP_STATUS_AGENT_DENIED) {
        _ = try host.core.agentRequest(
            service: "supabase.acme",
            operation: "rows.delete",
            arguments: ["table": "people"],
            body: nil
        )
    }
}

@Test
func agentRejectsOversizedAndMalformedInputsWithoutResponseBuffers() throws {
    let host = try FixtureHost()
    try host.createVault()
    _ = try host.core.createRecord(project: "acme", name: "TOKEN", kind: .apiKey, value: "value")
    try host.core.configureGitHub(project: "acme", record: "TOKEN")
    host.expectStatus(OP_STATUS_LIMIT_EXCEEDED) {
        _ = try host.core.agentRequest(
            service: "github",
            operation: "issues.list",
            arguments: ["owner": "acme", "repo": "vault"],
            body: String(repeating: "x", count: 65_537)
        )
    }
    host.expectStatus(OP_STATUS_INVALID_ARGUMENT) {
        _ = try host.core.agentRequest(
            service: "github",
            operation: "issues.list",
            arguments: ["owner": "acme", "repo": "vault"],
            body: "forbidden"
        )
    }
}

@Test
func agentPlanExportsCanonicalMetadataAndDigestsWithoutAuthorization() throws {
    let host = try FixtureHost()
    try host.createVault()
    let origin = "https://abcdefghijklmnopqrst.supabase.co"
    try host.core.configureRest(alias: "supabase.acme", origin: origin, project: "acme")
    host.authorization.clearCalls()
    let headers = [
        "apikey": "${SUPABASE_KEY}",
        "authorization": "Bearer ${SUPABASE_KEY}",
    ]
    let plan = try host.core.agentPlan(
        service: "supabase.acme",
        method: "GET",
        path: "/rest/v1/people?select=id%2Cname",
        headers: headers,
        body: nil
    )
    #expect(plan.service == "supabase.acme")
    #expect(plan.operation == "rest.read")
    #expect(plan.origin == origin)
    #expect(plan.target == "/rest/v1/people?select=id%2Cname&limit=100")
    #expect(plan.method == "GET")
    #expect(plan.project == "acme")
    #expect(plan.records == [
        VaultAgentRecordBinding(project: "acme", record: "SUPABASE_KEY"),
        VaultAgentRecordBinding(project: "acme", record: "SUPABASE_URL"),
    ])
    #expect(plan.headersDigest.count == 32)
    #expect(plan.bodyDigest.count == 32)
    #expect(plan.requestDigest.count == 32)
    #expect(host.authorization.calls.isEmpty)
    host.expectStatus(OP_STATUS_INVALID_ARGUMENT) {
        _ = try host.core.agentPlan(
            service: "supabase.acme",
            method: "GET",
            path: "/rest/v1/people",
            headers: headers,
            body: "private body"
        )
    }
    #expect(host.authorization.calls.isEmpty)
}

@Test(.enabled(if: ffiFixtureIsolationEnabled))
func injectedUseOnceBorrowsAndWipesSecretWithoutCreatingAStoredRecord() throws {
    let host = try FixtureHost()
    try host.createVault()
    try host.core.configureGitHub(project: "acme", record: "TOKEN")
    let headers = [
        "accept": "application/vnd.github+json",
        "authorization": "Bearer ${TOKEN}",
        "user-agent": "openpass-agent",
        "x-github-api-version": "2022-11-28",
    ]
    let path = "/repos/acme/vault/issues"
    do {
        _ = try host.core.agentRequest(
            service: "github",
            method: "GET",
            path: path,
            headers: headers,
            body: nil
        )
        Issue.record("expected missing credential")
    } catch VaultCoreError.agentMissingSecret(let missing) {
        #expect(missing.project == "acme")
        #expect(missing.record == "TOKEN")
        #expect(missing.kind == .apiKey)
    }
    let plan = try host.core.agentPlan(
        service: "github",
        method: "GET",
        path: path,
        headers: headers,
        body: nil
    )
    let canary = "OPENPASS-SWIFT-EPHEMERAL-CANARY-52f7"
    let secret = NSMutableData(data: Data(canary.utf8))
    host.authorization.clearCalls()
    let response = try host.core.agentInjectedUseOnce(
        plan: plan,
        service: "github",
        method: "GET",
        path: path,
        headers: headers,
        body: nil,
        project: "acme",
        record: "TOKEN",
        secretBytes: secret
    )
    #expect(response.status == 200)
    #expect(response.body.contains("[REDACTED]"))
    #expect(!response.body.contains(canary))
    #expect(secret.length == 0)
    #expect(try host.core.listRecords(project: "acme").isEmpty)
    #expect(host.authorization.calls.map(\.name) == ["TOKEN"])

    var changedDigest = Data(plan.requestDigest)
    changedDigest[0] ^= 1
    let changedPlan = VaultAgentRequestPlan(
        service: plan.service,
        operation: plan.operation,
        origin: plan.origin,
        target: plan.target,
        method: plan.method,
        records: plan.records,
        headersDigest: plan.headersDigest,
        bodyDigest: plan.bodyDigest,
        requestDigest: changedDigest
    )
    let rejected = NSMutableData(data: Data(canary.utf8))
    host.authorization.clearCalls()
    host.expectStatus(OP_STATUS_AGENT_DENIED) {
        _ = try host.core.agentInjectedUseOnce(
            plan: changedPlan,
            service: "github",
            method: "GET",
            path: path,
            headers: headers,
            body: nil,
            project: "acme",
            record: "TOKEN",
            secretBytes: rejected
        )
    }
    #expect(rejected.length == 0)
    #expect(host.authorization.calls.isEmpty)
    #expect(try host.core.listRecords(project: "acme").isEmpty)
}

@Test
func p256X963PublicKeyMatchesFFIWidth() throws {
    let key = P256.KeyAgreement.PrivateKey()
    #expect(key.publicKey.x963Representation.count == 65)
}

private extension VaultCore {
    func agentRequest(
        service: String,
        operation: String,
        arguments: [String: String],
        body: String?
    ) throws -> VaultAgentResponse {
        let encoded: (String) -> String = { value in
            let hex = Array("0123456789ABCDEF".utf8)
            return value.utf8.map { byte in
                if (48...57).contains(byte) || (65...90).contains(byte) ||
                    (97...122).contains(byte) || [45, 46, 95, 126].contains(byte) {
                    String(UnicodeScalar(byte))
                } else {
                    "%" + String(decoding: [hex[Int(byte >> 4)], hex[Int(byte & 15)]], as: UTF8.self)
                }
            }.joined()
        }
        if operation == "rows.list" || operation == "rows.eq" {
            let table = arguments["table"] ?? "missing"
            var query: [String] = []
            if operation == "rows.eq" {
                let column = arguments["column"] ?? "missing"
                query.append("\(column)=eq.\(encoded(arguments["value"] ?? ""))")
            }
            for key in ["select", "limit", "offset", "order"] {
                if let value = arguments[key] { query.append("\(key)=\(encoded(value))") }
            }
            for (key, value) in arguments where ![
                "table", "column", "value", "select", "limit", "offset", "order"
            ].contains(key) {
                query.append("\(key)=\(encoded(value))")
            }
            let path = "/rest/v1/\(table)" + (query.isEmpty ? "" : "?" + query.joined(separator: "&"))
            return try agentRequest(
                service: service,
                method: "GET",
                path: path,
                headers: [
                    "apikey": "${SUPABASE_KEY}",
                    "authorization": "Bearer ${SUPABASE_KEY}",
                ],
                body: body
            )
        }
        let owner = arguments["owner"] ?? "missing"
        let repo = arguments["repo"] ?? "missing"
        let resource = operation.hasPrefix("pulls.") ? "pulls" : "issues"
        var path = "/repos/\(owner)/\(repo)/\(resource)"
        if ["issues.detail", "issues.comments", "pulls.detail", "pulls.comments"].contains(operation) {
            path += "/" + (arguments["number"] ?? "missing")
        }
        if operation.hasSuffix(".comments") { path += "/comments" }
        if ![
            "issues.list", "issues.detail", "issues.comments",
            "pulls.list", "pulls.detail", "pulls.comments"
        ].contains(operation) {
            path = "/unknown"
        }
        let query = arguments.filter { !["owner", "repo", "number"].contains($0.key) }
            .sorted(by: { $0.key < $1.key })
            .map { "\($0.key)=\(encoded($0.value))" }
        if !query.isEmpty { path += "?" + query.joined(separator: "&") }
        return try agentRequest(
            service: service,
            method: "GET",
            path: path,
            headers: [
                "accept": "application/vnd.github+json",
                "authorization": "Bearer ${TOKEN}",
                "user-agent": "openpass-agent",
                "x-github-api-version": "2022-11-28",
            ],
            body: body
        )
    }
}
