import CryptoKit
import CVaultCore
import Foundation
import Testing
@testable import VaultCoreFFI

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
    var decapsulations = 0

    init(fixture: Fixture) {
        self.fixture = fixture
    }

    func encapsulate(vaultID: UUID, recipientID: UUID) throws -> HybridEncapsulation {
        #expect(vaultID == fixture.vaultID)
        #expect(recipientID == fixture.recipientID)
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
        #expect(recipientID == fixture.recipientID)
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
    var fails = false

    struct Failure: Error {}

    func authorize(project: String, name: String, now: UInt64) throws -> VaultAuthorizationDecision {
        if fails { throw Failure() }
        return decisions["\(project)/\(name)"] ?? defaultDecision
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
    var calls = 0
    var advances = 0
    var fails = false

    struct Failure: Error {}

    func validateAndAdvance(vaultID: UUID, to revision: UInt64) throws {
        calls += 1
        if fails { throw Failure() }
        let stored = values[vaultID] ?? 0
        if stored > revision {
            throw KeychainStoreError.revisionRegression(stored: stored, requested: revision)
        }
        values[vaultID] = revision
        advances += 1
    }
}

private enum TestFailure: Error {
    case closure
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

    func secret(id: UUID) throws -> String {
        var value = ""
        try core.withRecordSecret(id: id) { bytes in
            value = String(decoding: bytes, as: UTF8.self)
        }
        return value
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
    case OP_STATUS_REENTRANT: "reentrant call"
    default: "unexpected status"
    }
}

@Test
func fixtureSealOpenReopenAndIdempotentClose() throws {
    let host = try FixtureHost()
    try host.createVault()
    let sealed = try host.core.seal(recipientID: host.fixture.recipientID)
    #expect(!sealed.isEmpty)
    try host.core.open(sealed, expectedVaultID: host.fixture.vaultID, recipientID: host.fixture.recipientID)
    #expect(host.hybrid.decapsulations == 1)

    let resealed = try host.core.seal(recipientID: host.fixture.recipientID)
    #expect(sealed != resealed)
    try host.core.open(resealed, expectedVaultID: host.fixture.vaultID, recipientID: host.fixture.recipientID)
    #expect(host.hybrid.decapsulations == 2)
    try host.core.close()
    try host.core.close()
}

@Test
func recordMetadataAndSecretAccessAreSeparated() throws {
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
    #expect(try host.secret(id: created.id) == canary)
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
    #expect(try allowed.secret(id: created.id) == "secret")
}

@Test
func staleDeniedAndFailedCallbacksPreserveRecordRevision() throws {
    let host = try FixtureHost()
    try host.createVault()
    let created = try host.core.createRecord(project: "acme", name: "TOKEN", kind: .env, value: "original")
    host.expectStatus(OP_STATUS_STALE_REVISION) {
        _ = try host.core.updateRecord(id: created.id, baseRevision: 0, value: "stale")
    }
    #expect(try host.secret(id: created.id) == "original")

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
    #expect(try host.secret(id: created.id) == "original")
    host.clock.fails = true
    host.expectStatus(OP_STATUS_CALLBACK_FAILED) {
        _ = try host.core.updateRecord(id: created.id, baseRevision: 1, value: "clock")
    }
    host.clock.fails = false
    let updated = try host.core.updateRecord(id: created.id, baseRevision: 1, value: "updated")
    #expect(updated.revision == 2)
    #expect(try host.secret(id: created.id) == "updated")

    let deleted = try host.core.deleteRecord(id: created.id, baseRevision: 2)
    #expect(deleted.revision == 3)
    host.expectStatus(OP_STATUS_RECORD_NOT_FOUND) {
        _ = try host.core.recordMetadata(id: created.id)
    }
}

@Test
func secretClosureBorrowsBytesAndContainsFailureAndReentry() throws {
    let host = try FixtureHost()
    try host.createVault()
    let created = try host.core.createRecord(project: "acme", name: "TOKEN", kind: .apiKey, value: "original")
    var copied = ""
    try host.core.withRecordSecret(id: created.id) { bytes in
        copied = String(decoding: bytes, as: UTF8.self)
        #expect(throws: VaultCoreError.operation(code: OP_STATUS_REENTRANT, message: "reentrant call")) {
            _ = try host.core.listRecords(project: "acme")
        }
    }
    #expect(copied == "original")
    #expect(throws: TestFailure.closure) {
        try host.core.withRecordSecret(id: created.id) { _ in throw TestFailure.closure }
    }
    #expect(try host.secret(id: created.id) == "original")
    let updated = try host.core.updateRecord(id: created.id, baseRevision: 1, value: "after")
    #expect(updated.revision == 2)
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

    let sealed = try host.core.seal(recipientID: host.fixture.recipientID)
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
    let empty = try host.core.seal(recipientID: host.fixture.recipientID)
    let created = try host.core.createRecord(project: "acme", name: "TOKEN", kind: .apiKey, value: "current")
    let current = try host.core.seal(recipientID: host.fixture.recipientID)
    #expect(host.revisions.calls == 2)
    host.expectStatus(OP_STATUS_REVISION_ROLLBACK) {
        try host.core.open(empty, expectedVaultID: host.fixture.vaultID, recipientID: host.fixture.recipientID)
    }
    #expect(host.revisions.calls == 3)
    #expect(try host.secret(id: created.id) == "current")
    try host.core.open(current, expectedVaultID: host.fixture.vaultID, recipientID: host.fixture.recipientID)
    #expect(host.revisions.calls == 4)

    host.revisions.values = [:]
    host.revisions.fails = true
    host.expectStatus(OP_STATUS_CALLBACK_FAILED) {
        try host.core.open(empty, expectedVaultID: host.fixture.vaultID, recipientID: host.fixture.recipientID)
    }
    #expect(host.revisions.calls == 5)
    #expect(try host.secret(id: created.id) == "current")
    #expect(try host.secret(id: created.id) == "current")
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
    #expect(try host.secret(id: created.id) == canary)
    let metadata = try host.core.recordMetadata(id: created.id)
    #expect(metadata.project == project)
    #expect(metadata.name == name)
    #expect(try host.core.listRecords(project: project).map(\.name) == [name])

    let emptied = try host.core.updateRecord(id: created.id, baseRevision: 1, value: "")
    #expect(emptied.revision == 2)
    #expect(try host.secret(id: created.id).isEmpty)

    let replacement = "replacement\u{0}OPENPASS-CANARY-9f42ad11"
    let updated = try host.core.updateRecord(id: created.id, baseRevision: 2, value: replacement)
    #expect(updated.revision == 3)
    #expect(try host.secret(id: created.id) == replacement)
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
    #expect(try host.secret(id: created.id) == "secret")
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
    let created = try core.createRecord(project: "acme", name: "TOKEN", kind: .apiKey, value: "current")
    let current = try core.seal(recipientID: fixture.recipientID)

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

    var secret = ""
    try core.withRecordSecret(id: created.id) { bytes in
        secret = String(decoding: bytes, as: UTF8.self)
    }
    #expect(secret == "current")
    try core.open(current, expectedVaultID: fixture.vaultID, recipientID: fixture.recipientID)
}

@Test
func p256X963PublicKeyMatchesFFIWidth() throws {
    let key = P256.KeyAgreement.PrivateKey()
    #expect(key.publicKey.x963Representation.count == 65)
}
