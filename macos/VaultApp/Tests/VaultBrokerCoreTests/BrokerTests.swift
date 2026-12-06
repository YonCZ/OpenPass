import CryptoKit
import Foundation
import Testing
@testable import VaultProtocol
@testable import VaultCoreFFI
@testable import VaultBrokerCore

private final class TestClock: VaultClock {
    var value: UInt64 = 100

    func now() throws -> UInt64 { value }
}

private struct ServingAuthorization: VaultAuthorization {
    func authorize(project: String, name: String, now: UInt64) throws -> VaultAuthorizationDecision {
        .allowed
    }
}

private struct ServingHybrid: HybridCryptography {
    func encapsulate(vaultID: UUID, recipientID: UUID) throws -> HybridEncapsulation {
        HybridEncapsulation(
            mlkemCiphertext: Data(repeating: 1, count: 1088),
            mlkemPublicKey: Data(repeating: 2, count: 1184),
            p256Ciphertext: Data(repeating: 3, count: 65),
            p256PublicKey: Data(repeating: 4, count: 65),
            mlkemSharedSecret: Data(repeating: 5, count: 32),
            p256SharedSecret: Data(repeating: 6, count: 32)
        )
    }

    func decapsulate(
        vaultID: UUID,
        recipientID: UUID,
        ciphertext: HybridCiphertext
    ) throws -> HybridSharedSecrets {
        HybridSharedSecrets(
            mlkem: Data(repeating: 5, count: 32),
            p256: Data(repeating: 6, count: 32)
        )
    }
}

private struct ServingWriters: WriterTrustStore {
    let publicKey: Data

    init(signingKey: Curve25519.Signing.PrivateKey) {
        publicKey = signingKey.publicKey.rawRepresentation
    }

    func publicKey(for writerDeviceID: UUID) throws -> Data? {
        publicKey
    }
}

private struct ServingSigner: VaultWriterSigner {
    let signingKey: Curve25519.Signing.PrivateKey

    func sign(writerDeviceID: UUID, message: UnsafeRawBufferPointer) throws -> Data {
        try signingKey.signature(for: Data(message))
    }
}

private final class ServingRevisions: VaultRevisionStore {
    struct Failure: Error {}

    private(set) var values: [UUID: UInt64] = [:]
    private(set) var writerValues: [UUID: [UUID: UInt64]] = [:]
    var failCommits = false
    var onCommit: (() -> Void)?

    func preflight(vaultID: UUID, writerDeviceID: UUID, to revision: UInt64) throws {
        try validateLocal(vaultID: vaultID, revision: revision)
    }

    func commit(vaultID: UUID, writerDeviceID: UUID, to revision: UInt64) throws {
        if failCommits { throw Failure() }
        try validateLocal(vaultID: vaultID, revision: revision)
        onCommit?()
        values[vaultID] = revision
    }

    func preflight(
        vaultID: UUID,
        remoteWriterDeviceID: UUID,
        remoteRevision: UInt64,
        mergedRevision: UInt64
    ) throws {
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
        if failCommits { throw Failure() }
        try validateMerge(
            vaultID: vaultID,
            writer: remoteWriterDeviceID,
            remote: remoteRevision,
            merged: mergedRevision
        )
        onCommit?()
        values[vaultID] = mergedRevision
        writerValues[vaultID, default: [:]][remoteWriterDeviceID] = remoteRevision
    }

    private func validateLocal(vaultID: UUID, revision: UInt64) throws {
        let stored = values[vaultID] ?? 0
        guard revision >= stored else {
            throw KeychainStoreError.revisionRegression(stored: stored, requested: revision)
        }
    }

    private func validateMerge(vaultID: UUID, writer: UUID, remote: UInt64, merged: UInt64) throws {
        let writerFloor = writerValues[vaultID]?[writer] ?? 0
        guard remote >= writerFloor else {
            throw KeychainStoreError.revisionRegression(stored: writerFloor, requested: remote)
        }
        guard merged > max(remote, values[vaultID] ?? 0) else {
            throw KeychainStoreError.invalidMergeRevision(remote: remote, merged: merged)
        }
    }
}

private func servingCore(
    deviceID: UUID,
    recipientIDs: [UUID],
    signingKey: Curve25519.Signing.PrivateKey,
    revisions: ServingRevisions = ServingRevisions()
) throws -> VaultCore {
    let providers: [(UUID, any HybridCryptography)] = recipientIDs.map { ($0, ServingHybrid()) }
    return try VaultCore(
        deviceID: deviceID,
        hybrid: HybridCryptographyRegistry(providers: providers),
        writers: ServingWriters(signingKey: signingKey),
        authorization: ServingAuthorization(),
        clock: TestClock(),
        signer: ServingSigner(signingKey: signingKey),
        revisions: revisions
    )
}

private struct CanaryFailure: Error, CustomStringConvertible, Equatable {
    let description: String
}

private final class MockVault: VaultServing {
    private struct Record {
        var metadata: VaultRecordMetadata
        var value: String
        var notes: String = ""
    }

    private let authorization: any VaultAuthorization
    private let clock: TestClock
    private var records: [Record] = []
    private var revision: UInt64 = 0
    private var githubBinding: (project: String, record: String)?
    private(set) var auditURL: URL?
    private(set) var commitCount = 0
    private(set) var agentCalls = 0
    private(set) var closed = false
    var failUpdate: (any Error)?
    var failCommit: (any Error)?

    init(authorization: any VaultAuthorization, clock: TestClock = TestClock()) {
        self.authorization = authorization
        self.clock = clock
    }

    func createRecord(
        project: String,
        name: String,
        kind: VaultSecretKind,
        value: String
    ) throws -> VaultRecordMutation {
        try createRecord(
            project: project,
            name: name,
            kind: kind,
            value: value,
            url: nil,
            username: nil,
            notes: nil
        )
    }

    func createRecord(
        project: String,
        name: String,
        kind: VaultSecretKind,
        value: String,
        url: String?,
        username: String?,
        notes: String?
    ) throws -> VaultRecordMutation {
        try require(project: project, key: name)
        revision += 1
        let id = UUID()
        records.append(Record(
            metadata: VaultRecordMetadata(
                id: id,
                project: project,
                name: name,
                kind: kind,
                url: url,
                username: username,
                modified: 100,
                revision: revision
            ),
            value: value,
            notes: notes ?? ""
        ))
        return VaultRecordMutation(id: id, revision: revision)
    }

    func updateRecord(id: UUID, baseRevision: UInt64, value: String) throws -> VaultRecordMutation {
        guard let index = records.firstIndex(where: { $0.metadata.id == id }) else {
            throw VaultCoreError.operation(code: 22, message: "not found")
        }
        try require(project: records[index].metadata.project, key: records[index].metadata.name)
        guard baseRevision == revision else { throw VaultCoreError.operation(code: 25, message: "stale") }
        if let failUpdate { throw failUpdate }
        revision += 1
        records[index].value = value
        records[index].metadata = replacingRevision(records[index].metadata, revision: revision)
        return VaultRecordMutation(id: id, revision: revision)
    }

    func updateRecord(
        id: UUID,
        baseRevision: UInt64,
        value: String,
        url: String?,
        username: String?,
        notes: String?
    ) throws -> VaultRecordMutation {
        let mutation = try updateRecord(id: id, baseRevision: baseRevision, value: value)
        guard let index = records.firstIndex(where: { $0.metadata.id == id }) else {
            throw VaultCoreError.operation(code: 22, message: "not found")
        }
        records[index].metadata = VaultRecordMetadata(
            id: id,
            project: records[index].metadata.project,
            name: records[index].metadata.name,
            kind: records[index].metadata.kind,
            url: url,
            username: username,
            modified: records[index].metadata.modified,
            revision: mutation.revision
        )
        records[index].notes = notes ?? ""
        return mutation
    }

    func deleteRecord(id: UUID, baseRevision: UInt64) throws -> VaultRecordMutation {
        guard let index = records.firstIndex(where: { $0.metadata.id == id }) else {
            throw VaultCoreError.operation(code: 22, message: "not found")
        }
        try require(project: records[index].metadata.project, key: records[index].metadata.name)
        guard baseRevision == revision else { throw VaultCoreError.operation(code: 25, message: "stale") }
        revision += 1
        records.remove(at: index)
        return VaultRecordMutation(id: id, revision: revision)
    }

    func listRecords(project: String) throws -> [VaultRecordMetadata] {
        var output: [VaultRecordMetadata] = []
        for record in records where record.metadata.project == project {
            switch try authorization.authorize(
                project: project,
                name: record.metadata.name,
                now: clock.value
            ) {
            case .allowed: output.append(record.metadata)
            case .grantExpired: throw VaultCoreError.operation(code: 19, message: "expired")
            case .projectDenied, .recordDenied: continue
            }
        }
        return output
    }

    func paletteMetadata() throws -> [VaultRecordMetadata] {
        try records.filter { !$0.metadata.name.isEmpty }.map { record in
            try require(project: record.metadata.project, key: record.metadata.name)
            return record.metadata
        }
    }

    func browserCandidates(origin: String) throws -> VaultBrowserCandidateSet {
        let candidates = records.compactMap { record -> VaultCoreFFI.VaultBrowserCandidate? in
            guard record.metadata.kind == .login,
                  let url = record.metadata.url,
                  url == origin || url == origin + "/login",
                  (try? authorization.authorize(
                      project: record.metadata.project,
                      name: record.metadata.name,
                      now: clock.value
                  )) == .allowed else { return nil }
            return VaultBrowserCandidate(
                id: record.metadata.id,
                name: record.metadata.name,
                username: record.metadata.username ?? ""
            )
        }
        return VaultBrowserCandidateSet(origin: origin, candidates: candidates)
    }

    func withSelectedLogin(
        id: UUID,
        candidateIDs: Set<UUID>,
        origin: String,
        _ body: (UnsafeRawBufferPointer) throws -> Void
    ) throws {
        guard candidateIDs.contains(id),
              let record = records.first(where: { $0.metadata.id == id }),
              record.metadata.kind == .login,
              let url = record.metadata.url,
              url == origin || url == origin + "/login" else {
            throw VaultCoreError.operation(code: 21, message: "denied")
        }
        try require(project: record.metadata.project, key: record.metadata.name)
        try withRecordSecret(id: id, body)
    }

    func installLogin(
        id: UUID,
        project: String,
        name: String,
        username: String,
        url: String,
        value: String
    ) {
        records.append(Record(
            metadata: VaultRecordMetadata(
                id: id,
                project: project,
                name: name,
                kind: .login,
                url: url,
                username: username,
                modified: 100,
                revision: 0
            ),
            value: value
        ))
    }

    func withRecordSecret(id: UUID, _ body: (UnsafeRawBufferPointer) throws -> Void) throws {
        guard let record = records.first(where: { $0.metadata.id == id }) else {
            throw VaultCoreError.operation(code: 22, message: "not found")
        }
        try require(project: record.metadata.project, key: record.metadata.name)
        try Array(record.value.utf8).withUnsafeBytes { bytes in
            try body(bytes)
        }
    }

    func withPaletteSecret(id: UUID, _ body: (UnsafeRawBufferPointer) throws -> Void) throws {
        try withRecordSecret(id: id, body)
    }

    func commit() throws {
        if let failCommit { throw failCommit }
        commitCount += 1
    }

    func merge(_ envelope: Data, vaultID: UUID) throws -> Data {
        if let failCommit { throw failCommit }
        commitCount += 1
        return envelope
    }

    func configureAgentAudit(url: URL) throws {
        auditURL = url
    }

    func configureGitHub(project: String, record: String) throws {
        githubBinding = (project, record)
    }

    func agentRequest(
        service: String,
        operation: String,
        arguments: [String: String],
        body: String?
    ) throws -> VaultAgentResponse {
        guard service == "github",
              let githubBinding,
              operation == "issues.list",
              arguments["owner"] == "acme",
              arguments["repo"] == "vault",
              arguments["url"] == nil,
              body == nil
        else { throw VaultCoreError.operation(code: 29, message: "denied") }
        try require(project: githubBinding.project, key: githubBinding.record)
        agentCalls += 1
        return VaultAgentResponse(status: 200, body: "sanitized")
    }

    func close() throws {
        closed = true
    }

    private func require(project: String, key: String) throws {
        switch try authorization.authorize(project: project, name: key, now: clock.value) {
        case .allowed: return
        case .grantExpired: throw VaultCoreError.operation(code: 19, message: "expired")
        case .projectDenied: throw VaultCoreError.operation(code: 20, message: "denied")
        case .recordDenied: throw VaultCoreError.operation(code: 21, message: "denied")
        }
    }

    private func replacingRevision(_ metadata: VaultRecordMetadata, revision: UInt64) -> VaultRecordMetadata {
        VaultRecordMetadata(
            id: metadata.id,
            project: metadata.project,
            name: metadata.name,
            kind: metadata.kind,
            url: metadata.url,
            username: metadata.username,
            modified: metadata.modified,
            revision: revision
        )
    }
}

private final class BrokerFixture {
    let clock = TestClock()
    let broker: VaultBroker
    private(set) var core: MockVault!
    private(set) var loads = 0

    init() throws {
        broker = VaultBroker(clock: clock)
        try load()
    }

    func load() throws {
        try broker.load { authorization in
            self.loads += 1
            let core = MockVault(authorization: authorization, clock: self.clock)
            self.core = core
            return core
        }
    }

    func connection() -> (VaultConnection, ConnectionSession) {
        broker.makeConnection()
    }

    func grant(_ session: ConnectionSession, project: String = "acme", key: String = "TOKEN", expiry: UInt64 = 200) {
        broker.injectGrant(session: session, project: project, key: key, expiresAt: expiry)
    }
}

private func response<T>(_ operation: (@escaping (T) -> Void) -> Void) -> T {
    var output: T?
    operation { output = $0 }
    return output!
}

private func set(
    _ service: VaultConnection,
    _ value: String,
    project: String = "acme",
    key: String = "TOKEN"
) -> VaultReply {
    response {
        service.set(
            VaultSetRequest(project: project, key: key, kind: .apiKey, value: Data(value.utf8)),
            reply: $0
        )
    }
}

private func get(
    _ service: VaultConnection,
    project: String = "acme",
    key: String = "TOKEN"
) -> VaultReply {
    response { service.get(VaultKeyRequest(project: project, key: key), reply: $0) }
}

@Test
func grantsAreExactAndNeverCrossConnections() throws {
    let fixture = try BrokerFixture()
    let (first, firstSession) = fixture.connection()
    let (second, secondSession) = fixture.connection()
    fixture.grant(firstSession)
    fixture.grant(secondSession, key: "OTHER")
    #expect(set(first, "first").status == .ok)
    #expect(get(first).secret == Data("first".utf8))
    #expect(get(second).status == .denied)
    #expect(get(second, key: "OTHER").status == .notFound)
    #expect(get(first, key: "OTHER").status == .denied)
    #expect(get(first, project: "other").status == .denied)
    #expect(set(second, "other", key: "OTHER").status == .ok)
    let firstList = response { first.list(VaultProjectRequest(project: "acme"), reply: $0) }
    let secondList = response { second.list(VaultProjectRequest(project: "acme"), reply: $0) }
    #expect(firstList.metadata.map(\.key) == ["TOKEN"])
    #expect(secondList.metadata.map(\.key) == ["OTHER"])
    #expect(fixture.loads == 1)
}

@Test
func expiryRevocationLockAndReconnectDenyGrants() throws {
    let fixture = try BrokerFixture()
    let (service, session) = fixture.connection()
    fixture.grant(session, expiry: 100)
    #expect(get(service).status == .grantExpired)
    fixture.clock.value = 99
    #expect(get(service).status == .notFound)
    fixture.broker.grants.revoke(session: session.id, project: "acme", key: "TOKEN")
    #expect(get(service).status == .denied)

    fixture.grant(session)
    _ = response { service.lock(reply: $0) }
    fixture.clock.value = 100
    #expect(get(service).status == .locked)
    try fixture.load()
    #expect(get(service).status == .denied)

    let identities = try XPCClientIdentity(
        teamID: "ABCDE12345",
        bundleID: "com.openpass.vault",
        role: .cli
    )
    let admission = ConnectionAdmission(identity: identities, broker: fixture.broker)
    let old = FakeConnection()
    let oldSession = admission.accept(old)
    fixture.grant(oldSession)
    let oldService = old.exportedObject as! VaultConnection
    #expect(get(oldService).status == .notFound)
    old.interruptionHandler?()
    #expect(get(oldService).status == .denied)

    let reconnected = FakeConnection()
    _ = admission.accept(reconnected)
    let newService = reconnected.exportedObject as! VaultConnection
    #expect(get(newService).status == .denied)
}

@Test
func requirementIsSetBeforeAllActivationAndUsesOnlyExactIdentities() throws {
    let fixture = try BrokerFixture()
    let identities = try XPCClientIdentity(
        teamID: "ABCDE12345",
        bundleID: "com.openpass.vault",
        role: .cli
    )
    let connection = FakeConnection()
    ConnectionAdmission(identity: identities, broker: fixture.broker).accept(connection)
    #expect(connection.events.first == "requirement")
    #expect(connection.events.last == "activate")
    #expect(connection.events.firstIndex(of: "requirement")! < connection.events.firstIndex(of: "activate")!)
    #expect(identities.requirement.contains("certificate leaf[subject.OU] = \"ABCDE12345\""))
    #expect(identities.requirement.contains("identifier \"com.openpass.vault\""))
    #expect(!identities.requirement.contains("pid"))
    #expect(!identities.requirement.contains("path"))
}

@Test
func rolesExposeOnlyAssignedMethodsAndExactSigningRequirements() throws {
    let fixture = try BrokerFixture()
    for (role, bundleID) in [
        (VaultConnectionRole.cli, "com.openpass.vault"),
        (.mcp, "com.openpass.mcp"),
        (.native, "com.openpass.native")
    ] {
        let identity = try XPCClientIdentity(teamID: "ABCDE12345", bundleID: bundleID, role: role)
        #expect(identity.requirement == "anchor apple generic and certificate leaf[subject.OU] = \"ABCDE12345\" and identifier \"\(bundleID)\"")
        #expect(!identity.requirement.contains(" or "))
        #expect(!identity.requirement.contains("pid"))
        #expect(!identity.requirement.contains("path"))
        let connection = FakeConnection()
        let session = ConnectionAdmission(identity: identity, broker: fixture.broker).accept(connection)
        #expect(session.role == role)
        #expect(connection.events.first == "requirement")
        #expect(connection.events.last == "activate")
    }

    let (cli, cliSession) = fixture.broker.makeConnection(role: .cli)
    fixture.grant(cliSession)
    let (native, nativeSession) = fixture.broker.makeConnection(role: .native)
    fixture.grant(nativeSession)
    #expect(get(native).status == .denied)
    #expect(response {
        native.candidates(VaultOriginRequest(origin: "https://example.com"), reply: $0)
    }.status == .ok)
    #expect(response {
        cli.candidates(VaultOriginRequest(origin: "https://example.com"), reply: $0)
    }.status == .denied)
    #expect(response { native.status(reply: $0) }.status == .denied)
    #expect(response {
        native.requestGrant(VaultKeyRequest(project: "acme", key: "TOKEN"), reply: $0)
    }.status == .uiUnavailable)
    let mcp = fixture.broker.makeConnection(role: .mcp).0
    #expect(response {
        mcp.requestGrant(VaultKeyRequest(project: "acme", key: "TOKEN"), reply: $0)
    }.status == .uiUnavailable)
    #expect(fixture.broker.approvals.pendingRequest == nil)
    let agent = VaultAgentRequest(service: "github", operation: "issues.list")
    #expect(response { cli.agent(agent, reply: $0) }.status == .denied)
    #expect(response { native.agent(agent, reply: $0) }.status == .denied)
}

@Test
func nativeSelectionTicketsAreSingleUseBoundAndRedacted() throws {
    let fixture = try BrokerFixture()
    let id = UUID()
    let otherID = UUID()
    let canary = "OPENPASS-BROWSER-CANARY-f54d2891"
    fixture.core.installLogin(
        id: id,
        project: "acme",
        name: "TOKEN",
        username: "developer@example.test",
        url: "https://example.com/login",
        value: canary
    )
    let (native, session) = fixture.broker.makeConnection(role: .native)
    fixture.grant(session)

    let first = response { native.candidates(VaultOriginRequest(origin: "https://example.com"), reply: $0) }
    #expect(first.status == .ok)
    #expect(first.candidates.count == 1)
    #expect(first.candidates[0].id == id)
    #expect(first.candidates[0].name == "TOKEN")
    #expect(first.candidates[0].username == "developer@example.test")
    #expect(!String(reflecting: first).contains(canary))
    let ticket = first.candidates[0].ticket

    let unlisted = response {
        native.selectedLogin(VaultSelectionRequest(ticket: ticket, id: otherID), reply: $0)
    }
    #expect(unlisted.status == .denied)
    #expect(unlisted.password == nil)
    #expect(response {
        native.selectedLogin(VaultSelectionRequest(ticket: ticket, id: id), reply: $0)
    }.status == .denied)

    let second = response { native.candidates(VaultOriginRequest(origin: "https://example.com"), reply: $0) }
    let secondTicket = second.candidates[0].ticket
    let selected = response {
        native.selectedLogin(VaultSelectionRequest(ticket: secondTicket, id: id), reply: $0)
    }
    #expect(selected.status == .ok)
    #expect(selected.password == Data(canary.utf8))
    #expect(response {
        native.selectedLogin(VaultSelectionRequest(ticket: secondTicket, id: id), reply: $0)
    }.status == .denied)

    let expiring = response { native.candidates(VaultOriginRequest(origin: "https://example.com"), reply: $0) }
    let expiringTicket = expiring.candidates[0].ticket
    fixture.clock.value = 160
    #expect(response {
        native.selectedLogin(VaultSelectionRequest(ticket: expiringTicket, id: id), reply: $0)
    }.status == .denied)

    fixture.clock.value = 100
    let crossSession = response { native.candidates(VaultOriginRequest(origin: "https://example.com"), reply: $0) }
    let (_, otherSession) = fixture.broker.makeConnection(role: .native)
    fixture.grant(otherSession)
    #expect(otherSession.consume(
        ticket: crossSession.candidates[0].ticket,
        id: id,
        now: 100
    ) == nil)
    #expect(session.consume(ticket: UUID(), id: id, now: 100) == nil)
}

@Test
func nativeTicketsClearOnRenewalInterruptionAndRoleBoundaries() throws {
    let fixture = try BrokerFixture()
    let id = UUID()
    fixture.core.installLogin(
        id: id,
        project: "acme",
        name: "TOKEN",
        username: "developer@example.test",
        url: "https://example.com",
        value: "fixture-not-a-real-password"
    )
    let identity = try XPCClientIdentity(teamID: "ABCDE12345", bundleID: "com.openpass.native", role: .native)
    let connection = FakeConnection()
    let session = ConnectionAdmission(identity: identity, broker: fixture.broker).accept(connection)
    let native = connection.exportedObject as! VaultConnection
    fixture.grant(session)
    let first = response { native.candidates(VaultOriginRequest(origin: "https://example.com"), reply: $0) }
    let renewed = response { native.candidates(VaultOriginRequest(origin: "https://example.com"), reply: $0) }
    #expect(response {
        native.selectedLogin(VaultSelectionRequest(ticket: first.candidates[0].ticket, id: id), reply: $0)
    }.status == .denied)
    let ticket = renewed.candidates[0].ticket
    connection.interruptionHandler?()
    #expect(response {
        native.selectedLogin(VaultSelectionRequest(ticket: ticket, id: id), reply: $0)
    }.status == .denied)
}

@Test
func failedSetPreservesRevisionAndSecretCanaryStaysOutOfErrors() throws {
    let fixture = try BrokerFixture()
    let (service, session) = fixture.connection()
    fixture.grant(session)
    #expect(set(service, "original").mutation?.revision == 1)
    let newCanary = "OPENPASS-NEW-CANARY-a0346f90"
    fixture.core.failUpdate = CanaryFailure(description: newCanary)
    let failed = set(service, newCanary)
    #expect(failed.status == .unavailable)
    #expect(failed.mutation == nil)
    #expect(!failed.description.contains(newCanary))
    #expect(!String(reflecting: failed).contains(newCanary))
    #expect(get(service).secret == Data("original".utf8))
    #expect(get(service).status == .ok)
    let listed = response { service.list(VaultProjectRequest(project: "acme"), reply: $0) }
    #expect(listed.metadata.first?.revision == 1)
}

@Test
func durableFailureRequiresReloadAndMalformedRequestsNeverReachCore() throws {
    let fixture = try BrokerFixture()
    let (service, session) = fixture.connection()
    fixture.grant(session)
    #expect(set(service, "original").status == .ok)
    let canary = "OPENPASS-PERSIST-CANARY-eb416ab2"
    fixture.core.failCommit = CanaryFailure(description: canary)
    let failed = set(service, "replacement")
    #expect(failed.status == .reloadRequired)
    #expect(!String(reflecting: failed).contains(canary))
    #expect(fixture.core.closed)
    #expect(response { service.status(reply: $0) }.status == .reloadRequired)
    #expect(get(service).status == .reloadRequired)

    let invalid = VaultSetRequest(project: "acme", key: "TOKEN", kindRaw: 500, value: Data(canary.utf8))
    #expect(response { service.set(invalid, reply: $0) }.status == .invalidRequest)
    let fresh = try BrokerFixture()
    let (freshService, freshSession) = fresh.connection()
    fresh.grant(freshSession)
    #expect(response { freshService.set(invalid, reply: $0) }.status == .invalidRequest)
    #expect(fresh.core.commitCount == 0)
}

@Test
func coreServingCommitsAndMergesForEveryRetainedRecipient() throws {
    let vaultID = UUID()
    let deviceID = UUID()
    let recipients = [UUID(), UUID()]
    let signingKey = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 7, count: 32))
    let revisions = ServingRevisions()
    var events: [String] = []
    revisions.onCommit = { events.append("commit") }
    let core = try servingCore(
        deviceID: deviceID,
        recipientIDs: recipients,
        signingKey: signingKey,
        revisions: revisions
    )
    try core.createVault(id: vaultID)
    var writes: [Data] = []
    let serving = CoreVaultServing(
        core: core,
        openingRecipientID: recipients[1],
        retainedRecipientIDs: recipients
    ) {
        events.append("write")
        writes.append($0)
    }
    let local = try serving.createRecord(
        project: "acme",
        name: "LOCAL",
        kind: .login,
        value: "local",
        url: "https://example.com/login",
        username: "person@example.test",
        notes: "volatile fixture note"
    )
    try serving.commit()
    #expect(writes.count == 1)
    #expect(writes[0][38] == 0 && writes[0][39] == 2)
    #expect(events == ["write", "commit"])

    let remoteCore = try servingCore(deviceID: deviceID, recipientIDs: recipients, signingKey: signingKey)
    try remoteCore.createVault(id: vaultID)
    let remote = try remoteCore.createRecord(project: "acme", name: "REMOTE", kind: .apiKey, value: "remote")
    let remoteEnvelope = try remoteCore.seal(recipientIDs: [recipients[1]])
    let merged = try serving.merge(remoteEnvelope, vaultID: vaultID)
    #expect(merged == writes[1])
    #expect(merged[38] == 0 && merged[39] == 2)
    #expect(events == ["write", "commit", "write", "commit"])
    let listedIDs = try serving.listRecords(project: "acme").map(\.id)
    let expectedIDs = [local.id, remote.id]
    #expect(listedIDs.count == expectedIDs.count)
    #expect(Set(listedIDs) == Set(expectedIDs))
    let listed = try serving.listRecords(project: "acme")
    #expect(listed.first { $0.id == local.id }?.url == "https://example.com/login")
    #expect(listed.first { $0.id == local.id }?.username == "person@example.test")
}

@Test
func diskFailureAfterSerializedMergeKeepsFloorsAndAllowsReload() throws {
    let vaultID = UUID()
    let deviceID = UUID()
    let recipientID = UUID()
    let signingKey = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 9, count: 32))
    let revisions = ServingRevisions()
    let vault = SerializedVault()
    var oldDisk = Data()
    try vault.load { _ in
        let core = try servingCore(
            deviceID: deviceID,
            recipientIDs: [recipientID],
            signingKey: signingKey,
            revisions: revisions
        )
        try core.createVault(id: vaultID)
        oldDisk = try core.seal(recipientID: recipientID)
        try core.commitPending()
        return CoreVaultServing(core: core, recipientID: recipientID) { _ in
            throw VaultCoreError.invalidBuffer
        }
    }

    let remote = try servingCore(deviceID: deviceID, recipientIDs: [recipientID], signingKey: signingKey)
    try remote.createVault(id: vaultID)
    _ = try remote.createRecord(project: "acme", name: "REMOTE", kind: .apiKey, value: "remote")
    let envelope = try remote.seal(recipientID: recipientID)
    #expect(throws: VaultCoreError.invalidBuffer) {
        _ = try vault.merge(envelope, vaultID: vaultID)
    }
    #expect(vault.status().status == .reloadRequired)
    #expect(revisions.values[vaultID] == 0)
    #expect(revisions.writerValues[vaultID]?[deviceID] == nil)
    #expect(throws: VaultCoreError.invalidBuffer) {
        _ = try vault.merge(envelope, vaultID: vaultID)
    }

    try vault.load { _ in
        let core = try servingCore(
            deviceID: deviceID,
            recipientIDs: [recipientID],
            signingKey: signingKey,
            revisions: revisions
        )
        try core.open(oldDisk, expectedVaultID: vaultID, recipientID: recipientID)
        return CoreVaultServing(core: core, recipientID: recipientID) { _ in }
    }
    #expect(vault.status().status == .ok)
    try vault.close()
}

@Test
func keychainFailureAfterRenameLeavesDurableEnvelopeOpenable() throws {
    let vaultID = UUID()
    let deviceID = UUID()
    let recipientID = UUID()
    let signingKey = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 10, count: 32))
    let revisions = ServingRevisions()
    let core = try servingCore(
        deviceID: deviceID,
        recipientIDs: [recipientID],
        signingKey: signingKey,
        revisions: revisions
    )
    try core.createVault(id: vaultID)
    let created = try core.createRecord(project: "acme", name: "CURRENT", kind: .apiKey, value: "current")
    var durable = Data()
    let serving = CoreVaultServing(core: core, recipientID: recipientID) { durable = $0 }
    revisions.failCommits = true
    #expect(throws: VaultCoreError.operation(code: 4, message: "callback failed")) {
        try serving.commit()
    }
    #expect(!durable.isEmpty)
    #expect(revisions.values[vaultID] == nil)

    revisions.failCommits = false
    let reopened = try servingCore(
        deviceID: deviceID,
        recipientIDs: [recipientID],
        signingKey: signingKey,
        revisions: revisions
    )
    try reopened.open(durable, expectedVaultID: vaultID, recipientID: recipientID)
    #expect(revisions.values[vaultID] == 1)
    #expect(try reopened.recordMetadata(id: created.id).name == "CURRENT")
}

@Test
func invalidationErasesGrantsAndUIEntryPointsRemainUnavailable() throws {
    let fixture = try BrokerFixture()
    let identities = try XPCClientIdentity(
        teamID: "ABCDE12345",
        bundleID: "com.openpass.vault",
        role: .cli
    )
    let connection = FakeConnection()
    let session = ConnectionAdmission(identity: identities, broker: fixture.broker).accept(connection)
    fixture.grant(session)
    connection.invalidationHandler?()
    let service = connection.exportedObject as! VaultConnection
    #expect(get(service).status == .denied)
    #expect(fixture.broker.requestUIExport() == .uiUnavailable)
    #expect(fixture.broker.requestUIPairing() == .uiUnavailable)
}

@Test
func agentUsesSessionGrantAndRejectsInvalidRoutesWithoutTransport() throws {
    let fixture = try BrokerFixture()
    try fixture.broker.vault.configureGitHub(project: "acme", record: "TOKEN")
    let (service, session) = fixture.broker.makeConnection(role: .mcp)
    let arguments = ["owner": "acme", "repo": "vault"]
    let request = VaultAgentRequest(service: "github", operation: "issues.list", arguments: arguments)
    #expect(response { service.agent(request, reply: $0) }.status == .denied)
    #expect(fixture.core.agentCalls == 0)

    fixture.grant(session, expiry: 200)
    fixture.clock.value = 200
    #expect(response { service.agent(request, reply: $0) }.status == .grantExpired)
    #expect(fixture.core.agentCalls == 0)
    fixture.clock.value = 100
    let allowed = response { service.agent(request, reply: $0) }
    #expect(allowed.status == .ok)
    #expect(allowed.httpStatus == 200)
    #expect(allowed.body == "sanitized")
    #expect(fixture.core.agentCalls == 1)

    let other = VaultAgentRequest(service: "github", operation: "unknown", arguments: arguments)
    #expect(response { service.agent(other, reply: $0) }.status == .denied)
    let injected = VaultAgentRequest(
        service: "github",
        operation: "issues.list",
        arguments: arguments.merging(["url": "https://invalid.example"]) { _, _ in fatalError() }
    )
    #expect(response { service.agent(injected, reply: $0) }.status == .denied)
    #expect(fixture.core.agentCalls == 1)
}

@Test
func serializedVaultCreatesUsesReloadsAndClosesRealCoresOnOneThread() throws {
    let vaultID = UUID()
    let deviceID = UUID()
    let recipientID = UUID()
    let signingKey = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 11, count: 32))
    let vault = SerializedVault()
    for _ in 0..<64 {
        try vault.load { _ in
            let core = try servingCore(
                deviceID: deviceID,
                recipientIDs: [recipientID],
                signingKey: signingKey
            )
            try core.createVault(id: vaultID)
            return CoreVaultServing(core: core, recipientID: recipientID) { _ in }
        }
        try vault.configureGitHub(project: "acme", record: "TOKEN")
        #expect(vault.status().status == .ok)
    }
    try vault.close()
}

@Test
func nestedExecutorCallsRunInlineOnWorker() throws {
    let executor = VaultCoreExecutor()
    let result = try executor.sync { () throws -> Int in
        #expect(executor.isWorkerThread)
        let first = executor.sync { 20 }
        let second = try executor.sync { () throws -> Int in
            #expect(executor.isWorkerThread)
            return first + 1
        }
        return try executor.sync { () throws -> Int in second + 1 }
    }
    #expect(result == 22)
    executor.shutdown()
    executor.shutdown()
}

private final class SerializedVaultReleaseBox: @unchecked Sendable {
    var value: SerializedVault?
    weak var weakValue: SerializedVault?
}

@Test
func finalSerializedVaultReleaseOnWorkerCompletesDeinitAndThreadExit() {
    let deinitialized = DispatchSemaphore(value: 0)
    let exited = DispatchSemaphore(value: 0)
    let box = SerializedVaultReleaseBox()
    let executor: VaultCoreExecutor
    do {
        let vault = SerializedVault()
        box.value = vault
        box.weakValue = vault
        executor = vault.executor
    }
    DispatchQueue.global().async {
        executor.waitUntilFinished()
        exited.signal()
    }
    #expect(executor.enqueue {
        box.value = nil
        deinitialized.signal()
    })
    #expect(deinitialized.wait(timeout: .now() + 2) == .success)
    #expect(box.weakValue == nil)
    #expect(exited.wait(timeout: .now() + 2) == .success)
    executor.shutdown()
}

@Test
func approvalMintsOnlyConfirmedSessionFieldAndEpochGrant() throws {
    let fixture = try BrokerFixture()
    let (service, session) = fixture.connection()
    let (other, _) = fixture.connection()
    var replies: [VaultReply] = []
    let canary = "OPENPASS-PENDING-SECRET-23c841c2"
    service.requestGrant(VaultKeyRequest(project: "acme", key: "TOKEN")) { replies.append($0) }
    let request = try #require(fixture.broker.approvals.pendingRequest)
    #expect(replies.isEmpty)
    #expect(request.sessionID == session.id)
    #expect(request.role == .cli)
    #expect(request.project == "acme")
    #expect(request.key == "TOKEN")
    #expect(request.duration == .fiveMinutes)
    #expect(request.epoch == fixture.broker.vault.snapshot().epoch)
    #expect(request.deadline == 160)
    #expect(!String(reflecting: request).contains(canary))

    #expect(fixture.broker.approveGrant(id: request.id, duration: .oneMinute) == .ok)
    #expect(replies.map(\.status) == [.ok])
    #expect(fixture.broker.approveGrant(id: request.id, duration: .oneMinute) == .denied)
    #expect(replies.count == 1)
    #expect(get(service).status == .notFound)
    #expect(get(other).status == .denied)
    fixture.clock.value = 160
    #expect(get(service).status == .grantExpired)
}

@Test
func grantExpiryReplacementDismissalAndDisconnectCompleteExactlyOnce() throws {
    let fixture = try BrokerFixture()
    let (first, firstSession) = fixture.connection()
    var firstReplies: [VaultReply] = []
    first.requestGrant(VaultKeyRequest(project: "acme", key: "FIRST")) { firstReplies.append($0) }
    let replaced = try #require(fixture.broker.approvals.pendingRequest)
    let (second, _) = fixture.connection()
    var secondReplies: [VaultReply] = []
    second.requestGrant(VaultKeyRequest(project: "acme", key: "SECOND")) { secondReplies.append($0) }
    #expect(firstReplies.map(\.status) == [.denied])
    #expect(fixture.broker.approveGrant(id: replaced.id, duration: .oneMinute) == .denied)
    #expect(firstReplies.count == 1)

    let dismissed = try #require(fixture.broker.approvals.pendingRequest)
    fixture.broker.approvals.dismiss(id: dismissed.id)
    fixture.broker.approvals.dismiss(id: dismissed.id)
    #expect(secondReplies.map(\.status) == [.denied])
    #expect(fixture.broker.approveGrant(id: dismissed.id, duration: .oneMinute) == .denied)
    #expect(secondReplies.count == 1)
    #expect(get(second, key: "SECOND").status == .denied)

    first.requestGrant(VaultKeyRequest(project: "acme", key: "FIRST")) { firstReplies.append($0) }
    let disconnected = try #require(fixture.broker.approvals.pendingRequest)
    fixture.broker.end(firstSession)
    _ = fixture.broker.approveGrant(id: disconnected.id, duration: .oneMinute)
    fixture.broker.approvals.deny(id: disconnected.id)
    #expect(firstReplies.map(\.status) == [.denied, .denied])
}

@Test
func staleDeadlineLockAndReloadCannotAuthorizePrompt() throws {
    let fixture = try BrokerFixture()
    let (service, _) = fixture.connection()
    var replies: [VaultReply] = []
    service.requestGrant(VaultKeyRequest(project: "acme", key: "TOKEN")) { replies.append($0) }
    let expired = try #require(fixture.broker.approvals.pendingRequest)
    fixture.clock.value = expired.deadline
    #expect(fixture.broker.approveGrant(id: expired.id, duration: .oneMinute) == .grantExpired)
    #expect(replies.map(\.status) == [.grantExpired])
    #expect(get(service).status == .denied)

    fixture.clock.value = 100
    service.requestGrant(VaultKeyRequest(project: "acme", key: "TOKEN")) { replies.append($0) }
    let locked = try #require(fixture.broker.approvals.pendingRequest)
    _ = fixture.broker.lock()
    #expect(replies.last?.status == .denied)
    #expect(fixture.broker.approveGrant(id: locked.id, duration: .oneMinute) == .denied)
    #expect(replies.count == 2)

    try fixture.load()
    service.requestGrant(VaultKeyRequest(project: "acme", key: "TOKEN")) { replies.append($0) }
    let stale = try #require(fixture.broker.approvals.pendingRequest)
    try fixture.load()
    #expect(replies.last?.status == .denied)
    #expect(fixture.broker.approveGrant(id: stale.id, duration: .oneMinute) == .denied)
    #expect(get(service).status == .denied)
}

@Test
func approvalRejectsForgedRoleAndSessionFields() throws {
    let fixture = try BrokerFixture()
    let (_, realSession) = fixture.connection()
    let (_, otherSession) = fixture.broker.makeConnection(role: .native)
    let snapshot = fixture.broker.vault.snapshot()
    let request = VaultGrantRequest(
        id: UUID(),
        sessionID: otherSession.id,
        role: .native,
        project: "acme",
        key: "TOKEN",
        duration: .oneMinute,
        epoch: snapshot.epoch,
        deadline: 160
    )
    #expect(fixture.broker.vault.approveGrant(request: request, session: otherSession, now: 100) == .denied)
    let (_, competingSession) = fixture.connection()
    let mismatched = VaultGrantRequest(
        id: request.id,
        sessionID: competingSession.id,
        role: .cli,
        project: "acme",
        key: "TOKEN",
        duration: .oneMinute,
        epoch: snapshot.epoch,
        deadline: 160
    )
    #expect(fixture.broker.vault.approveGrant(request: mismatched, session: realSession, now: 100) == .denied)
    #expect(fixture.broker.grants.decision(session: realSession.id, project: "acme", key: "TOKEN") == .recordDenied)
    #expect(fixture.broker.grants.decision(session: competingSession.id, project: "acme", key: "TOKEN") == .recordDenied)
    let boundRequest = VaultGrantRequest(
        id: request.id,
        sessionID: realSession.id,
        role: .cli,
        project: "other",
        key: "OTHER",
        duration: .oneMinute,
        epoch: snapshot.epoch,
        deadline: 160
    )
    #expect(fixture.broker.vault.approveGrant(request: boundRequest, session: realSession, now: 100) == .ok)
    #expect(fixture.broker.grants.decision(session: realSession.id, project: "other", key: "OTHER") == .allowed)
    #expect(fixture.broker.grants.decision(session: realSession.id, project: "acme", key: "TOKEN") == .recordDenied)
}

@Test
func ownerPaletteReadsAllMetadataAndOneSecretWithoutClientGrants() throws {
    let fixture = try BrokerFixture()
    let id = UUID()
    let otherID = UUID()
    let canary = "OPENPASS-PALETTE-CANARY-c48c6687"
    fixture.core.installLogin(
        id: id,
        project: "acme",
        name: "TOKEN",
        username: "person@example.test",
        url: "https://example.test",
        value: canary
    )
    fixture.core.installLogin(
        id: otherID,
        project: "other",
        name: "OTHER",
        username: "other@example.test",
        url: "https://other.test",
        value: "other fixture value"
    )
    let palette = fixture.broker.vault.paletteMetadata()
    #expect(palette.status == .ok)
    #expect(Set(palette.metadata.map(\.id)) == Set([id, otherID]))
    var copied = ""
    #expect(fixture.broker.vault.withPaletteSecret(id: id) { bytes in
        copied = String(decoding: bytes, as: UTF8.self)
    }.status == .ok)
    #expect(copied == canary)
    #expect(!String(reflecting: palette).contains(canary))

    let (cli, session) = fixture.connection()
    #expect(get(cli).status == .denied)
    #expect(fixture.broker.grants.decision(session: session.id, project: "acme", key: "TOKEN") == .recordDenied)
    _ = fixture.broker.lock()
    #expect(fixture.broker.vault.paletteMetadata().status == .locked)
    copied = ""
    #expect(fixture.broker.vault.withPaletteSecret(id: id) { bytes in
        copied = String(decoding: bytes, as: UTF8.self)
    }.status == .locked)
    #expect(copied.isEmpty)
}

private final class FakeConnection: XPCConnectionManaging {
    var events: [String] = []
    var requirement: String?

    var exportedInterface: NSXPCInterface? {
        didSet { events.append("interface") }
    }
    var exportedObject: Any? {
        didSet { events.append("object") }
    }
    var interruptionHandler: (() -> Void)? {
        didSet { events.append("interruption") }
    }
    var invalidationHandler: (() -> Void)? {
        didSet { events.append("invalidation") }
    }

    func setCodeSigningRequirement(_ requirement: String) {
        self.requirement = requirement
        events.append("requirement")
    }

    func activate() {
        events.append("activate")
    }
}
