import Foundation
import Testing
@testable import VaultProtocol
@testable import VaultCoreFFI
@testable import VaultBrokerCore

private final class TestClock: VaultClock {
    var value: UInt64 = 100

    func now() throws -> UInt64 { value }
}

private struct CanaryFailure: Error, CustomStringConvertible {
    let description: String
}

private final class MockVault: VaultServing {
    private struct Record {
        var metadata: VaultRecordMetadata
        var value: String
    }

    private let authorization: any VaultAuthorization
    private var records: [Record] = []
    private var revision: UInt64 = 0
    private(set) var commitCount = 0
    private(set) var closed = false
    var failUpdate: (any Error)?
    var failCommit: (any Error)?

    init(authorization: any VaultAuthorization) {
        self.authorization = authorization
    }

    func createRecord(
        project: String,
        name: String,
        kind: VaultSecretKind,
        value: String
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
                url: nil,
                username: nil,
                modified: 100,
                revision: revision
            ),
            value: value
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
                now: 100
            ) {
            case .allowed: output.append(record.metadata)
            case .grantExpired: throw VaultCoreError.operation(code: 19, message: "expired")
            case .projectDenied, .recordDenied: continue
            }
        }
        return output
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

    func commit() throws {
        if let failCommit { throw failCommit }
        commitCount += 1
    }

    func close() throws {
        closed = true
    }

    private func require(project: String, key: String) throws {
        switch try authorization.authorize(project: project, name: key, now: 100) {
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
        try broker.vault.load { authorization in
            self.loads += 1
            let core = MockVault(authorization: authorization)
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

private func response(_ operation: (@escaping (VaultReply) -> Void) -> Void) -> VaultReply {
    var output: VaultReply?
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

    let identities = try XPCClientIdentities(
        teamID: "ABCDE12345",
        cliBundleID: "com.openpass.vault",
        mcpBundleID: "com.openpass.mcp",
        nativeHostBundleID: "com.openpass.native"
    )
    let admission = ConnectionAdmission(identities: identities, broker: fixture.broker)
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
    let identities = try XPCClientIdentities(
        teamID: "ABCDE12345",
        cliBundleID: "com.openpass.vault",
        mcpBundleID: "com.openpass.mcp",
        nativeHostBundleID: "com.openpass.native"
    )
    let connection = FakeConnection()
    ConnectionAdmission(identities: identities, broker: fixture.broker).accept(connection)
    #expect(connection.events.first == "requirement")
    #expect(connection.events.last == "activate")
    #expect(connection.events.firstIndex(of: "requirement")! < connection.events.firstIndex(of: "activate")!)
    #expect(identities.requirement.contains("certificate leaf[subject.OU] = \"ABCDE12345\""))
    #expect(identities.requirement.contains("identifier \"com.openpass.vault\""))
    #expect(!identities.requirement.contains("pid"))
    #expect(!identities.requirement.contains("path"))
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
func invalidationErasesGrantsAndUIEntryPointsRemainUnavailable() throws {
    let fixture = try BrokerFixture()
    let identities = try XPCClientIdentities(
        teamID: "ABCDE12345",
        cliBundleID: "com.openpass.vault",
        mcpBundleID: "com.openpass.mcp",
        nativeHostBundleID: "com.openpass.native"
    )
    let connection = FakeConnection()
    let session = ConnectionAdmission(identities: identities, broker: fixture.broker).accept(connection)
    fixture.grant(session)
    connection.invalidationHandler?()
    let service = connection.exportedObject as! VaultConnection
    #expect(get(service).status == .denied)
    #expect(fixture.broker.requestUIGrant(project: "acme", key: "TOKEN", expiresAt: 200) == .uiUnavailable)
    #expect(fixture.broker.requestUIExport() == .uiUnavailable)
    #expect(fixture.broker.requestUIPairing() == .uiUnavailable)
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
