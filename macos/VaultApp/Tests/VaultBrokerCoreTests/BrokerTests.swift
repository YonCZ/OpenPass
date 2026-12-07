import CryptoKit
import Foundation
import LocalAuthentication
import Testing
@testable import VaultProtocol
@testable import VaultCoreFFI
@testable import VaultBrokerCore

private let ffiFixtureIsolationEnabled: Bool = {
    guard let archive = ProcessInfo.processInfo.environment["OPENPASS_FFI_FIXTURE_ARCHIVE"] else {
        return false
    }
    return (archive as NSString).isAbsolutePath
}()

private final class TestClock: VaultClock {
    var value: UInt64 = 100

    func now() throws -> UInt64 { value }
}

private final class OperationConsumeRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private(set) var approved = 0
    private(set) var denied = 0

    func record(_ result: OperationGrantStore.ConsumeResult) {
        lock.lock()
        switch result {
        case .approved: approved += 1
        case .denied, .expired: denied += 1
        }
        lock.unlock()
    }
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
    revisions: ServingRevisions = ServingRevisions(),
    authorization: (any VaultAuthorization)? = nil
) throws -> VaultCore {
    let providers: [(UUID, any HybridCryptography)] = recipientIDs.map { ($0, ServingHybrid()) }
    return try VaultCore(
        deviceID: deviceID,
        hybrid: HybridCryptographyRegistry(providers: providers),
        writers: ServingWriters(signingKey: signingKey),
        authorization: authorization ?? ServingAuthorization(),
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
        var deleted = false
    }

    private let authorization: any VaultAuthorization
    private let clock: TestClock
    private var records: [Record] = []
    private var revision: UInt64 = 0
    private var agentBindings: [String: VaultAgentBinding] = [:]
    private var restOrigins: [String: String] = [:]
    private(set) var auditURL: URL?
    private(set) var commitCount = 0
    private(set) var agentCalls = 0
    private(set) var agentInjectedCalls = 0
    private(set) var closed = false
    var failUpdate: (any Error)?
    var failCommit: (any Error)?
    var failAgent: (any Error)?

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
        for record in records where record.metadata.project == project && !record.deleted {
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
        try records.filter { !$0.metadata.name.isEmpty && !$0.deleted }.map { record in
            try require(project: record.metadata.project, key: record.metadata.name)
            return record.metadata
        }
    }

    func installRecord(
        project: String,
        name: String,
        kind: VaultSecretKind,
        value: String,
        url: String? = nil,
        username: String? = nil,
        notes: String = "",
        deleted: Bool = false
    ) {
        records.append(Record(
            metadata: VaultRecordMetadata(
                id: UUID(),
                project: project,
                name: name,
                kind: kind,
                url: url,
                username: username,
                modified: 100,
                revision: 0
            ),
            value: value,
            notes: notes,
            deleted: deleted
        ))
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
        agentBindings["github"] = VaultAgentBinding(
            service: "github",
            project: project,
            records: [record]
        )
    }

    func configureRest(alias: String, origin: String, project: String) throws {
        guard origin == "https://abcdefghijklmnopqrst.supabase.co" ||
                origin == "https://tsrqponmlkjihgfedcba.supabase.co"
        else { throw VaultCoreError.operation(code: 1, message: "invalid argument") }
        guard agentBindings[alias] == nil else {
            throw VaultCoreError.operation(code: 9, message: "invalid state")
        }
        agentBindings[alias] = VaultAgentBinding(
            service: alias,
            project: project,
            records: VaultAgentBinding.restRecordNames
        )
        restOrigins[alias] = origin
    }

    func agentBinding(service: String) -> VaultAgentBinding? {
        agentBindings[service]
    }

    func agentPlan(
        service: String,
        method: String,
        path: String,
        headers: [String: String],
        body: String?
    ) throws -> VaultAgentRequestPlan {
        guard let binding = agentBindings[service], method == "GET", body == nil,
              !path.contains("url="), !path.contains("origin="),
              !path.contains("project="), !path.contains("record=")
        else { throw VaultCoreError.operation(code: 29, message: "denied") }
        let origin: String
        let operation: String
        if binding.records.count > 1 {
            guard service == binding.service,
                  path.hasPrefix("/rest/v1/people"),
                  let configuredOrigin = restOrigins[service],
                  headers == [
                      "apikey": "${SUPABASE_KEY}",
                      "authorization": "Bearer ${SUPABASE_KEY}",
                  ]
            else { throw VaultCoreError.operation(code: 29, message: "denied") }
            origin = configuredOrigin
            operation = "rest.read"
        } else {
            guard service == "github",
                  path.hasPrefix("/repos/acme/vault/issues"),
                  binding.records.count == 1,
                  headers["accept"] == "application/vnd.github+json",
                  headers["authorization"] == "Bearer ${\(binding.records[0])}",
                  headers["user-agent"] == "openpass-agent",
                  headers["x-github-api-version"] == "2022-11-28"
            else { throw VaultCoreError.operation(code: 29, message: "denied") }
            origin = "https://api.github.com"
            operation = "issues.list"
        }
        var canonical = Data("\(service)\0\(operation)\0\(origin)\0\(path)\0\(method)".utf8)
        for record in binding.records {
            canonical.append(Data("\(binding.project)\0\(record)".utf8))
        }
        for name in headers.keys.sorted() {
            canonical.append(Data("\(name)\0\(headers[name] ?? "")".utf8))
        }
        canonical.append(Data([body == nil ? 0 : 1]))
        if let body { canonical.append(Data(body.utf8)) }
        let digest = Data(SHA256.hash(data: canonical))
        return VaultAgentRequestPlan(
            service: service,
            operation: operation,
            origin: origin,
            target: path,
            method: method,
            records: binding.records.map {
                VaultAgentRecordBinding(project: binding.project, record: $0)
            },
            headersDigest: digest,
            bodyDigest: digest,
            requestDigest: digest
        )
    }

    func agentRequest(
        service: String,
        method: String,
        path: String,
        headers: [String: String],
        body: String?
    ) throws -> VaultAgentResponse {
        guard let binding = agentBindings[service], method == "GET", body == nil,
              !path.contains("url="), !path.contains("origin="),
              !path.contains("project="), !path.contains("record=")
        else { throw VaultCoreError.operation(code: 29, message: "denied") }
        if binding.records.count > 1 {
            guard service == binding.service,
                  path.hasPrefix("/rest/v1/people"),
                  restOrigins[service] != nil,
                  headers == [
                      "apikey": "${SUPABASE_KEY}",
                      "authorization": "Bearer ${SUPABASE_KEY}",
                  ]
            else { throw VaultCoreError.operation(code: 29, message: "denied") }
            for record in VaultAgentBinding.restRecordNames {
                try require(project: binding.project, key: record)
            }
        } else {
            guard service == "github",
                  path.hasPrefix("/repos/acme/vault/issues"),
                  binding.records.count == 1,
                  headers["accept"] == "application/vnd.github+json",
                  headers["authorization"] == "Bearer ${\(binding.records[0])}",
                  headers["user-agent"] == "openpass-agent",
                  headers["x-github-api-version"] == "2022-11-28"
            else { throw VaultCoreError.operation(code: 29, message: "denied") }
            try require(project: binding.project, key: binding.records[0])
        }
        agentCalls += 1
        if let failAgent { throw failAgent }
        return VaultAgentResponse(status: 200, body: "sanitized")
    }

    func agentInjectedUseOnce(
        plan: VaultAgentRequestPlan,
        service: String,
        method: String,
        path: String,
        headers: [String: String],
        body: String?,
        project: String,
        record: String,
        secretBytes: NSMutableData
    ) throws -> VaultAgentResponse {
        defer {
            secretBytes.resetBytes(in: NSRange(location: 0, length: secretBytes.length))
            secretBytes.length = 0
        }
        guard let binding = agentBindings[service],
              plan == (try agentPlan(
                  service: service,
                  method: method,
                  path: path,
                  headers: headers,
                  body: body
              )),
              plan.records.contains(VaultAgentRecordBinding(project: project, record: record)),
              NSString(bytes: secretBytes.bytes, length: secretBytes.length, encoding: NSUTF8StringEncoding) != nil
        else { throw VaultCoreError.operation(code: 29, message: "denied") }
        if binding.records.count > 1 {
            guard record == "SUPABASE_KEY" else {
                throw VaultCoreError.operation(code: 29, message: "denied")
            }
            try require(project: binding.project, key: "SUPABASE_URL")
        }
        try require(project: project, key: record)
        agentCalls += 1
        agentInjectedCalls += 1
        if let failAgent { throw failAgent }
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

    init(workspaceProfileStorage: (any WorkspaceProfileDataStoring)? = nil) throws {
        broker = VaultBroker(clock: clock, workspaceProfileStorage: workspaceProfileStorage)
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

    func grant(
        _ session: ConnectionSession,
        project: String = "acme",
        key: String = "TOKEN",
        service: String? = nil,
        expiry: UInt64 = 200
    ) {
        broker.injectGrant(
            session: session,
            project: project,
            key: key,
            service: service,
            expiresAt: expiry
        )
    }

    func metadataGrant(_ session: ConnectionSession, project: String = "acme", expiry: UInt64 = 200) {
        broker.injectMetadataGrant(session: session, project: project, expiresAt: expiry)
    }
}

private func response<T>(_ operation: (@escaping (T) -> Void) -> Void) -> T {
    var output: T?
    operation { output = $0 }
    return output!
}

private func approveAgent(
    _ fixture: BrokerFixture,
    _ service: VaultConnection,
    request: VaultAgentRequest
) throws -> UUID {
    var grant: VaultAgentGrantReply?
    service.requestAgentGrant(request) { grant = $0 }
    let pending = try #require(fixture.broker.approvals.pendingRequest)
    #expect(pending.duration == .oneMinute)
    #expect(fixture.broker.approveGrant(id: pending.id, duration: .fiveMinutes) == .ok)
    let approved = try #require(grant)
    #expect(approved.status == .ok)
    #expect(approved.approvalID == pending.id)
    return try #require(approved.approvalID)
}

private func executeAgent(
    _ service: VaultConnection,
    _ request: VaultAgentRequest,
    approvalID: UUID? = nil
) -> VaultAgentReply {
    response { service.agent(request, approvalID: approvalID.map { $0 as NSUUID }, reply: $0) }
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

private func removeRecord(
    _ service: VaultConnection,
    project: String = "acme",
    key: String = "TOKEN"
) -> VaultReply {
    response { service.remove(VaultKeyRequest(project: project, key: key), reply: $0) }
}

private func search(
    _ service: VaultConnection,
    project: String = "acme",
    query: String
) -> VaultSearchReply {
    response { service.search(VaultSearchRequest(project: project, query: query), reply: $0) }
}

@Test
func searchIsLiteralSortedRedactedAndBounded() throws {
    let fixture = try BrokerFixture()
    let (service, session) = fixture.broker.makeConnection(role: .mcp)
    let canary = "OPENPASS-SEARCH-VALUE-6c35db68"
    for index in [33] + Array(0..<35) {
        fixture.core.installRecord(
            project: "acme",
            name: String(format: "MATCH_%02d", index),
            kind: index.isMultiple(of: 2) ? .env : .apiKey,
            value: "\(canary)-\(index)",
            url: "https://\(index).example.test",
            username: "user\(index)@example.test",
            notes: "private note \(index)"
        )
    }
    fixture.core.installRecord(
        project: "acme",
        name: "MATCH_DELETED",
        kind: .note,
        value: canary,
        deleted: true
    )
    fixture.core.installRecord(project: "acme", name: "match_LOWERCASE", kind: .env, value: canary)
    fixture.core.installRecord(project: "other", name: "MATCH_OTHER", kind: .env, value: canary)

    #expect(search(service, query: "MATCH").status == .denied)
    fixture.metadataGrant(session)
    let reply = search(service, query: "MATCH")
    #expect(reply.status == .ok)
    #expect(reply.records.count == 32)
    #expect(reply.truncated)
    #expect(reply.records.map(\.name) == (0..<32).map { String(format: "MATCH_%02d", $0) })
    #expect(reply.records.allSatisfy { $0.project == "acme" })
    #expect(!String(reflecting: reply).contains(canary))
    #expect(!String(reflecting: reply).contains("example.test"))
    #expect(!String(reflecting: reply).contains("private note"))
    #expect(search(service, query: "match").records.map(\.name) == ["match_LOWERCASE"])
    #expect(search(service, query: "MATCH.*").records.isEmpty)
    let projectMatch = search(service, query: "acme")
    #expect(projectMatch.records.count == 32)
    #expect(projectMatch.truncated)
    #expect(search(service, query: "").status == .invalidRequest)
    #expect(search(service, project: "other", query: "MATCH").status == .denied)
    #expect(search(service, project: "missing", query: "MATCH").status == .denied)
}

@Test
func metadataApprovalCannotMutateOrAuthorizeTransportAndIsNotPromoted() throws {
    let fixture = try BrokerFixture()
    try fixture.broker.vault.configureGitHub(project: "acme", record: "TOKEN")
    fixture.core.installRecord(project: "acme", name: "TOKEN", kind: .apiKey, value: "fixture value")
    let (service, session) = fixture.broker.makeConnection(role: .mcp)
    fixture.metadataGrant(session)
    #expect(search(service, query: "TOKEN").records.map(\.name) == ["TOKEN"])
    #expect(set(service, "replacement").status == .denied)
    let agent = VaultAgentRequest(
        service: "github",
        operation: "issues.list",
        arguments: ["owner": "acme", "repo": "vault"]
    )
    #expect(executeAgent(service, agent).status == .denied)
    #expect(fixture.core.agentCalls == 0)

    let approvalID = try approveAgent(fixture, service, request: agent)
    #expect(executeAgent(service, agent, approvalID: approvalID).status == .ok)
    #expect(executeAgent(service, agent, approvalID: approvalID).status == .denied)
    #expect(fixture.core.agentCalls == 1)
    #expect(search(service, query: "TOKEN").status == .ok)
}

@Test
func metadataApprovalIsBoundedSingleUseAndExpiresWithoutProjectDisclosure() throws {
    let fixture = try BrokerFixture()
    let (service, _) = fixture.broker.makeConnection(role: .mcp)
    var replies: [VaultReply] = []
    #expect(search(service, project: "missing", query: "NONE").status == .denied)
    #expect(search(service, project: "acme", query: "NONE").status == .denied)

    service.requestMetadataGrant("acme") { replies.append($0) }
    let excessive = try #require(fixture.broker.approvals.pendingRequest)
    #expect(excessive.capability == .metadataSearch(project: "acme"))
    #expect(excessive.duration == .fiveMinutes)
    #expect(excessive.deadline == 160)
    #expect(fixture.broker.approveGrant(id: excessive.id, duration: .fifteenMinutes) == .denied)
    #expect(replies.map(\.status) == [.denied])

    service.requestMetadataGrant("acme") { replies.append($0) }
    let request = try #require(fixture.broker.approvals.pendingRequest)
    #expect(fixture.broker.approveGrant(id: request.id, duration: .fiveMinutes) == .ok)
    #expect(fixture.broker.approveGrant(id: request.id, duration: .fiveMinutes) == .denied)
    #expect(replies.map(\.status) == [.denied, .ok])
    #expect(search(service, query: "NONE").status == .ok)
    #expect(search(service, project: "missing", query: "NONE").status == .denied)
    fixture.clock.value = 400
    #expect(search(service, query: "NONE").status == .denied)
    #expect(search(service, project: "missing", query: "NONE").status == .denied)
}

@Test
func metadataGrantsClearOnLockReloadAndDisconnect() throws {
    let fixture = try BrokerFixture()
    let identity = try XPCClientIdentity(
        teamID: "ABCDE12345",
        bundleID: "com.openpass.mcp",
        role: .mcp
    )
    let connection = FakeConnection()
    let session = try acceptTestConnection(identity: identity, broker: fixture.broker, connection: connection)
    let service = connection.exportedObject as! VaultConnection
    fixture.metadataGrant(session)
    #expect(search(service, query: "NONE").status == .ok)
    connection.interruptionHandler?()
    #expect(search(service, query: "NONE").status == .denied)

    let (reloaded, reloadedSession) = fixture.broker.makeConnection(role: .mcp)
    fixture.metadataGrant(reloadedSession)
    _ = fixture.broker.lock()
    #expect(search(reloaded, query: "NONE").status == .locked)
    try fixture.load()
    #expect(search(reloaded, query: "NONE").status == .denied)
}

@Test
func legacyServiceGrantNeverSkipsAgentApprovalOrPermitsTransport() throws {
    let fixture = try BrokerFixture()
    try fixture.broker.vault.configureGitHub(project: "acme", record: "TOKEN")
    let (service, session) = fixture.broker.makeConnection(role: .mcp)
    fixture.grant(session, service: "github")
    let request = VaultAgentRequest(
        service: "github",
        operation: "issues.list",
        arguments: ["owner": "acme", "repo": "vault"]
    )
    #expect(executeAgent(service, request).status == .denied)
    #expect(fixture.core.agentCalls == 0)
    var grant: VaultAgentGrantReply?
    service.requestAgentGrant(request) { grant = $0 }
    #expect(grant == nil)
    #expect(fixture.broker.approvals.pendingRequest != nil)
    fixture.metadataGrant(session)
    #expect(search(service, query: "TOKEN").status == .ok)
}

@Test
func grantsAreExactAndNeverCrossConnections() throws {
    let fixture = try BrokerFixture()
    let (first, firstSession) = fixture.connection()
    let (second, secondSession) = fixture.connection()
    fixture.grant(firstSession)
    fixture.grant(secondSession, key: "OTHER")
    #expect(set(first, "first").mutation?.revision == 1)
    #expect(removeRecord(first).mutation?.revision == 2)
    #expect(removeRecord(second).status == .denied)
    #expect(removeRecord(second, key: "OTHER").status == .notFound)
    #expect(removeRecord(first, key: "OTHER").status == .denied)
    #expect(removeRecord(first, project: "other").status == .denied)
    #expect(set(second, "other", key: "OTHER").mutation?.revision == 3)
    #expect(removeRecord(second, key: "OTHER").mutation?.revision == 4)
    #expect(set(first, "updated").mutation?.revision == 5)
    #expect(fixture.loads == 1)
}

@Test
func expiryRevocationLockAndReconnectDenyGrants() throws {
    let fixture = try BrokerFixture()
    let (service, session) = fixture.connection()
    fixture.grant(session, expiry: 100)
    #expect(removeRecord(service).status == .grantExpired)
    fixture.clock.value = 99
    #expect(removeRecord(service).status == .notFound)
    fixture.broker.grants.revoke(session: session.id, project: "acme", key: "TOKEN")
    #expect(removeRecord(service).status == .denied)

    fixture.grant(session)
    _ = response { service.lock(reply: $0) }
    fixture.clock.value = 100
    #expect(removeRecord(service).status == .locked)
    try fixture.load()
    #expect(removeRecord(service).status == .denied)

    let identities = try XPCClientIdentity(
        teamID: "ABCDE12345",
        bundleID: "com.openpass.vault",
        role: .cli
    )
    let admission = ConnectionAdmission(
        identity: identities,
        broker: fixture.broker,
        peerValidator: AcceptedTestPeer()
    )
    let old = FakeConnection()
    let oldSession = try #require(admission.accept(old))
    fixture.grant(oldSession)
    let oldService = old.exportedObject as! VaultConnection
    #expect(removeRecord(oldService).status == .notFound)
    old.interruptionHandler?()
    #expect(removeRecord(oldService).status == .denied)

    let reconnected = FakeConnection()
    _ = admission.accept(reconnected)
    let newService = reconnected.exportedObject as! VaultConnection
    #expect(removeRecord(newService).status == .denied)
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
    ConnectionAdmission(
        identity: identities,
        broker: fixture.broker,
        peerValidator: AcceptedTestPeer()
    ).accept(connection)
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
        (.mcp, "com.openpass.mcp")
    ] {
        let identity = try XPCClientIdentity(teamID: "ABCDE12345", bundleID: bundleID, role: role)
        #expect(identity.requirement == "anchor apple generic and certificate leaf[subject.OU] = \"ABCDE12345\" and identifier \"\(bundleID)\"")
        #expect(!identity.requirement.contains(" or "))
        #expect(!identity.requirement.contains("pid"))
        #expect(!identity.requirement.contains("path"))
        let connection = FakeConnection()
        let session = try acceptTestConnection(identity: identity, broker: fixture.broker, connection: connection)
        #expect(session.role == role)
        #expect(connection.events.first == "requirement")
        #expect(connection.events.last == "activate")
    }

    let (cli, cliSession) = fixture.broker.makeConnection(role: .cli)
    fixture.grant(cliSession)
    let mcp = fixture.broker.makeConnection(role: .mcp).0
    #expect(removeRecord(mcp).status == .denied)
    #expect(response {
        mcp.requestGrant(VaultKeyRequest(project: "acme", key: "TOKEN"), reply: $0)
    }.status == .uiUnavailable)
    #expect(fixture.broker.approvals.pendingRequest == nil)
    let agent = VaultAgentRequest(service: "github", operation: "issues.list")
    #expect(executeAgent(cli, agent).status == .denied)
    #expect(response { mcp.set(
        VaultSetRequest(project: "acme", key: "TOKEN", kind: .apiKey, value: Data()),
        reply: $0
    ) }.status == .denied)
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
    let palette = fixture.broker.vault.paletteMetadata()
    #expect(palette.metadata.first?.revision == 1)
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
    #expect(removeRecord(service).status == .reloadRequired)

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
    let session = try acceptTestConnection(identity: identities, broker: fixture.broker, connection: connection)
    fixture.grant(session)
    connection.invalidationHandler?()
    let service = connection.exportedObject as! VaultConnection
    #expect(removeRecord(service).status == .denied)
    #expect(fixture.broker.requestUIExport() == .uiUnavailable)
    #expect(fixture.broker.requestUIPairing() == .uiUnavailable)
}

@Test
func agentConsumesOneExactPlanAndRejectsDivergentRequestsWithoutTransport() throws {
    let fixture = try BrokerFixture()
    try fixture.broker.vault.configureGitHub(project: "acme", record: "TOKEN")
    let (service, session) = fixture.broker.makeConnection(role: .mcp)
    let request = VaultAgentRequest(
        service: "github",
        operation: "issues.list",
        arguments: ["owner": "acme", "repo": "vault"]
    )
    #expect(executeAgent(service, request).status == .denied)
    fixture.grant(session, service: "github", expiry: 100)
    fixture.clock.value = 100
    #expect(executeAgent(service, request).status == .denied)
    #expect(fixture.core.agentCalls == 0)

    fixture.clock.value = 100
    let approvalID = try approveAgent(fixture, service, request: request)
    let divergent = VaultAgentRequest(
        service: "github",
        operation: "issues.list",
        arguments: ["owner": "acme", "repo": "vault", "per_page": "1"]
    )
    #expect(executeAgent(service, divergent, approvalID: approvalID).status == .denied)
    #expect(fixture.core.agentCalls == 0)
    let allowed = executeAgent(service, request, approvalID: approvalID)
    #expect(allowed.status == .ok)
    #expect(allowed.httpStatus == 200)
    #expect(allowed.body == "sanitized")
    #expect(executeAgent(service, request, approvalID: approvalID).status == .denied)
    #expect(fixture.core.agentCalls == 1)

    let invalid = VaultAgentRequest(service: "github", operation: "unknown")
    #expect(executeAgent(service, invalid).status == .denied)
    let forbiddenBody = VaultAgentRequest(
        service: "github",
        operation: "issues.list",
        arguments: ["owner": "acme", "repo": "vault"],
        body: Data("private body".utf8)
    )
    for rejected in [invalid, forbiddenBody] {
        let grant = response { service.requestAgentGrant(rejected, reply: $0) }
        #expect(grant.status == .denied || grant.status == .invalidRequest)
        #expect(grant.approvalID == nil)
        #expect(fixture.broker.approvals.pendingRequest == nil)
    }
    #expect(fixture.core.agentCalls == 1)
}

@Test
func injectedUseOnceConsumesApprovalClearsInputAndStopsReplayWithoutPersistence() throws {
    let fixture = try BrokerFixture()
    try fixture.broker.vault.configureGitHub(project: "acme", record: "TOKEN")
    let (service, session) = fixture.broker.makeConnection(role: .mcp)
    let request = VaultAgentRequest(
        service: "github",
        operation: "issues.list",
        arguments: ["owner": "acme", "repo": "vault"]
    )
    let approvalID = try approveAgent(fixture, service, request: request)
    let injected = fixture.broker.vitalAgentInjected(
        session: session,
        request: request,
        approvalID: approvalID
    )
    let input = NSMutableData(data: Data("OPENPASS-BROKER-EPHEMERAL-CANARY-61c2".utf8))
    let response = injected.injectedUseOnce(project: "acme", record: "TOKEN", secretBytes: input)
    #expect(response.status == .ok)
    #expect(response.httpStatus == 200)
    #expect(input.length == 0)
    #expect(fixture.core.agentInjectedCalls == 1)
    #expect(fixture.core.agentCalls == 1)
    #expect(fixture.core.commitCount == 0)

    let replayInput = NSMutableData(data: Data("replacement".utf8))
    #expect(injected.injectedUseOnce(
        project: "acme",
        record: "TOKEN",
        secretBytes: replayInput
    ).status == .denied)
    #expect(replayInput.length == 0)
    let approvalReplay = fixture.broker.vitalAgentInjected(
        session: session,
        request: request,
        approvalID: approvalID
    )
    #expect(approvalReplay.injectedUseOnce(
        project: "acme",
        record: "TOKEN",
        secretBytes: NSMutableData()
    ).status == .denied)
    #expect(fixture.core.agentInjectedCalls == 1)
    #expect(fixture.core.agentCalls == 1)
}

@Test(.enabled(if: ffiFixtureIsolationEnabled))
func directInjectedCallWithoutApprovedOperationScopeIsDenied() throws {
    let scope = ScopedVaultAuthorization(grants: ConnectionGrantStore(clock: TestClock()))
    let core = try servingCore(
        deviceID: UUID(),
        recipientIDs: [UUID()],
        signingKey: Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 18, count: 32)),
        authorization: scope
    )
    try core.createVault(id: UUID())
    try core.configureGitHub(project: "acme", record: "TOKEN")
    let headers = [
        "accept": "application/vnd.github+json",
        "authorization": "Bearer ${TOKEN}",
        "user-agent": "openpass-agent",
        "x-github-api-version": "2022-11-28",
    ]
    let path = "/repos/acme/vault/issues"
    let plan = try core.agentPlan(
        service: "github",
        method: "GET",
        path: path,
        headers: headers,
        body: nil
    )
    let serving = CoreVaultServing(core: core, recipientID: UUID()) { _ in }
    let input = NSMutableData(data: Data("OPENPASS-UNSCOPED-CANARY-f5a3".utf8))
    #expect(throws: VaultCoreError.operation(code: 29, message: "agent operation denied")) {
        _ = try serving.agentInjectedUseOnce(
            plan: plan,
            service: "github",
            method: "GET",
            path: path,
            headers: headers,
            body: nil,
            project: "acme",
            record: "TOKEN",
            secretBytes: input
        )
    }
    #expect(input.length == 0)
    #expect(try core.listRecords(project: "acme").isEmpty)
}

@Test
func preparedInjectionCannotExecuteAfterLockOrReload() throws {
    let fixture = try BrokerFixture()
    try fixture.broker.vault.configureGitHub(project: "acme", record: "TOKEN")
    let (service, session) = fixture.broker.makeConnection(role: .mcp)
    let request = VaultAgentRequest(
        service: "github",
        operation: "issues.list",
        arguments: ["owner": "acme", "repo": "vault"]
    )
    let firstApproval = try approveAgent(fixture, service, request: request)
    let locked = fixture.broker.vitalAgentInjected(
        session: session,
        request: request,
        approvalID: firstApproval
    )
    #expect(locked.prepareUseOnce(project: "acme", record: "TOKEN") == .ok)
    _ = fixture.broker.lock()
    let lockedInput = NSMutableData(data: Data("locked".utf8))
    #expect(locked.injectedUseOnce(
        project: "acme",
        record: "TOKEN",
        secretBytes: lockedInput
    ).status == .locked)
    #expect(lockedInput.length == 0)
    #expect(fixture.core.agentInjectedCalls == 0)

    try fixture.load()
    try fixture.broker.vault.configureGitHub(project: "acme", record: "TOKEN")
    let secondApproval = try approveAgent(fixture, service, request: request)
    let stale = fixture.broker.vitalAgentInjected(
        session: session,
        request: request,
        approvalID: secondApproval
    )
    #expect(stale.prepareUseOnce(project: "acme", record: "TOKEN") == .ok)
    try fixture.load()
    let staleInput = NSMutableData(data: Data("stale".utf8))
    #expect(stale.injectedUseOnce(
        project: "acme",
        record: "TOKEN",
        secretBytes: staleInput
    ).status != .ok)
    #expect(staleInput.length == 0)
    #expect(fixture.core.agentInjectedCalls == 0)
    #expect(fixture.core.commitCount == 0)
}

@Test
func injectedUseOnceRejectsWrongBindingAndRoleBeforeInvocation() throws {
    let fixture = try BrokerFixture()
    try fixture.broker.vault.configureGitHub(project: "acme", record: "TOKEN")
    let (service, session) = fixture.broker.makeConnection(role: .mcp)
    let request = VaultAgentRequest(
        service: "github",
        operation: "issues.list",
        arguments: ["owner": "acme", "repo": "vault"]
    )
    let approvalID = try approveAgent(fixture, service, request: request)
    let wrong = fixture.broker.vitalAgentInjected(
        session: session,
        request: request,
        approvalID: approvalID
    )
    let wrongInput = NSMutableData(data: Data("wrong".utf8))
    #expect(wrong.injectedUseOnce(
        project: "other",
        record: "TOKEN",
        secretBytes: wrongInput
    ).status == .denied)
    #expect(wrongInput.length == 0)
    #expect(fixture.core.agentInjectedCalls == 0)

    let roleApproval = try approveAgent(fixture, service, request: request)
    let cli = fixture.broker.makeConnection(role: .cli).1
    let wrongRole = fixture.broker.vitalAgentInjected(
        session: cli,
        request: request,
        approvalID: roleApproval
    )
    #expect(wrongRole.injectedUseOnce(
        project: "acme",
        record: "TOKEN",
        secretBytes: NSMutableData()
    ).status == .denied)
    #expect(fixture.core.agentInjectedCalls == 0)
    #expect(fixture.core.commitCount == 0)
}

@Test
func supabaseApprovalBindsBothRecordsAndCanonicalTargetWithoutSecretContent() throws {
    let fixture = try BrokerFixture()
    let projectRef = "abcdefghijklmnopqrst"
    let origin = "https://\(projectRef).supabase.co"
    let canary = "OPENPASS-SUPABASE-BROKER-CANARY-5d8a"
    try fixture.broker.vault.configureRest(
        alias: "supabase.acme",
        origin: origin,
        project: "acme"
    )
    fixture.core.installRecord(project: "acme", name: "SUPABASE_URL", kind: .env, value: origin)
    fixture.core.installRecord(project: "acme", name: "SUPABASE_KEY", kind: .apiKey, value: canary)
    let (service, session) = fixture.broker.makeConnection(role: .mcp)
    let request = VaultAgentRequest(
        service: "supabase.acme",
        operation: "rows.list",
        arguments: ["table": "people", "select": "id,name"]
    )

    fixture.metadataGrant(session)
    let found = search(service, query: "SUPABASE")
    #expect(found.status == .ok)
    #expect(found.records.map(\.name) == ["SUPABASE_KEY", "SUPABASE_URL"])
    #expect(!String(reflecting: found).contains(canary))
    #expect(executeAgent(service, request).status == .denied)
    #expect(fixture.core.agentCalls == 0)

    let unknownRequest = VaultAgentRequest(
        service: "supabase.missing",
        operation: "rows.list",
        arguments: ["table": "people"]
    )
    let unknown = response { service.requestAgentGrant(unknownRequest, reply: $0) }
    #expect(unknown.status == .denied)
    #expect(fixture.broker.approvals.pendingRequest == nil)

    fixture.grant(session, key: "SUPABASE_URL", service: "supabase.acme")
    service.requestAgentGrant(request) { _ in }
    let approval = try #require(fixture.broker.approvals.pendingRequest)
    guard case .agentRequest(let plan) = approval.capability else {
        Issue.record("expected an agent request plan")
        return
    }
    #expect(plan.origin == origin)
    #expect(plan.target == request.path)
    #expect(plan.method == "GET")
    #expect(plan.project == "acme")
    #expect(Set(plan.recordNames) == Set(VaultAgentBinding.restRecordNames))
    #expect(!String(reflecting: approval).contains(canary))
    #expect(fixture.broker.approveGrant(id: approval.id, duration: .fiveMinutes) == .ok)
    #expect(executeAgent(service, request, approvalID: approval.id).body == "sanitized")
    #expect(executeAgent(service, request, approvalID: approval.id).status == .denied)
    #expect(fixture.core.agentCalls == 1)
}

@Test
func supabasePartialWrongAndExpiredLegacyGrantsNeverReachTransport() throws {
    let fixture = try BrokerFixture()
    try fixture.broker.vault.configureRest(
        alias: "supabase.acme",
        origin: "https://abcdefghijklmnopqrst.supabase.co",
        project: "acme"
    )
    let (service, session) = fixture.broker.makeConnection(role: .mcp)
    let request = VaultAgentRequest(
        service: "supabase.acme",
        operation: "rows.eq",
        arguments: ["table": "people", "column": "id", "value": "1"]
    )
    #expect(executeAgent(service, request).status == .denied)

    fixture.grant(session, key: "SUPABASE_KEY", service: "supabase.acme")
    #expect(executeAgent(service, request).status == .denied)
    fixture.broker.grants.revoke(
        session: session.id,
        project: "acme",
        key: "SUPABASE_KEY",
        service: "supabase.acme"
    )
    fixture.grant(session, key: "SUPABASE_URL", service: "supabase.acme")
    #expect(executeAgent(service, request).status == .denied)
    for key in VaultAgentBinding.restRecordNames {
        fixture.grant(session, project: "other", key: key, service: "supabase.acme")
        fixture.grant(session, key: key, service: "supabase.other")
        fixture.grant(session, key: key, service: "supabase.acme", expiry: 100)
    }
    #expect(executeAgent(service, request).status == .denied)
    #expect(fixture.core.agentCalls == 0)
}

@Test
func supabaseGrantRollbackRestoresPreviousStateWithoutPartialAuthorization() {
    let clock = TestClock()
    let grants = ConnectionGrantStore(clock: clock)
    let session = UUID()
    grants.grant(
        session: session,
        project: "acme",
        key: "SUPABASE_URL",
        service: "supabase.acme",
        expiresAt: 150
    )
    let credentials = VaultAgentBinding.restRecordNames.map {
        (project: "acme", key: $0, service: Optional("supabase.acme"))
    }
    #expect(!grants.grantAll(
        session: session,
        credentials: credentials,
        expiresAt: 400,
        isActive: { false }
    ))
    #expect(grants.decision(
        session: session,
        project: "acme",
        key: "SUPABASE_URL",
        service: "supabase.acme"
    ) == .allowed)
    #expect(grants.decision(
        session: session,
        project: "acme",
        key: "SUPABASE_KEY",
        service: "supabase.acme"
    ) == .recordDenied)
    clock.value = 150
    #expect(grants.decision(
        session: session,
        project: "acme",
        key: "SUPABASE_URL",
        service: "supabase.acme"
    ) == .grantExpired)

    let fresh = UUID()
    #expect(!grants.grantAll(
        session: fresh,
        credentials: credentials,
        expiresAt: 400,
        isActive: { false }
    ))
    for key in VaultAgentBinding.restRecordNames {
        #expect(grants.decision(
            session: fresh,
            project: "acme",
            key: key,
            service: "supabase.acme"
        ) == .recordDenied)
    }
}

@Test
func supabaseDisconnectErasesApprovedOperationAndApprovalReplay() throws {
    let fixture = try BrokerFixture()
    try fixture.broker.vault.configureRest(
        alias: "supabase.acme",
        origin: "https://abcdefghijklmnopqrst.supabase.co",
        project: "acme"
    )
    let identity = try XPCClientIdentity(
        teamID: "ABCDE12345",
        bundleID: "com.openpass.mcp",
        role: .mcp
    )
    let connection = FakeConnection()
    _ = try acceptTestConnection(identity: identity, broker: fixture.broker, connection: connection)
    let service = connection.exportedObject as! VaultConnection
    let request = VaultAgentRequest(
        service: "supabase.acme",
        operation: "rows.list",
        arguments: ["table": "people"]
    )
    let approvalID = try approveAgent(fixture, service, request: request)
    connection.interruptionHandler?()
    #expect(fixture.broker.approveGrant(id: approvalID, duration: .fiveMinutes) == .denied)
    #expect(executeAgent(service, request, approvalID: approvalID).status == .denied)
    #expect(fixture.core.agentCalls == 0)
}

@Test
func operationApprovalRequiresMatchingRoleEpochAndDeadline() throws {
    let fixture = try BrokerFixture()
    try fixture.broker.vault.configureRest(
        alias: "supabase.acme",
        origin: "https://abcdefghijklmnopqrst.supabase.co",
        project: "acme"
    )
    let (service, session) = fixture.broker.makeConnection(role: .mcp)
    let agentRequest = VaultAgentRequest(
        service: "supabase.acme",
        operation: "rows.list",
        arguments: ["table": "people"]
    )
    let plan = try #require(fixture.broker.vault.agentPlan(request: agentRequest).plan)
    let snapshot = fixture.broker.vault.snapshot()
    let id = UUID()
    func request(
        role: VaultConnectionRole = .mcp,
        epoch: UInt64? = nil,
        deadline: UInt64 = 160
    ) -> VaultGrantRequest {
        VaultGrantRequest(
            id: id,
            sessionID: session.id,
            role: role,
            capability: .agentRequest(plan: plan),
            duration: .oneMinute,
            epoch: epoch ?? snapshot.epoch,
            deadline: deadline
        )
    }
    for candidate in [
        request(role: .cli),
        request(epoch: snapshot.epoch + 1),
        request(deadline: 100)
    ] {
        #expect(fixture.broker.vault.approveGrant(
            request: candidate,
            session: session,
            now: 100
        ) == .denied)
        #expect(executeAgent(service, agentRequest, approvalID: id).status == .denied)
    }
    #expect(fixture.broker.vault.approveGrant(
        request: request(),
        session: session,
        now: 100
    ) == .ok)
    #expect(executeAgent(service, agentRequest, approvalID: id).status == .ok)
    #expect(executeAgent(service, agentRequest, approvalID: id).status == .denied)
    #expect(fixture.core.agentCalls == 1)
}

@Test
func coreServingRetainsDistinctSupabaseAliases() throws {
    let signingKey = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 12, count: 32))
    let core = try servingCore(
        deviceID: UUID(),
        recipientIDs: [UUID()],
        signingKey: signingKey
    )
    let serving = CoreVaultServing(core: core, recipientID: UUID()) { _ in }
    try serving.configureRest(
        alias: "supabase.acme",
        origin: "https://abcdefghijklmnopqrst.supabase.co",
        project: "acme"
    )
    try serving.configureRest(
        alias: "supabase.other",
        origin: "https://tsrqponmlkjihgfedcba.supabase.co",
        project: "other"
    )
    let acme = try #require(serving.agentBinding(service: "supabase.acme"))
    #expect(acme.project == "acme")
    #expect(acme.records == ["SUPABASE_URL", "SUPABASE_KEY"])
    #expect(serving.agentBinding(service: "supabase.other")?.project == "other")
    #expect(serving.agentBinding(service: "supabase.missing") == nil)
    #expect(throws: VaultCoreError.operation(code: 9, message: "invalid state")) {
        try serving.configureRest(
            alias: "supabase.acme",
            origin: "https://abcdefghijklmnopqrst.supabase.co",
            project: "acme"
        )
    }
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

private struct HostProvider: ProductionVaultKeyProvider {
    let hybrid: any HybridCryptography
    let signer: any VaultWriterSigner
}

private final class HostListenerDouble: VaultHostListening {
    var delegate: NSXPCListenerDelegate?
    private(set) var starts = 0
    private(set) var invalidations = 0

    func start() {
        starts += 1
    }

    func invalidate() {
        invalidations += 1
    }
}

private final class HostIdleDouble: IdleActivityProviding {
    func secondsSinceLastInput() -> TimeInterval { 0 }
}

private func hostConfiguration(vaultID: UUID, deviceID: UUID, recipientID: UUID) -> VaultHostConfiguration {
    VaultHostConfiguration(
        vaultID: vaultID,
        deviceID: deviceID,
        openingRecipientID: recipientID,
        retainedRecipientIDs: [recipientID],
        teamID: "ABCDE12345"
    )
}

@Test
func hostFailsClosedWithoutProviderOrExistingVaultAndStartsNoListeners() throws {
    let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: root) }
    let store = try VaultFileStore(
        syncDirectory: root.appendingPathComponent("sync", isDirectory: true),
        backupDirectory: root.appendingPathComponent("backups", isDirectory: true)
    )
    let configuration = hostConfiguration(vaultID: UUID(), deviceID: UUID(), recipientID: UUID())
    let revisions = ServingRevisions()
    var listenerCalls = 0
    let unavailable = VaultHostComposition(
        configuration: configuration,
        store: store,
        keyProvider: nil,
        trustStore: nil,
        revisions: revisions,
        clock: TestClock(),
        idleActivity: HostIdleDouble(),
        observeSystemNotifications: false
    ) { _ in
        listenerCalls += 1
        return HostListenerDouble()
    }
    #expect(throws: VaultHostCompositionError.providerUnavailable) {
        try unavailable.start()
    }
    #expect(listenerCalls == 0)
    #expect(unavailable.broker == nil)
    #expect(!FileManager.default.fileExists(atPath: store.vaultURL.path))

    let signingKey = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 15, count: 32))
    let provider = HostProvider(hybrid: ServingHybrid(), signer: ServingSigner(signingKey: signingKey))
    let missing = VaultHostComposition(
        configuration: configuration,
        store: store,
        keyProvider: provider,
        trustStore: ServingWriters(signingKey: signingKey),
        revisions: revisions,
        clock: TestClock(),
        idleActivity: HostIdleDouble(),
        observeSystemNotifications: false
    ) { _ in
        listenerCalls += 1
        return HostListenerDouble()
    }
    #expect(throws: CoreVaultServingError.vaultNotFound) {
        try missing.start()
    }
    #expect(listenerCalls == 0)
    #expect(missing.broker == nil)
    #expect(!FileManager.default.fileExists(atPath: store.vaultURL.path))
}

@Test
func hostAuthenticatesVaultBeforeStartingCorrectlyScopedListeners() throws {
    let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: root) }
    let store = try VaultFileStore(
        syncDirectory: root.appendingPathComponent("sync", isDirectory: true),
        backupDirectory: root.appendingPathComponent("backups", isDirectory: true)
    )
    let vaultID = UUID()
    let deviceID = UUID()
    let recipientID = UUID()
    let signingKey = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 16, count: 32))
    let revisions = ServingRevisions()
    let initial = try servingCore(
        deviceID: deviceID,
        recipientIDs: [recipientID],
        signingKey: signingKey,
        revisions: revisions
    )
    try initial.createVault(id: vaultID)
    let initialServing = CoreVaultServing(core: initial, recipientID: recipientID, store: store)
    _ = try initialServing.createRecord(project: "acme", name: "TOKEN", kind: .apiKey, value: "fixture")
    try initialServing.commit()
    try initialServing.close()
    var names: [String] = []
    var listeners: [HostListenerDouble] = []
    let host = VaultHostComposition(
        configuration: hostConfiguration(vaultID: vaultID, deviceID: deviceID, recipientID: recipientID),
        store: store,
        keyProvider: HostProvider(hybrid: ServingHybrid(), signer: ServingSigner(signingKey: signingKey)),
        trustStore: ServingWriters(signingKey: signingKey),
        revisions: revisions,
        clock: TestClock(),
        idleActivity: HostIdleDouble(),
        observeSystemNotifications: false
    ) {
        let listener = HostListenerDouble()
        names.append($0)
        listeners.append(listener)
        return listener
    }
    try host.start()
    #expect(names == ["com.openpass.broker.cli", "com.openpass.broker.mcp"])
    #expect(listeners.map(\.starts) == [1, 1])
    #expect(listeners.allSatisfy { $0.delegate != nil })
    #expect(host.broker?.vault.paletteMetadata().metadata.map(\.key) == ["TOKEN"])
    host.stop()
    #expect(listeners.map(\.invalidations) == [1, 1])
    #expect(host.broker == nil)
}

@Test
func coreServingPersistsAndLoadsOnlyEncryptedEnvelopesThroughFileStore() throws {
    let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: root) }
    let store = try VaultFileStore(
        syncDirectory: root.appendingPathComponent("sync", isDirectory: true),
        backupDirectory: root.appendingPathComponent("backups", isDirectory: true)
    )
    let vaultID = UUID()
    let deviceID = UUID()
    let recipientID = UUID()
    let signingKey = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 13, count: 32))
    let revisions = ServingRevisions()
    let missingCore = try servingCore(
        deviceID: deviceID,
        recipientIDs: [recipientID],
        signingKey: signingKey,
        revisions: revisions
    )
    #expect(throws: CoreVaultServingError.vaultNotFound) {
        _ = try CoreVaultServing.load(
            core: missingCore,
            store: store,
            vaultID: vaultID,
            openingRecipientID: recipientID,
            retainedRecipientIDs: [recipientID]
        )
    }

    let core = try servingCore(
        deviceID: deviceID,
        recipientIDs: [recipientID],
        signingKey: signingKey,
        revisions: revisions
    )
    try core.createVault(id: vaultID)
    let serving = CoreVaultServing(core: core, recipientID: recipientID, store: store)
    _ = try serving.createRecord(project: "acme", name: "FIRST", kind: .apiKey, value: "fixture one")
    try serving.commit()
    let first = try #require(try store.load())
    #expect(first.starts(with: Data("LVLT".utf8)))
    _ = try serving.createRecord(project: "acme", name: "SECOND", kind: .apiKey, value: "fixture two")
    try serving.commit()
    #expect(try Data(contentsOf: try #require(store.backupURL(index: 1))) == first)
    try serving.close()

    let reopenedCore = try servingCore(
        deviceID: deviceID,
        recipientIDs: [recipientID],
        signingKey: signingKey,
        revisions: revisions
    )
    let reopened = try CoreVaultServing.load(
        core: reopenedCore,
        store: store,
        vaultID: vaultID,
        openingRecipientID: recipientID,
        retainedRecipientIDs: [recipientID]
    )
    #expect(Set(try reopened.listRecords(project: "acme").map(\.name)) == ["FIRST", "SECOND"])
    #expect(revisions.values[vaultID] == 2)
    try reopened.close()
}

@Test
func fileStoreFailureDiscardsPendingAndRequiresReloadBeforeOldEnvelopeOpens() throws {
    let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: root) }
    let store = try VaultFileStore(
        syncDirectory: root.appendingPathComponent("sync", isDirectory: true),
        backupDirectory: root.appendingPathComponent("backups", isDirectory: true)
    )
    let vaultID = UUID()
    let deviceID = UUID()
    let recipientID = UUID()
    let signingKey = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 14, count: 32))
    let revisions = ServingRevisions()
    let broker = VaultBroker(clock: TestClock())
    try broker.load { _ in
        let core = try servingCore(
            deviceID: deviceID,
            recipientIDs: [recipientID],
            signingKey: signingKey,
            revisions: revisions
        )
        try core.createVault(id: vaultID)
        return CoreVaultServing(core: core, recipientID: recipientID, store: store)
    }
    let (service, session) = broker.makeConnection()
    broker.injectGrant(session: session, project: "acme", key: "TOKEN", expiresAt: 200)
    #expect(set(service, "original").status == .ok)
    let durable = try #require(try store.load())
    try FileManager.default.createDirectory(
        at: try #require(store.backupURL(index: 1)),
        withIntermediateDirectories: false
    )
    #expect(set(service, "replacement").status == .reloadRequired)
    #expect(revisions.values[vaultID] == 1)
    #expect(try store.load() == durable)
    #expect(!FileManager.default.fileExists(atPath: store.syncDirectory.appendingPathComponent("vault.bin.tmp").path))
    try broker.vault.close()

    let reopenedCore = try servingCore(
        deviceID: deviceID,
        recipientIDs: [recipientID],
        signingKey: signingKey,
        revisions: revisions
    )
    let reopened = try CoreVaultServing.load(
        core: reopenedCore,
        store: store,
        vaultID: vaultID,
        openingRecipientID: recipientID,
        retainedRecipientIDs: [recipientID]
    )
    let records = try reopened.listRecords(project: "acme")
    #expect(records.count == 1)
    #expect(records[0].revision == 1)
    #expect(revisions.values[vaultID] == 1)
    try reopened.close()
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
    #expect(removeRecord(service).status == .notFound)
    #expect(removeRecord(other).status == .denied)
    fixture.clock.value = 160
    #expect(removeRecord(service).status == .grantExpired)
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
    #expect(removeRecord(second, key: "SECOND").status == .denied)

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
    #expect(removeRecord(service).status == .denied)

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
    #expect(removeRecord(service).status == .denied)
}

@Test
func approvalRejectsForgedRoleAndSessionFields() throws {
    let fixture = try BrokerFixture()
    let (_, realSession) = fixture.connection()
    let (_, otherSession) = fixture.broker.makeConnection(role: .mcp)
    let snapshot = fixture.broker.vault.snapshot()
    let request = VaultGrantRequest(
        id: UUID(),
        sessionID: otherSession.id,
        role: .mcp,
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
func ownerPaletteReadsOnlyMetadataWithoutClientGrants() throws {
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
    #expect(palette.metadata.first { $0.id == id }?.username == "person@example.test")
    #expect(!String(reflecting: palette).contains(canary))

    let (cli, session) = fixture.connection()
    #expect(removeRecord(cli).status == .denied)
    #expect(fixture.broker.grants.decision(session: session.id, project: "acme", key: "TOKEN") == .recordDenied)
    _ = fixture.broker.lock()
    #expect(fixture.broker.vault.paletteMetadata().status == .locked)
}

private struct AcceptedTestPeer: PeerValidating {
    func admit(
        _ connection: any XPCConnectionManaging,
        identity: XPCClientIdentity
    ) -> VaultAdmittedIdentity? {
        try? VaultAdmittedIdentity(
            teamID: identity.teamID,
            bundleID: identity.bundleID,
            role: identity.role,
            cdHashes: [Data(repeating: 0x42, count: 20)]
        )
    }

    func revalidate(_ identity: VaultAdmittedIdentity) -> Bool {
        true
    }
}

private func acceptTestConnection(
    identity: XPCClientIdentity,
    broker: VaultBroker,
    connection: FakeConnection
) throws -> ConnectionSession {
    guard let session = ConnectionAdmission(
        identity: identity,
        broker: broker,
        peerValidator: AcceptedTestPeer()
    ).accept(connection) else {
        fatalError("Expected accepted test peer to create a session")
    }
    return session
}

@Test
func transportAndAuditFailuresConsumeOperationApprovalExactlyOnce() throws {
    for code in [30, 33] {
        let fixture = try BrokerFixture()
        try fixture.broker.vault.configureGitHub(project: "acme", record: "TOKEN")
        let (service, _) = fixture.broker.makeConnection(role: .mcp)
        let request = VaultAgentRequest(
            service: "github",
            operation: "issues.list",
            arguments: ["owner": "acme", "repo": "vault"]
        )
        let approvalID = try approveAgent(fixture, service, request: request)
        fixture.core.failAgent = VaultCoreError.operation(code: Int32(code), message: "failure")
        #expect(executeAgent(service, request, approvalID: approvalID).status == .unavailable)
        #expect(fixture.core.agentCalls == 1)
        #expect(executeAgent(service, request, approvalID: approvalID).status == .denied)
        #expect(fixture.core.agentCalls == 1)
    }
}

@Test
func operationExpiryAndLockPreventExecutionWithoutTransport() throws {
    let fixture = try BrokerFixture()
    try fixture.broker.vault.configureGitHub(project: "acme", record: "TOKEN")
    let (service, _) = fixture.broker.makeConnection(role: .mcp)
    let request = VaultAgentRequest(
        service: "github",
        method: "GET",
        path: "/repos/acme/vault/issues",
        headers: [
            "accept": "application/vnd.github+json",
            "authorization": "Bearer ${TOKEN}",
            "user-agent": "openpass-agent",
            "x-github-api-version": "2022-11-28"
        ]
    )
    let expiredID = try approveAgent(fixture, service, request: request)
    fixture.clock.value = 160
    #expect(executeAgent(service, request, approvalID: expiredID).status == .grantExpired)
    #expect(executeAgent(service, request, approvalID: expiredID).status == .denied)
    #expect(fixture.core.agentCalls == 0)

    fixture.clock.value = 100
    let lockedID = try approveAgent(fixture, service, request: request)
    _ = fixture.broker.lock()
    #expect(executeAgent(service, request, approvalID: lockedID).status == .locked)
    #expect(fixture.core.agentCalls == 0)
}

private func operationPlan(
    service: String = "github",
    target: String = "/repos/acme/vault/issues",
    method: String = "GET",
    project: String = "acme",
    record: String = "TOKEN",
    headerMarker: String = "headers",
    bodyMarker: String = "body"
) -> VaultAgentRequestPlan {
    let digest = Data("\(service)\0\(target)\0\(method)\0\(project)\0\(record)".utf8)
    return VaultAgentRequestPlan(
        service: service,
        operation: "issues.list",
        origin: "https://api.github.com",
        target: target,
        method: method,
        records: [VaultAgentRecordBinding(project: project, record: record)],
        headersDigest: Data(headerMarker.utf8),
        bodyDigest: Data(bodyMarker.utf8),
        requestDigest: digest
    )
}

@Test
func operationStoreConsumesOnlyMatchingApprovalSessionPlanAndEpoch() {
    let clock = TestClock()
    let store = OperationGrantStore(clock: clock)
    let session = ConnectionSession(role: .mcp)
    let otherSession = ConnectionSession(role: .mcp)
    let cliSession = ConnectionSession(role: .cli)
    let plan = operationPlan()
    let approvalID = UUID()
    #expect(store.insert(
        id: approvalID,
        session: session,
        plan: plan,
        epoch: 7,
        expiresAt: 160,
        isActive: { true }
    ))
    for result in [
        store.consume(
            id: nil,
            session: session,
            plan: plan,
            epoch: 7,
            isActive: { true }
        ),
        store.consume(
            id: UUID(),
            session: session,
            plan: plan,
            epoch: 7,
            isActive: { true }
        ),
        store.consume(
            id: approvalID,
            session: session,
            plan: operationPlan(target: "/repos/acme/vault/pulls"),
            epoch: 7,
            isActive: { true }
        ),
        store.consume(
            id: approvalID,
            session: session,
            plan: operationPlan(service: "other"),
            epoch: 7,
            isActive: { true }
        ),
        store.consume(
            id: approvalID,
            session: session,
            plan: operationPlan(method: "POST"),
            epoch: 7,
            isActive: { true }
        ),
        store.consume(
            id: approvalID,
            session: session,
            plan: operationPlan(project: "other"),
            epoch: 7,
            isActive: { true }
        ),
        store.consume(
            id: approvalID,
            session: session,
            plan: operationPlan(record: "OTHER"),
            epoch: 7,
            isActive: { true }
        ),
        store.consume(
            id: approvalID,
            session: session,
            plan: operationPlan(headerMarker: "changed"),
            epoch: 7,
            isActive: { true }
        ),
        store.consume(
            id: approvalID,
            session: session,
            plan: operationPlan(bodyMarker: "changed"),
            epoch: 7,
            isActive: { true }
        ),
        store.consume(
            id: approvalID,
            session: otherSession,
            plan: plan,
            epoch: 7,
            isActive: { true }
        ),
        store.consume(
            id: approvalID,
            session: cliSession,
            plan: plan,
            epoch: 7,
            isActive: { true }
        ),
        store.consume(
            id: approvalID,
            session: session,
            plan: plan,
            epoch: 8,
            isActive: { true }
        ),
    ] {
        guard case .denied = result else {
            Issue.record("divergent request consumed an approval")
            return
        }
    }
    guard case .approved(let operation) = store.consume(
        id: approvalID,
        session: session,
        plan: plan,
        epoch: 7,
        isActive: { true }
    ) else {
        Issue.record("matching request did not consume its approval")
        return
    }
    #expect(operation.records == Set(plan.records))
    guard case .denied = store.consume(
        id: approvalID,
        session: session,
        plan: plan,
        epoch: 7,
        isActive: { true }
    ) else {
        Issue.record("replayed approval was accepted")
        return
    }
}

@Test
func operationStoreConcurrentReplayHasOneWinnerAndExpiryErasesApproval() {
    let clock = TestClock()
    let store = OperationGrantStore(clock: clock)
    let session = ConnectionSession(role: .mcp)
    let plan = operationPlan()
    let approvalID = UUID()
    #expect(store.insert(
        id: approvalID,
        session: session,
        plan: plan,
        epoch: 7,
        expiresAt: 160,
        isActive: { true }
    ))
    let recorder = OperationConsumeRecorder()
    DispatchQueue.concurrentPerform(iterations: 32) { _ in
        recorder.record(store.consume(
            id: approvalID,
            session: session,
            plan: plan,
            epoch: 7,
            isActive: { true }
        ))
    }
    #expect(recorder.approved == 1)
    #expect(recorder.denied == 31)

    let expiredID = UUID()
    #expect(store.insert(
        id: expiredID,
        session: session,
        plan: plan,
        epoch: 7,
        expiresAt: 160,
        isActive: { true }
    ))
    clock.value = 160
    guard case .expired = store.consume(
        id: expiredID,
        session: session,
        plan: plan,
        epoch: 7,
        isActive: { true }
    ) else {
        Issue.record("expired approval was not consumed as expired")
        return
    }
    guard case .denied = store.consume(
        id: expiredID,
        session: session,
        plan: plan,
        epoch: 7,
        isActive: { true }
    ) else {
        Issue.record("expired approval remained reusable")
        return
    }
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

private extension VaultAgentRequest {
    convenience init(
        service: String,
        operation: String,
        arguments: [String: String] = [:],
        body: Data? = nil
    ) {
        if operation == "rows.list" || operation == "rows.eq" {
            var query: [String] = []
            if operation == "rows.eq" {
                query.append("\(arguments["column"] ?? "missing")=eq.\(arguments["value"] ?? "")")
            }
            for key in ["select", "limit", "offset", "order"] {
                if let value = arguments[key] { query.append("\(key)=\(value)") }
            }
            let path = "/rest/v1/\(arguments["table"] ?? "missing")" +
                (query.isEmpty ? "" : "?" + query.joined(separator: "&"))
            self.init(
                service: service,
                method: "GET",
                path: path,
                headers: [
                    "apikey": "${SUPABASE_KEY}",
                    "authorization": "Bearer ${SUPABASE_KEY}",
                ],
                body: body
            )
            return
        }
        let resource = operation.hasPrefix("pulls.") ? "pulls" : "issues"
        var path = "/repos/\(arguments["owner"] ?? "missing")/\(arguments["repo"] ?? "missing")/\(resource)"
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
            .map { "\($0.key)=\($0.value)" }
        if !query.isEmpty { path += "?" + query.joined(separator: "&") }
        self.init(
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

private final class MemoryWorkspaceProfileStorage: WorkspaceProfileDataStoring, @unchecked Sendable {
    private let lock = NSLock()
    private var values: [String: Data] = [:]
    var unavailable = false
    var corruptedAccount: String?

    func loadProfile(account: String) throws -> Data? {
        lock.lock()
        defer { lock.unlock() }
        if unavailable { throw WorkspaceProfileStoreError.security(errSecNotAvailable) }
        if corruptedAccount == account { return Data("not a profile".utf8) }
        return values[account]
    }

    func saveProfile(account: String, value: Data) throws {
        lock.lock()
        defer { lock.unlock() }
        if unavailable { throw WorkspaceProfileStoreError.security(errSecNotAvailable) }
        values[account] = value
    }

    func deleteProfile(account: String) throws {
        lock.lock()
        defer { lock.unlock() }
        values.removeValue(forKey: account)
    }

    func profileAccounts() throws -> [String] {
        lock.lock()
        defer { lock.unlock() }
        if unavailable { throw WorkspaceProfileStoreError.security(errSecNotAvailable) }
        return values.keys.sorted()
    }
}

private final class WorkspaceIdentityBox: @unchecked Sendable {
    private let lock = NSLock()
    private var valid = true

    func invalidate() {
        lock.lock()
        valid = false
        lock.unlock()
    }

    func validate() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return valid
    }
}

private final class PersistentWorkspaceFixture {
    let storage = MemoryWorkspaceProfileStorage()
    let brokerFixture: BrokerFixture
    let workspace = try! VaultWorkspaceLaunch.captureCurrentDirectory()
    let identityBox = WorkspaceIdentityBox()
    let identity: VaultAdmittedIdentity
    let request = VaultAgentRequest(
        service: "github",
        method: "GET",
        path: "/repos/acme/vault/issues",
        headers: [
            "accept": "application/vnd.github+json",
            "authorization": "Bearer ${TOKEN}",
            "user-agent": "openpass-agent",
            "x-github-api-version": "2022-11-28",
        ]
    )
    let plan: VaultAgentRequestPlan
    let configured: VaultWorkspaceConfiguredPlan

    init() throws {
        brokerFixture = try BrokerFixture(workspaceProfileStorage: storage)
        try brokerFixture.broker.vault.configureGitHub(project: "acme", record: "TOKEN")
        identity = try VaultAdmittedIdentity(
            teamID: "ABCDE12345",
            bundleID: "com.openpass.mcp",
            role: .mcp,
            cdHashes: [Data(repeating: 0x43, count: 20)]
        )
        plan = try #require(brokerFixture.broker.vault.agentPlan(request: request).plan)
        configured = VaultWorkspaceConfiguredPlan(
            workspace: workspace,
            identity: identity,
            operations: [plan]
        )
        #expect(brokerFixture.broker.workspaceProfiles.hostApprove(configured) == .ok)
    }

    func connection(identity customIdentity: VaultAdmittedIdentity? = nil) -> (VaultConnection, ConnectionSession) {
        let (service, session) = brokerFixture.broker.makeConnection(
            role: .mcp,
            signingIdentity: customIdentity ?? identity,
            identityRevalidator: identityBox.validate
        )
        #expect(response { service.bootstrapWorkspace(workspace, reply: $0) }.status == .ok)
        #expect(response { service.bootstrapWorkspace(workspace, reply: $0) }.status == .denied)
        return (service, session)
    }
}

@Test
func matchingWorkspaceProfileSkipsPromptAndAdmitsOnlyExactOperationIdentityAndRole() throws {
    let fixture = try PersistentWorkspaceFixture()
    let (service, _) = fixture.connection()
    #expect(executeAgent(service, fixture.request).status == .ok)
    #expect(fixture.brokerFixture.core.agentCalls == 1)
    #expect(fixture.brokerFixture.broker.approvals.pendingRequest == nil)

    let wrongCredential = VaultAgentRequest(
        service: fixture.request.service,
        method: fixture.request.method,
        path: fixture.request.path,
        headers: fixture.request.headers.merging(["authorization": "Bearer ${OTHER_TOKEN}"]) { _, rhs in rhs }
    )
    #expect(executeAgent(service, wrongCredential).status == .denied)
    let wrongBody = VaultAgentRequest(
        service: fixture.request.service,
        method: fixture.request.method,
        path: fixture.request.path,
        headers: fixture.request.headers,
        body: Data("{}".utf8)
    )
    #expect(executeAgent(service, wrongBody).status == .denied)
    let wrongMethod = VaultAgentRequest(
        service: fixture.request.service,
        method: "POST",
        path: fixture.request.path,
        headers: fixture.request.headers
    )
    #expect(executeAgent(service, wrongMethod).status == .denied)
    let otherPath = VaultAgentRequest(
        service: fixture.request.service,
        method: fixture.request.method,
        path: "/repos/acme/vault/pulls",
        headers: fixture.request.headers
    )
    #expect(executeAgent(service, otherPath).status == .denied)
    let otherService = VaultAgentRequest(
        service: "other",
        method: fixture.request.method,
        path: fixture.request.path,
        headers: fixture.request.headers
    )
    #expect(executeAgent(service, otherService).status == .denied)
    #expect(fixture.brokerFixture.core.agentCalls == 1)
    #expect(fixture.brokerFixture.broker.approvals.pendingRequest == nil)

    let changedIdentity = try VaultAdmittedIdentity(
        teamID: fixture.identity.teamID,
        bundleID: fixture.identity.bundleID,
        role: fixture.identity.role,
        cdHashes: [Data(repeating: 0x44, count: 20)]
    )
    let (changedBuild, _) = fixture.connection(identity: changedIdentity)
    #expect(executeAgent(changedBuild, fixture.request).status == .denied)
    let wrongRole = try VaultAdmittedIdentity(
        teamID: fixture.identity.teamID,
        bundleID: fixture.identity.bundleID,
        role: .cli,
        cdHashes: fixture.identity.cdHashes
    )
    let (wrongRoleService, _) = fixture.brokerFixture.broker.makeConnection(
        role: .mcp,
        signingIdentity: wrongRole,
        identityRevalidator: { true }
    )
    #expect(response { wrongRoleService.bootstrapWorkspace(fixture.workspace, reply: $0) }.status == .denied)
    #expect(executeAgent(wrongRoleService, fixture.request).status == .denied)
    let (unboundService, _) = fixture.brokerFixture.broker.makeConnection(role: .mcp)
    #expect(executeAgent(unboundService, fixture.request).status == .denied)
    #expect(fixture.brokerFixture.core.agentCalls == 1)
}

@Test
func workspaceProfilesSuspendRevalidatePauseResumeAndRevokeAcrossReconnect() throws {
    let fixture = try PersistentWorkspaceFixture()
    let (service, _) = fixture.connection()
    #expect(executeAgent(service, fixture.request).status == .ok)
    #expect(fixture.brokerFixture.broker.lock().status == .ok)
    #expect(executeAgent(service, fixture.request).status == .locked)
    try fixture.brokerFixture.load()
    try fixture.brokerFixture.broker.vault.configureGitHub(project: "acme", record: "TOKEN")
    #expect(executeAgent(service, fixture.request).status == .ok)

    #expect(fixture.brokerFixture.broker.workspaceProfiles.hostPause(fixture.configured) == .ok)
    #expect(executeAgent(service, fixture.request).status == .denied)
    #expect(fixture.brokerFixture.broker.workspaceProfiles.hostResume(fixture.configured) == .ok)
    #expect(executeAgent(service, fixture.request).status == .ok)
    fixture.identityBox.invalidate()
    #expect(executeAgent(service, fixture.request).status == .denied)
    let oldApproval = try approveAgent(fixture.brokerFixture, service, request: fixture.request)

    #expect(fixture.brokerFixture.broker.workspaceProfiles.hostRevoke(fixture.configured) == .ok)
    #expect(executeAgent(service, fixture.request, approvalID: oldApproval).status == .denied)
    let revokedConnection = ConnectionSession(
        role: .mcp,
        signingIdentity: fixture.identity,
        identityRevalidator: { true }
    )
    #expect(revokedConnection.attachWorkspace(fixture.workspace))
    #expect(fixture.brokerFixture.broker.workspaceProfiles.authorize(
        session: revokedConnection,
        plan: fixture.plan
    ) == nil)
    #expect(fixture.brokerFixture.broker.workspaceProfiles.hostRevoke(fixture.configured) == .denied)
    fixture.storage.unavailable = true
    #expect(fixture.brokerFixture.broker.workspaceProfiles.authorize(
        session: revokedConnection,
        plan: fixture.plan
    ) == nil)
}

@Test
func emptyMalformedAndWrongStoredScopesNeverApprove() throws {
    let fixture = try PersistentWorkspaceFixture()
    let (service, session) = fixture.connection()
    let account = try #require(fixture.configured.requested.keyAccount)
    #expect(WorkspaceProfileCodec.decode(Data(), account: account) == nil)
    let storedResult = try? fixture.storage.loadProfile(account: account)
    let stored = try #require(storedResult)
    var root = try #require(JSONSerialization.jsonObject(with: stored) as? [String: Any])
    var identity = try #require(root["identity"] as? [String: Any])
    identity["unexpected"] = "invalid"
    root["identity"] = identity
    let unknownField = try JSONSerialization.data(withJSONObject: root)
    #expect(WorkspaceProfileCodec.decode(unknownField, account: account) == nil)
    fixture.storage.corruptedAccount = fixture.configured.requested.keyAccount
    #expect(fixture.brokerFixture.broker.workspaceProfiles.authorize(session: session, plan: fixture.plan) == nil)
    #expect(executeAgent(service, fixture.request).status == .denied)
    let empty = VaultWorkspaceConfiguredPlan(
        workspace: fixture.workspace,
        identity: fixture.identity,
        operations: []
    )
    #expect(fixture.brokerFixture.broker.workspaceProfiles.hostApprove(empty) == .unavailable)
}

private final class WorkspaceFreshAuthContext: FreshAuthenticationContext, @unchecked Sendable {
    var touchIDAuthenticationAllowableReuseDuration: TimeInterval = .infinity
    var result = true
    private(set) var evaluations = 0
    private(set) var invalidations = 0

    func evaluatePolicy(
        _ policy: LAPolicy,
        localizedReason: String,
        completion: @escaping @Sendable (Bool) -> Void
    ) {
        evaluations += 1
        completion(result)
    }

    func invalidate() {
        invalidations += 1
    }
}

private final class WorkspaceStatusBox: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: VaultWireStatus?

    func set(_ value: VaultWireStatus) {
        lock.lock()
        stored = value
        lock.unlock()
    }

    func get() -> VaultWireStatus? {
        lock.lock()
        defer { lock.unlock() }
        return stored
    }
}

private func workspaceStatusResponse(
    _ operation: (@escaping @Sendable (VaultWireStatus) -> Void) -> Void
) -> VaultWireStatus? {
    let box = WorkspaceStatusBox()
    operation { box.set($0) }
    return box.get()
}

@Test
func hostProfileAuthorityRequiresFreshAuthenticationForEveryMutation() throws {
    let fixture = try PersistentWorkspaceFixture()
    let context = WorkspaceFreshAuthContext()
    let authenticator = FreshAuthenticator(makeContext: { context })
    let authority = VaultWorkspaceProfileAuthority(
        store: fixture.brokerFixture.broker.workspaceProfiles,
        authenticator: authenticator
    )
    context.result = false
    #expect(workspaceStatusResponse { authority.pause(fixture.configured, completion: $0) } == .denied)
    #expect(context.touchIDAuthenticationAllowableReuseDuration == 0)
    let (service, _) = fixture.connection()
    #expect(executeAgent(service, fixture.request).status == .ok)
    context.result = true
    #expect(workspaceStatusResponse { authority.pause(fixture.configured, completion: $0) } == .ok)
    #expect(executeAgent(service, fixture.request).status == .denied)
    #expect(workspaceStatusResponse { authority.resume(fixture.configured, completion: $0) } == .ok)
    #expect(executeAgent(service, fixture.request).status == .ok)
    #expect(workspaceStatusResponse { authority.revoke(fixture.configured, completion: $0) } == .ok)
    #expect(executeAgent(service, fixture.request).status == .denied)
    #expect(context.evaluations == 4)
    #expect(context.invalidations == 4)
    #expect(authority.status.map(\.state) == [.revoked])
}

@Test
func persistentMatchRevocationAndLifecycleAreAtomic() throws {
    let fixture = try PersistentWorkspaceFixture()
    let store = fixture.brokerFixture.broker.workspaceProfiles
    let session = ConnectionSession(
        role: .mcp,
        signingIdentity: fixture.identity,
        identityRevalidator: { true }
    )
    #expect(session.attachWorkspace(fixture.workspace))
    let plan = fixture.plan
    let configured = fixture.configured
    DispatchQueue.concurrentPerform(iterations: 64) { iteration in
        switch iteration % 4 {
        case 0: _ = store.authorize(session: session, plan: plan)
        case 1: store.suspend()
        case 2: store.resume()
        default: _ = store.hostRevoke(configured)
        }
    }
    let finalRevoke = store.hostRevoke(configured)
    #expect(finalRevoke == .ok || finalRevoke == .denied)
    store.resume()
    #expect(store.authorize(session: session, plan: fixture.plan) == nil)
    let replay = ConnectionSession(
        role: .mcp,
        signingIdentity: fixture.identity,
        identityRevalidator: { true }
    )
    #expect(replay.attachWorkspace(fixture.workspace))
    #expect(store.authorize(session: replay, plan: fixture.plan) == nil)
}
