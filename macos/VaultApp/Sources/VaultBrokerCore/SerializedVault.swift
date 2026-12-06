import Foundation
import VaultCoreFFI
import VaultProtocol

private struct DurableVaultFailure: Error {
    let underlying: any Error
}

final class VaultCoreExecutionState: @unchecked Sendable {
    private let condition = NSCondition()
    private var jobs: [() -> Void] = []
    private var stopping = false
    private var workerID: ObjectIdentifier?
    private let finished = DispatchGroup()

    var isRunning: Bool {
        condition.lock()
        defer { condition.unlock() }
        return !stopping
    }

    var isWorkerThread: Bool {
        workerID == ObjectIdentifier(Thread.current)
    }

    init() {
        finished.enter()
        let thread = Thread { [self] in
            run()
            finished.leave()
        }
        workerID = ObjectIdentifier(thread)
        thread.name = "com.openpass.vault.core"
        thread.start()
    }

    func enqueue(_ job: @escaping () -> Void) -> Bool {
        condition.lock()
        defer { condition.unlock() }
        guard !stopping else { return false }
        jobs.append(job)
        condition.signal()
        return true
    }

    func stop() {
        condition.lock()
        stopping = true
        condition.signal()
        condition.unlock()
        if !isWorkerThread { waitUntilFinished() }
    }

    func waitUntilFinished() {
        finished.wait()
    }

    private func run() {
        while let job = nextJob() {
            job()
        }
    }

    private func nextJob() -> (() -> Void)? {
        condition.lock()
        defer { condition.unlock() }
        while jobs.isEmpty && !stopping {
            condition.wait()
        }
        if jobs.isEmpty && stopping { return nil }
        return jobs.removeFirst()
    }
}

final class VaultCoreExecutor: @unchecked Sendable {
    private let state: VaultCoreExecutionState

    init() {
        state = VaultCoreExecutionState()
    }

    var isRunning: Bool { state.isRunning }

    var isWorkerThread: Bool { state.isWorkerThread }

    func sync<T>(_ operation: @escaping () -> T) -> T {
        if state.isWorkerThread { return operation() }
        let done = DispatchSemaphore(value: 0)
        var result: T!
        guard state.enqueue({
            result = operation()
            done.signal()
        }) else { preconditionFailure("vault core executor stopped") }
        done.wait()
        return result
    }

    func sync<T>(_ operation: @escaping () throws -> T) throws -> T {
        if state.isWorkerThread { return try operation() }
        let done = DispatchSemaphore(value: 0)
        var result: Result<T, any Error>!
        guard state.enqueue({
            result = Result { try operation() }
            done.signal()
        }) else { throw VaultCoreError.invalidBuffer }
        done.wait()
        return try result.get()
    }

    @discardableResult
    func enqueue(_ operation: @escaping () -> Void) -> Bool {
        state.enqueue(operation)
    }

    func shutdown() {
        state.stop()
    }

    func waitUntilFinished() {
        state.waitUntilFinished()
    }

    deinit {
        shutdown()
    }
}

public struct VaultAgentBinding: Equatable {
    public static let supabaseRecordNames = ["SUPABASE_URL", "SUPABASE_KEY"]

    public let service: String
    public let project: String
    public let projectRef: String?
    public let records: [String]

    init(service: String, project: String, projectRef: String? = nil, records: [String]) {
        self.service = service
        self.project = project
        self.projectRef = projectRef
        self.records = records
    }
}

public protocol VaultServing {
    func createRecord(
        project: String,
        name: String,
        kind: VaultSecretKind,
        value: String
    ) throws -> VaultRecordMutation
    func createRecord(
        project: String,
        name: String,
        kind: VaultSecretKind,
        value: String,
        url: String?,
        username: String?,
        notes: String?
    ) throws -> VaultRecordMutation
    func updateRecord(id: UUID, baseRevision: UInt64, value: String) throws -> VaultRecordMutation
    func updateRecord(
        id: UUID,
        baseRevision: UInt64,
        value: String,
        url: String?,
        username: String?,
        notes: String?
    ) throws -> VaultRecordMutation
    func deleteRecord(id: UUID, baseRevision: UInt64) throws -> VaultRecordMutation
    func listRecords(project: String) throws -> [VaultRecordMetadata]
    func paletteMetadata() throws -> [VaultRecordMetadata]
    func commit() throws
    func merge(_ envelope: Data, vaultID: UUID) throws -> Data
    func configureAgentAudit(url: URL) throws
    func configureGitHub(project: String, record: String) throws
    func configureSupabase(alias: String, projectRef: String, project: String) throws
    func agentBinding(service: String) -> VaultAgentBinding?
    func agentRequest(
        service: String,
        operation: String,
        arguments: [String: String],
        body: String?
    ) throws -> VaultAgentResponse
    func close() throws
}

public final class CoreVaultServing: VaultServing {
    private let core: VaultCore
    private let openingRecipientID: UUID
    private let retainedRecipientIDs: [UUID]
    private let writeEnvelope: (Data) throws -> Void
    private var agentBindings: [String: VaultAgentBinding] = [:]

    public convenience init(
        core: VaultCore,
        recipientID: UUID,
        writeEnvelope: @escaping (Data) throws -> Void
    ) {
        self.init(
            core: core,
            openingRecipientID: recipientID,
            retainedRecipientIDs: [recipientID],
            writeEnvelope: writeEnvelope
        )
    }

    public init(
        core: VaultCore,
        openingRecipientID: UUID,
        retainedRecipientIDs: [UUID],
        writeEnvelope: @escaping (Data) throws -> Void
    ) {
        self.core = core
        self.openingRecipientID = openingRecipientID
        self.retainedRecipientIDs = retainedRecipientIDs
        self.writeEnvelope = writeEnvelope
    }

    public func createRecord(
        project: String,
        name: String,
        kind: VaultSecretKind,
        value: String
    ) throws -> VaultRecordMutation {
        try core.createRecord(project: project, name: name, kind: kind, value: value)
    }

    public func createRecord(
        project: String,
        name: String,
        kind: VaultSecretKind,
        value: String,
        url: String?,
        username: String?,
        notes: String?
    ) throws -> VaultRecordMutation {
        try core.createRecord(
            project: project,
            name: name,
            kind: kind,
            value: value,
            url: url,
            username: username,
            notes: notes
        )
    }

    public func updateRecord(id: UUID, baseRevision: UInt64, value: String) throws -> VaultRecordMutation {
        try core.updateRecord(id: id, baseRevision: baseRevision, value: value)
    }

    public func updateRecord(
        id: UUID,
        baseRevision: UInt64,
        value: String,
        url: String?,
        username: String?,
        notes: String?
    ) throws -> VaultRecordMutation {
        try core.updateRecord(
            id: id,
            baseRevision: baseRevision,
            value: value,
            url: url,
            username: username,
            notes: notes
        )
    }

    public func deleteRecord(id: UUID, baseRevision: UInt64) throws -> VaultRecordMutation {
        try core.deleteRecord(id: id, baseRevision: baseRevision)
    }

    public func listRecords(project: String) throws -> [VaultRecordMetadata] {
        try core.listRecords(project: project)
    }

    public func paletteMetadata() throws -> [VaultRecordMetadata] {
        try core.paletteMetadata()
    }

    public func commit() throws {
        let envelope = if retainedRecipientIDs.count == 1 {
            try core.seal(recipientID: retainedRecipientIDs[0])
        } else {
            try core.seal(recipientIDs: retainedRecipientIDs)
        }
        do {
            try writeEnvelope(envelope)
        } catch {
            try? core.discardPending()
            throw error
        }
        try core.commitPending()
    }

    public func merge(_ envelope: Data, vaultID: UUID) throws -> Data {
        let merged = try core.merge(
            envelope,
            expectedVaultID: vaultID,
            openingRecipientID: openingRecipientID,
            retainedRecipientIDs: retainedRecipientIDs
        )
        do {
            try writeEnvelope(merged)
        } catch {
            try? core.discardPending()
            throw DurableVaultFailure(underlying: error)
        }
        do {
            try core.commitPending()
        } catch {
            throw DurableVaultFailure(underlying: error)
        }
        return merged
    }

    public func configureAgentAudit(url: URL) throws {
        try core.configureAgentAudit(url: url)
    }

    public func configureGitHub(project: String, record: String) throws {
        try core.configureGitHub(project: project, record: record)
        agentBindings["github"] = VaultAgentBinding(
            service: "github",
            project: project,
            records: [record]
        )
    }

    public func configureSupabase(alias: String, projectRef: String, project: String) throws {
        try core.configureSupabase(alias: alias, projectRef: projectRef, project: project)
        agentBindings[alias] = VaultAgentBinding(
            service: alias,
            project: project,
            projectRef: projectRef,
            records: VaultAgentBinding.supabaseRecordNames
        )
    }

    public func agentBinding(service: String) -> VaultAgentBinding? {
        agentBindings[service]
    }

    public func agentRequest(
        service: String,
        operation: String,
        arguments: [String: String],
        body: String?
    ) throws -> VaultAgentResponse {
        try core.agentRequest(
            service: service,
            operation: operation,
            arguments: arguments,
            body: body
        )
    }

    public func close() throws {
        try core.close()
    }
}

public final class SerializedVault: @unchecked Sendable {
    private enum State {
        case locked
        case ready
        case reloadRequired
    }

    let executor = VaultCoreExecutor()
    private let grants: ConnectionGrantStore
    private let metadataGrants: ConnectionMetadataGrantStore
    private let authorization: ScopedVaultAuthorization
    private var core: (any VaultServing)?
    private var state = State.locked
    private var epoch: UInt64 = 1

    public convenience init(clock: any VaultClock = SystemVaultClock()) {
        let grants = ConnectionGrantStore(clock: clock)
        self.init(grants: grants, metadataGrants: ConnectionMetadataGrantStore(clock: clock))
    }

    init(grants: ConnectionGrantStore, metadataGrants: ConnectionMetadataGrantStore) {
        self.grants = grants
        self.metadataGrants = metadataGrants
        authorization = ScopedVaultAuthorization(grants: grants)
    }

    public func load(_ makeCore: @escaping (any VaultAuthorization) throws -> any VaultServing) throws {
        try executor.sync { [self] in
            epoch &+= 1
            try? core?.close()
            core = nil
            state = .locked
            let loaded = try makeCore(authorization)
            core = loaded
            state = .ready
        }
    }

    func snapshot() -> (status: VaultWireStatus, epoch: UInt64) {
        executor.sync { [self] in
            let status: VaultWireStatus = switch state {
            case .locked: .locked
            case .ready: .ok
            case .reloadRequired: .reloadRequired
            }
            return (status, epoch)
        }
    }

    public func merge(_ envelope: Data, vaultID: UUID) throws -> Data {
        try executor.sync { [self] in
            guard state == .ready, let core else { throw VaultCoreError.invalidBuffer }
            do {
                return try core.merge(envelope, vaultID: vaultID)
            } catch let failure as DurableVaultFailure {
                requireReload(core)
                throw failure.underlying
            } catch {
                throw error
            }
        }
    }

    public func status() -> VaultReply {
        executor.sync { [self] in
            switch state {
            case .locked: VaultReply(status: .locked)
            case .ready: VaultReply(status: .ok)
            case .reloadRequired: VaultReply(status: .reloadRequired)
            }
        }
    }

    public func lock() -> VaultReply {
        executor.sync { [self] in
            epoch &+= 1
            if state != .reloadRequired {
                try? core?.close()
                core = nil
                state = .locked
            }
            return VaultReply(status: state == .reloadRequired ? .reloadRequired : .ok)
        }
    }

    func approveGrant(request: VaultGrantRequest, session: ConnectionSession, now: UInt64) -> VaultWireStatus {
        executor.sync { [self] in
            let duration = request.duration.rawValue
            guard state == .ready,
                  session.isActive,
                  session.role == request.capability.requiredRole,
                  request.role == request.capability.requiredRole,
                  request.sessionID == session.id,
                  request.epoch == epoch,
                  now < request.deadline,
                  now <= UInt64.max - duration,
                  duration <= request.capability.maximumDuration.rawValue
            else { return state == .locked ? .locked : state == .reloadRequired ? .reloadRequired : .denied }
            switch request.capability {
            case .credentialUse(let project, let key, let service):
                guard grants.grantAll(
                    session: session.id,
                    credentials: [(project, key, service)],
                    expiresAt: now + duration,
                    isActive: { session.isActive }
                ) else { return .denied }
            case .supabaseUse(let service, _, let project):
                guard grants.grantAll(
                    session: session.id,
                    credentials: VaultAgentBinding.supabaseRecordNames.map { (project, $0, service) },
                    expiresAt: now + duration,
                    isActive: { session.isActive }
                ) else { return .denied }
            case .metadataSearch(let project):
                metadataGrants.grant(session: session.id, project: project, expiresAt: now + duration)
                guard session.isActive else {
                    metadataGrants.revoke(session: session.id, project: project)
                    return .denied
                }
            }
            return .ok
        }
    }

    public func paletteMetadata() -> VaultReply {
        executor.sync { [self] in
            guard state == .ready, let core else { return stateReply() }
            authorization.scopeToOwnerPalette()
            defer { authorization.clearScope() }
            do {
                let records = try core.paletteMetadata()
                guard records.count <= VaultWireLimits.metadataCount else {
                    return VaultReply(status: .limitExceeded)
                }
                let metadata = try records.map(Self.metadata)
                return VaultReply(status: .ok, metadata: metadata)
            } catch InputFailure.invalid {
                return VaultReply(status: .unavailable)
            } catch {
                return Self.reply(for: error)
            }
        }
    }

    func search(session: ConnectionSession, request: VaultSearchRequest) -> VaultSearchReply {
        executor.sync { [self] in
            guard let core = usableCore(session) else {
                return VaultSearchReply(status: stateReply().status ?? .denied)
            }
            if let failure = request.validationFailure() { return VaultSearchReply(status: failure) }
            guard metadataGrants.decision(
                session: session.id,
                project: request.project
            ) == .allowed else { return VaultSearchReply(status: .denied) }
            authorization.scopeToOwnerMetadataSearch(project: request.project)
            defer { authorization.clearScope() }
            do {
                let listed = try core.listRecords(project: request.project)
                var matches: [(name: String, kind: VaultWireSecretKind)] = []
                for record in listed where record.project.contains(request.query) ||
                    record.name.contains(request.query) {
                    guard let kind = VaultWireSecretKind(rawValue: Int32(record.kind.rawValue)) else {
                        return VaultSearchReply(status: .unavailable)
                    }
                    matches.append((record.name, kind))
                    if matches.count == VaultWireLimits.searchResultCount + 1 { break }
                }
                matches.sort {
                    $0.name == $1.name ? $0.kind.rawValue < $1.kind.rawValue : $0.name < $1.name
                }
                let truncated = matches.count > VaultWireLimits.searchResultCount
                let records = matches.prefix(VaultWireLimits.searchResultCount).map {
                    VaultSearchRecord(project: request.project, name: $0.name, kind: $0.kind)
                }
                guard session.isActive else { return VaultSearchReply(status: .denied) }
                return VaultSearchReply(status: .ok, records: records, truncated: truncated)
            } catch InputFailure.invalid {
                return VaultSearchReply(status: .invalidRequest)
            } catch InputFailure.limit {
                return VaultSearchReply(status: .limitExceeded)
            } catch {
                return VaultSearchReply(status: Self.reply(for: error).status ?? .unavailable)
            }
        }
    }

    func agentBinding(service: String) -> VaultAgentBinding? {
        executor.sync { [self] in
            guard state == .ready, let core else { return nil }
            return core.agentBinding(service: service)
        }
    }

    public func configureAgentAudit(url: URL) throws {
        try executor.sync { [self] in
            guard state == .ready, let core else { throw VaultCoreError.invalidBuffer }
            try core.configureAgentAudit(url: url)
        }
    }

    public func configureGitHub(project: String, record: String) throws {
        try executor.sync { [self] in
            guard state == .ready, let core else { throw VaultCoreError.invalidBuffer }
            try core.configureGitHub(project: project, record: record)
        }
    }

    public func configureSupabase(alias: String, projectRef: String, project: String) throws {
        try executor.sync { [self] in
            guard state == .ready, let core else { throw VaultCoreError.invalidBuffer }
            try core.configureSupabase(alias: alias, projectRef: projectRef, project: project)
        }
    }

    func agent(session: ConnectionSession, request: VaultAgentRequest) -> VaultAgentReply {
        executor.sync { [self] in
            guard let core = usableCore(session) else {
                return VaultAgentReply(status: stateReply().status ?? .denied)
            }
            guard let binding = core.agentBinding(service: request.service) else {
                return VaultAgentReply(status: .denied)
            }
            let decisions = binding.records.map { record in
                grants.decision(
                    session: session.id,
                    project: binding.project,
                    key: record,
                    service: request.service
                )
            }
            guard decisions.allSatisfy({ $0 == .allowed }) else {
                return VaultAgentReply(
                    status: decisions.contains(.grantExpired) ? .grantExpired : .denied
                )
            }
            authorization.scope(to: session.id, service: request.service)
            defer { authorization.clearScope() }
            do {
                let body = try request.body.map {
                    guard let text = String(data: $0, encoding: .utf8) else { throw InputFailure.invalid }
                    return text
                }
                let response = try core.agentRequest(
                    service: request.service,
                    operation: request.operation,
                    arguments: request.arguments,
                    body: body
                )
                guard session.isActive else { return VaultAgentReply(status: .denied) }
                return VaultAgentReply(status: .ok, httpStatus: response.status, body: response.body)
            } catch InputFailure.limit {
                return VaultAgentReply(status: .limitExceeded)
            } catch InputFailure.invalid {
                return VaultAgentReply(status: .invalidRequest)
            } catch {
                return Self.agentReply(for: error)
            }
        }
    }

    public func close() throws {
        try executor.sync { [self] in
            epoch &+= 1
            if state != .reloadRequired { state = .locked }
            try core?.close()
            core = nil
        }
        executor.shutdown()
    }

    deinit {
        let core = self.core
        if executor.isRunning {
            executor.sync {
                try? core?.close()
            }
        }
        executor.shutdown()
    }

    func set(
        session: ConnectionSession,
        project: String,
        key: String,
        kind: VaultWireSecretKind,
        value: Data
    ) -> VaultReply {
        executor.sync { [self] in
            guard let core = usableCore(session) else { return stateReply() }
            switch grants.decision(session: session.id, project: project, key: key) {
            case .allowed: break
            case .grantExpired: return VaultReply(status: .grantExpired)
            case .projectDenied, .recordDenied: return VaultReply(status: .denied)
            }
            guard let value = String(data: value, encoding: .utf8) else {
                return VaultReply(status: .invalidRequest)
            }
            authorization.scope(to: session.id)
            defer { authorization.clearScope() }
            do {
                let existing = try core.listRecords(project: project).first { $0.name == key }
                let mutation = try existing.map {
                    try core.updateRecord(id: $0.id, baseRevision: $0.revision, value: value)
                } ?? core.createRecord(
                    project: project,
                    name: key,
                    kind: Self.kind(kind),
                    value: value
                )
                do {
                    try core.commit()
                } catch {
                    requireReload(core)
                    return VaultReply(status: .reloadRequired)
                }
                guard session.isActive else { return VaultReply(status: .denied) }
                return VaultReply(
                    status: .ok,
                    mutation: VaultMutation(id: mutation.id, revision: mutation.revision)
                )
            } catch {
                return Self.reply(for: error)
            }
        }
    }

    func remove(session: ConnectionSession, project: String, key: String) -> VaultReply {
        executor.sync { [self] in
            guard let core = usableCore(session) else { return stateReply() }
            switch grants.decision(session: session.id, project: project, key: key) {
            case .allowed: break
            case .grantExpired: return VaultReply(status: .grantExpired)
            case .projectDenied, .recordDenied: return VaultReply(status: .denied)
            }
            authorization.scope(to: session.id)
            defer { authorization.clearScope() }
            do {
                guard let record = try core.listRecords(project: project).first(where: { $0.name == key }) else {
                    return VaultReply(status: .notFound)
                }
                let mutation = try core.deleteRecord(id: record.id, baseRevision: record.revision)
                do {
                    try core.commit()
                } catch {
                    requireReload(core)
                    return VaultReply(status: .reloadRequired)
                }
                guard session.isActive else { return VaultReply(status: .denied) }
                return VaultReply(
                    status: .ok,
                    mutation: VaultMutation(id: mutation.id, revision: mutation.revision)
                )
            } catch {
                return Self.reply(for: error)
            }
        }
    }

    private func usableCore(_ session: ConnectionSession) -> (any VaultServing)? {
        guard session.isActive, state == .ready else { return nil }
        return core
    }

    private func stateReply() -> VaultReply {
        switch state {
        case .locked: VaultReply(status: .locked)
        case .reloadRequired: VaultReply(status: .reloadRequired)
        case .ready: VaultReply(status: .denied)
        }
    }

    private func requireReload(_ core: any VaultServing) {
        try? core.close()
        self.core = nil
        state = .reloadRequired
    }

    private static func metadata(_ record: VaultRecordMetadata) throws -> VaultMetadata {
        guard let kind = VaultWireSecretKind(rawValue: Int32(record.kind.rawValue)) else {
            throw InputFailure.invalid
        }
        return VaultMetadata(
            id: record.id,
            project: record.project,
            key: record.name,
            kind: kind,
            url: record.url,
            username: record.username,
            modified: record.modified,
            revision: record.revision
        )
    }

    private static func kind(_ kind: VaultWireSecretKind) -> VaultSecretKind {
        switch kind {
        case .env: .env
        case .apiKey: .apiKey
        case .login: .login
        case .note: .note
        }
    }

    private static func agentReply(for error: any Error) -> VaultAgentReply {
        guard case VaultCoreError.operation(let code, _) = error else {
            return VaultAgentReply(status: .unavailable)
        }
        return switch code {
        case 1: VaultAgentReply(status: .invalidRequest)
        case 8: VaultAgentReply(status: .limitExceeded)
        case 19: VaultAgentReply(status: .grantExpired)
        case 20, 21, 29: VaultAgentReply(status: .denied)
        default: VaultAgentReply(status: .unavailable)
        }
    }

    private static func reply(for error: any Error) -> VaultReply {
        guard case VaultCoreError.operation(let code, _) = error else {
            return VaultReply(status: .unavailable)
        }
        return switch code {
        case 1: VaultReply(status: .invalidRequest)
        case 8: VaultReply(status: .limitExceeded)
        case 19: VaultReply(status: .grantExpired)
        case 20, 21: VaultReply(status: .denied)
        case 22: VaultReply(status: .notFound)
        case 23, 24, 25: VaultReply(status: .conflict)
        default: VaultReply(status: .unavailable)
        }
    }

    private enum InputFailure: Error {
        case invalid
        case limit
    }
}
