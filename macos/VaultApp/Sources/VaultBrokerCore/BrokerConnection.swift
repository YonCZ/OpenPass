@preconcurrency import Foundation
import VaultCoreFFI
import VaultProtocol

public struct XPCClientIdentity: Sendable {
    public let role: VaultConnectionRole
    public let requirement: String

    public init(teamID: String, bundleID: String, role: VaultConnectionRole) throws {
        for value in [teamID, bundleID] {
            guard !value.isEmpty,
                  value.unicodeScalars.allSatisfy({
                      CharacterSet.alphanumerics.contains($0) || $0 == "." || $0 == "-"
                  })
            else { throw IdentityFailure.invalid }
        }
        self.role = role
        requirement = "anchor apple generic and certificate leaf[subject.OU] = \"\(teamID)\" and " +
            "identifier \"\(bundleID)\""
    }

    private struct IdentityFailure: Error {
        static let invalid = Self()
    }
}

protocol XPCConnectionManaging: AnyObject {
    var exportedInterface: NSXPCInterface? { get set }
    var exportedObject: Any? { get set }
    var interruptionHandler: (() -> Void)? { get set }
    var invalidationHandler: (() -> Void)? { get set }

    func setCodeSigningRequirement(_ requirement: String)
    func activate()
}

extension NSXPCConnection: XPCConnectionManaging {}

public final class VaultBroker: @unchecked Sendable {
    let grants: ConnectionGrantStore
    let metadataGrants: ConnectionMetadataGrantStore
    public let vault: SerializedVault
    public let approvals: GrantCoordinator
    private let clock: any VaultClock
    private let sessionLock = NSLock()
    private var sessions: [UUID: ConnectionSession] = [:]

    public convenience init(clock: any VaultClock = SystemVaultClock()) {
        self.init(clock: clock, approvals: GrantCoordinator())
    }

    init(clock: any VaultClock, approvals: GrantCoordinator) {
        self.clock = clock
        self.approvals = approvals
        grants = ConnectionGrantStore(clock: clock)
        metadataGrants = ConnectionMetadataGrantStore(clock: clock)
        vault = SerializedVault(grants: grants, metadataGrants: metadataGrants)
    }

    func makeConnection(role: VaultConnectionRole = .cli) -> (VaultConnection, ConnectionSession) {
        let session = ConnectionSession(role: role)
        sessionLock.lock()
        sessions[session.id] = session
        sessionLock.unlock()
        return (VaultConnection(broker: self, session: session), session)
    }

    func end(_ session: ConnectionSession) {
        session.invalidate()
        approvals.cancel(session: session.id)
        grants.erase(session: session.id)
        metadataGrants.erase(session: session.id)
        sessionLock.lock()
        sessions.removeValue(forKey: session.id)
        sessionLock.unlock()
    }

    public func lock() -> VaultReply {
        approvals.invalidateAll()
        let reply = vault.lock()
        invalidateAuthorization()
        return reply
    }

    public func load(_ makeCore: @escaping (any VaultAuthorization) throws -> any VaultServing) throws {
        approvals.invalidateAll()
        invalidateAuthorization()
        try vault.load(makeCore)
    }

    public func approveGrant(id: UUID, duration: VaultGrantDuration) -> VaultWireStatus {
        guard let now = now() else {
            approvals.deny(id: id)
            return .denied
        }
        return approvals.approve(id: id, duration: duration, now: now) { [self] request, approvedAt in
            sessionLock.lock()
            let session = sessions[request.sessionID]
            sessionLock.unlock()
            guard let session else { return .denied }
            return vault.approveGrant(request: request, session: session, now: approvedAt)
        }
    }

    func now() -> UInt64? {
        try? clock.now()
    }

    func injectGrant(
        session: ConnectionSession,
        project: String,
        key: String,
        service: String? = nil,
        expiresAt: UInt64
    ) {
        grants.grant(
            session: session.id,
            project: project,
            key: key,
            service: service,
            expiresAt: expiresAt
        )
    }

    func injectMetadataGrant(session: ConnectionSession, project: String, expiresAt: UInt64) {
        metadataGrants.grant(session: session.id, project: project, expiresAt: expiresAt)
    }

    func requestGrant(
        session: ConnectionSession,
        request: VaultKeyRequest,
        reply: @escaping (VaultReply) -> Void
    ) {
        guard session.isActive else {
            reply(VaultReply(status: .denied))
            return
        }
        guard session.role == .cli else {
            reply(VaultReply(status: .uiUnavailable))
            return
        }
        guard request.validationFailure() == nil, let now = now() else {
            reply(VaultReply(status: .denied))
            return
        }
        let snapshot = vault.snapshot()
        guard snapshot.status == .ok else {
            reply(VaultReply(status: snapshot.status))
            return
        }
        approvals.waitForSubmission(
            session: session,
            capability: .credentialUse(project: request.project, key: request.key, service: nil),
            epoch: snapshot.epoch,
            now: now,
            reply: reply
        )
        if !session.isActive { approvals.cancel(session: session.id) }
    }

    func requestMetadataGrant(
        session: ConnectionSession,
        project: String,
        reply: @escaping (VaultReply) -> Void
    ) {
        guard session.isActive, session.role == .mcp else {
            reply(VaultReply(status: .denied))
            return
        }
        guard !project.isEmpty, project.utf8.count <= VaultWireLimits.searchProjectUTF8Bytes,
              let now = now()
        else {
            reply(VaultReply(status: .denied))
            return
        }
        let snapshot = vault.snapshot()
        guard snapshot.status == .ok else {
            reply(VaultReply(status: snapshot.status))
            return
        }
        guard metadataGrants.decision(session: session.id, project: project, now: now) != .allowed else {
            reply(VaultReply(status: .ok))
            return
        }
        approvals.waitForSubmission(
            session: session,
            capability: .metadataSearch(project: project),
            epoch: snapshot.epoch,
            now: now,
            reply: reply
        )
        if !session.isActive { approvals.cancel(session: session.id) }
    }

    func requestAgentGrant(
        session: ConnectionSession,
        service: String,
        reply: @escaping (VaultReply) -> Void
    ) {
        guard session.isActive, session.role == .mcp else {
            reply(VaultReply(status: .denied))
            return
        }
        guard VaultAgentRequest(service: service, method: "GET", path: "/").validationFailure() == nil,
              let now = now()
        else {
            reply(VaultReply(status: .denied))
            return
        }
        let snapshot = vault.snapshot()
        guard snapshot.status == .ok else {
            reply(VaultReply(status: snapshot.status))
            return
        }
        guard let binding = vault.agentBinding(service: service) else {
            reply(VaultReply(status: .denied))
            return
        }
        let decisions = binding.records.map { record in
            grants.decision(
                session: session.id,
                project: binding.project,
                key: record,
                service: service,
                now: now
            )
        }
        guard !decisions.allSatisfy({ $0 == .allowed }) else {
            reply(VaultReply(status: .ok))
            return
        }
        let capability: VaultGrantCapability = if binding.records.count == 1 {
            .credentialUse(
                project: binding.project,
                key: binding.records[0],
                service: service
            )
        } else {
            .restUse(service: service, project: binding.project, records: binding.records)
        }
        approvals.waitForSubmission(
            session: session,
            capability: capability,
            epoch: snapshot.epoch,
            now: now,
            reply: reply
        )
        if !session.isActive { approvals.cancel(session: session.id) }
    }

    public func requestUIExport() -> VaultWireStatus {
        .uiUnavailable
    }

    public func requestUIPairing() -> VaultWireStatus {
        .uiUnavailable
    }

    private func invalidateAuthorization() {
        grants.eraseAll()
        metadataGrants.eraseAll()
    }
}

final class VaultConnection: NSObject, VaultCLIServiceProtocol, VaultMCPServiceProtocol, @unchecked Sendable {
    private let broker: VaultBroker
    private let session: ConnectionSession

    init(broker: VaultBroker, session: ConnectionSession) {
        self.broker = broker
        self.session = session
    }

    func status(reply: @escaping (VaultReply) -> Void) {
        guard allows([.cli, .mcp]) else {
            reply(VaultReply(status: .denied))
            return
        }
        reply(broker.vault.status())
    }

    func lock(reply: @escaping (VaultReply) -> Void) {
        guard allows([.cli, .mcp]) else {
            reply(VaultReply(status: .denied))
            return
        }
        reply(broker.lock())
    }

    func requestGrant(_ request: VaultKeyRequest, reply: @escaping (VaultReply) -> Void) {
        guard session.isActive else {
            reply(VaultReply(status: .denied))
            return
        }
        guard session.role == .cli else {
            reply(VaultReply(status: .uiUnavailable))
            return
        }
        if let failure = request.validationFailure() {
            reply(VaultReply(status: failure))
            return
        }
        broker.requestGrant(session: session, request: request, reply: reply)
    }

    func set(_ request: VaultSetRequest, reply: @escaping (VaultReply) -> Void) {
        guard allows([.cli]) else {
            reply(VaultReply(status: .denied))
            return
        }
        if let failure = request.validationFailure() {
            reply(VaultReply(status: failure))
            return
        }
        reply(broker.vault.set(
            session: session,
            project: request.project,
            key: request.key,
            kind: request.kind!,
            value: request.value
        ))
    }

    func remove(_ request: VaultKeyRequest, reply: @escaping (VaultReply) -> Void) {
        guard allows([.cli]) else {
            reply(VaultReply(status: .denied))
            return
        }
        if let failure = request.validationFailure() {
            reply(VaultReply(status: failure))
            return
        }
        reply(broker.vault.remove(session: session, project: request.project, key: request.key))
    }

    func search(_ request: VaultSearchRequest, reply: @escaping (VaultSearchReply) -> Void) {
        guard allows([.mcp]) else {
            reply(VaultSearchReply(status: .denied))
            return
        }
        if let failure = request.validationFailure() {
            reply(VaultSearchReply(status: failure))
            return
        }
        reply(broker.vault.search(session: session, request: request))
    }

    func requestMetadataGrant(_ project: String, reply: @escaping (VaultReply) -> Void) {
        guard allows([.mcp]) else {
            reply(VaultReply(status: .denied))
            return
        }
        guard !project.isEmpty else {
            reply(VaultReply(status: .invalidRequest))
            return
        }
        if project.utf8.count > VaultWireLimits.searchProjectUTF8Bytes {
            reply(VaultReply(status: .limitExceeded))
            return
        }
        broker.requestMetadataGrant(session: session, project: project, reply: reply)
    }

    func requestAgentGrant(_ service: String, reply: @escaping (VaultReply) -> Void) {
        guard allows([.mcp]) else {
            reply(VaultReply(status: .denied))
            return
        }
        if let failure = VaultAgentRequest(service: service, method: "GET", path: "/").validationFailure() {
            reply(VaultReply(status: failure))
            return
        }
        broker.requestAgentGrant(session: session, service: service, reply: reply)
    }

    func agent(_ request: VaultAgentRequest, reply: @escaping (VaultAgentReply) -> Void) {
        guard allows([.mcp]) else {
            reply(VaultAgentReply(status: .denied))
            return
        }
        if let failure = request.validationFailure() {
            reply(VaultAgentReply(status: failure))
            return
        }
        reply(broker.vault.agent(session: session, request: request))
    }

    private func allows(_ roles: [VaultConnectionRole]) -> Bool {
        session.isActive && roles.contains(session.role)
    }
}

final class ConnectionAdmission {
    let identity: XPCClientIdentity
    let broker: VaultBroker
    let peerValidator: any PeerValidating

    init(
        identity: XPCClientIdentity,
        broker: VaultBroker,
        peerValidator: any PeerValidating = SecurityPeerValidator()
    ) {
        self.identity = identity
        self.broker = broker
        self.peerValidator = peerValidator
    }

    @discardableResult
    func accept(_ connection: any XPCConnectionManaging) -> ConnectionSession? {
        guard peerValidator.validate(connection, requirement: identity.requirement) else { return nil }
        connection.setCodeSigningRequirement(identity.requirement)
        let (service, session) = broker.makeConnection(role: identity.role)
        connection.exportedInterface = VaultWireInterface.make(role: identity.role)
        connection.exportedObject = service
        connection.interruptionHandler = { [broker, session] in
            broker.end(session)
        }
        connection.invalidationHandler = { [broker, session] in
            broker.end(session)
        }
        connection.activate()
        return session
    }
}

public final class VaultListenerDelegate: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
    private let admission: ConnectionAdmission

    public convenience init(broker: VaultBroker, identity: XPCClientIdentity) {
        self.init(broker: broker, identity: identity, peerValidator: SecurityPeerValidator())
    }

    init(broker: VaultBroker, identity: XPCClientIdentity, peerValidator: any PeerValidating) {
        admission = ConnectionAdmission(identity: identity, broker: broker, peerValidator: peerValidator)
    }

    public func listener(_ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection) -> Bool {
        admission.accept(newConnection) != nil
    }
}
