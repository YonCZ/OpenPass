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
        vault = SerializedVault(grants: grants)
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

    func injectGrant(session: ConnectionSession, project: String, key: String, expiresAt: UInt64) {
        grants.grant(session: session.id, project: project, key: key, expiresAt: expiresAt)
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
        approvals.waitForSubmission(session: session, request: request, epoch: snapshot.epoch, now: now, reply: reply)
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
        sessionLock.lock()
        let sessions = Array(self.sessions.values)
        sessionLock.unlock()
        for session in sessions {
            session.clearTickets()
        }
    }
}

final class VaultConnection: NSObject, VaultCLIServiceProtocol, VaultMCPServiceProtocol, VaultNativeServiceProtocol, @unchecked Sendable {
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

    func get(_ request: VaultKeyRequest, reply: @escaping (VaultReply) -> Void) {
        guard allows([.cli]) else {
            reply(VaultReply(status: .denied))
            return
        }
        if let failure = request.validationFailure() {
            reply(VaultReply(status: failure))
            return
        }
        reply(broker.vault.get(session: session, project: request.project, key: request.key))
    }

    func list(_ request: VaultProjectRequest, reply: @escaping (VaultReply) -> Void) {
        guard allows([.cli]) else {
            reply(VaultReply(status: .denied))
            return
        }
        if let failure = request.validationFailure() {
            reply(VaultReply(status: failure))
            return
        }
        reply(broker.vault.list(session: session, project: request.project))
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

    func candidates(_ request: VaultOriginRequest, reply: @escaping (VaultCandidatesReply) -> Void) {
        guard allows([.native]) else {
            reply(VaultCandidatesReply(status: .denied))
            return
        }
        if let failure = request.validationFailure() {
            reply(VaultCandidatesReply(status: failure))
            return
        }
        reply(broker.vault.candidates(session: session, broker: broker, origin: request.origin))
    }

    func selectedLogin(_ request: VaultSelectionRequest, reply: @escaping (VaultSelectedLoginReply) -> Void) {
        guard allows([.native]) else {
            reply(VaultSelectedLoginReply(status: .denied))
            return
        }
        reply(broker.vault.selectedLogin(session: session, broker: broker, request: request))
    }

    private func allows(_ roles: [VaultConnectionRole]) -> Bool {
        session.isActive && roles.contains(session.role)
    }
}

final class ConnectionAdmission {
    let identity: XPCClientIdentity
    let broker: VaultBroker

    init(identity: XPCClientIdentity, broker: VaultBroker) {
        self.identity = identity
        self.broker = broker
    }

    @discardableResult
    func accept(_ connection: any XPCConnectionManaging) -> ConnectionSession {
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

    public init(broker: VaultBroker, identity: XPCClientIdentity) {
        admission = ConnectionAdmission(identity: identity, broker: broker)
    }

    public func listener(_ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection) -> Bool {
        admission.accept(newConnection)
        return true
    }
}
