@preconcurrency import Foundation
import VaultCoreFFI
import VaultProtocol

public struct XPCClientIdentities: Sendable {
    public let requirement: String

    public init(
        teamID: String,
        cliBundleID: String,
        mcpBundleID: String,
        nativeHostBundleID: String
    ) throws {
        for value in [teamID, cliBundleID, mcpBundleID, nativeHostBundleID] {
            guard !value.isEmpty,
                  value.unicodeScalars.allSatisfy({
                      CharacterSet.alphanumerics.contains($0) || $0 == "." || $0 == "-"
                  })
            else { throw IdentityFailure.invalid }
        }
        requirement = "anchor apple generic and certificate leaf[subject.OU] = \"\(teamID)\" and " +
            "(identifier \"\(cliBundleID)\" or identifier \"\(mcpBundleID)\" or " +
            "identifier \"\(nativeHostBundleID)\")"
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
    let vault: SerializedVault
    private let sessionLock = NSLock()
    private var sessions: [UUID: ConnectionSession] = [:]

    public init(clock: any VaultClock = SystemVaultClock()) {
        let grants = ConnectionGrantStore(clock: clock)
        self.grants = grants
        vault = SerializedVault(grants: grants)
    }

    func makeConnection() -> (VaultConnection, ConnectionSession) {
        let session = ConnectionSession()
        sessionLock.lock()
        sessions[session.id] = session
        sessionLock.unlock()
        return (VaultConnection(broker: self, session: session), session)
    }

    func end(_ session: ConnectionSession) {
        session.invalidate()
        grants.erase(session: session.id)
        sessionLock.lock()
        sessions.removeValue(forKey: session.id)
        sessionLock.unlock()
    }

    func lock() -> VaultReply {
        let reply = vault.lock()
        grants.eraseAll()
        return reply
    }

    func injectGrant(session: ConnectionSession, project: String, key: String, expiresAt: UInt64) {
        grants.grant(session: session.id, project: project, key: key, expiresAt: expiresAt)
    }

    public func requestUIGrant(project: String, key: String, expiresAt: UInt64) -> VaultWireStatus {
        .uiUnavailable
    }

    public func requestUIExport() -> VaultWireStatus {
        .uiUnavailable
    }

    public func requestUIPairing() -> VaultWireStatus {
        .uiUnavailable
    }
}

final class VaultConnection: NSObject, VaultServiceProtocol, @unchecked Sendable {
    private let broker: VaultBroker
    private let session: ConnectionSession

    init(broker: VaultBroker, session: ConnectionSession) {
        self.broker = broker
        self.session = session
    }

    func status(reply: @escaping (VaultReply) -> Void) {
        guard session.isActive else {
            reply(VaultReply(status: .denied))
            return
        }
        reply(broker.vault.status())
    }

    func lock(reply: @escaping (VaultReply) -> Void) {
        guard session.isActive else {
            reply(VaultReply(status: .denied))
            return
        }
        reply(broker.lock())
    }

    func set(_ request: VaultSetRequest, reply: @escaping (VaultReply) -> Void) {
        guard session.isActive else {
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
        guard session.isActive else {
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
        guard session.isActive else {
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
        guard session.isActive else {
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
        guard session.isActive else {
            reply(VaultAgentReply(status: .denied))
            return
        }
        if let failure = request.validationFailure() {
            reply(VaultAgentReply(status: failure))
            return
        }
        reply(broker.vault.agent(session: session, request: request))
    }
}

final class ConnectionAdmission {
    let identities: XPCClientIdentities
    let broker: VaultBroker

    init(identities: XPCClientIdentities, broker: VaultBroker) {
        self.identities = identities
        self.broker = broker
    }

    @discardableResult
    func accept(_ connection: any XPCConnectionManaging) -> ConnectionSession {
        connection.setCodeSigningRequirement(identities.requirement)
        let (service, session) = broker.makeConnection()
        connection.exportedInterface = VaultWireInterface.make()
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

    public init(broker: VaultBroker, identities: XPCClientIdentities) {
        admission = ConnectionAdmission(identities: identities, broker: broker)
    }

    public func listener(_ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection) -> Bool {
        admission.accept(newConnection)
        return true
    }
}
