@preconcurrency import Foundation
import VaultCoreFFI
import VaultProtocol
import VaultProvisioning

public struct XPCClientIdentity: Sendable {
    public let teamID: String
    public let bundleID: String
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
        self.teamID = teamID
        self.bundleID = bundleID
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
    let operationGrants: OperationGrantStore
    let workspaceProfiles: WorkspaceProfileAuthorizationStore
    public let workspaceProfileAuthority: VaultWorkspaceProfileAuthority
    public let vault: SerializedVault
    public let approvals: GrantCoordinator
    private let clock: any VaultClock
    private let sessionLock = NSLock()
    private var sessions: [UUID: ConnectionSession] = [:]

    public convenience init(clock: any VaultClock = SystemVaultClock()) {
        self.init(clock: clock, approvals: GrantCoordinator())
    }

    init(
        clock: any VaultClock,
        approvals: GrantCoordinator = GrantCoordinator(),
        workspaceProfileStorage: (any WorkspaceProfileDataStoring)? = nil,
        freshAuthenticator: FreshAuthenticator = FreshAuthenticator()
    ) {
        self.clock = clock
        self.approvals = approvals
        grants = ConnectionGrantStore(clock: clock)
        metadataGrants = ConnectionMetadataGrantStore(clock: clock)
        let operationGrants = OperationGrantStore(clock: clock)
        self.operationGrants = operationGrants
        workspaceProfiles = WorkspaceProfileAuthorizationStore(
            storage: workspaceProfileStorage,
            revokeEphemeralAuthorizations: {
                operationGrants.eraseAll()
                approvals.invalidateAll()
            }
        )
        workspaceProfileAuthority = VaultWorkspaceProfileAuthority(
            store: workspaceProfiles,
            authenticator: freshAuthenticator
        )
        vault = SerializedVault(
            grants: grants,
            metadataGrants: metadataGrants,
            operationGrants: operationGrants,
            workspaceProfiles: workspaceProfiles
        )
    }

    func makeConnection(
        role: VaultConnectionRole = .cli,
        signingIdentity: VaultAdmittedIdentity? = nil,
        identityRevalidator: @escaping () -> Bool = { false }
    ) -> (VaultConnection, ConnectionSession) {
        let session = ConnectionSession(
            role: role,
            signingIdentity: signingIdentity,
            identityRevalidator: identityRevalidator
        )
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
        operationGrants.erase(session: session.id)
        sessionLock.lock()
        sessions.removeValue(forKey: session.id)
        sessionLock.unlock()
    }

    public func lock() -> VaultReply {
        approvals.invalidateAll()
        workspaceProfiles.suspend()
        let reply = vault.lock()
        invalidateAuthorization()
        return reply
    }

    public func load(_ makeCore: @escaping (any VaultAuthorization) throws -> any VaultServing) throws {
        approvals.invalidateAll()
        workspaceProfiles.suspend()
        invalidateAuthorization()
        try vault.load(makeCore)
        workspaceProfiles.resume()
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

    func vitalAgentInjected(
        session: ConnectionSession,
        request: VaultAgentRequest,
        approvalID: UUID?
    ) -> any VitalAgentInjected {
        SerializedVaultAgentInjection(
            vault: vault,
            session: session,
            request: request,
            approvalID: approvalID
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
            capability: .credentialUse(project: request.project, key: request.key),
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
        request: VaultAgentRequest,
        reply: @escaping (VaultAgentGrantReply) -> Void
    ) {
        guard session.isActive, session.role == .mcp else {
            reply(VaultAgentGrantReply(status: .denied))
            return
        }
        guard request.validationFailure() == nil, let now = now() else {
            reply(VaultAgentGrantReply(status: .denied))
            return
        }
        let snapshot = vault.snapshot()
        guard snapshot.status == .ok else {
            reply(VaultAgentGrantReply(status: snapshot.status))
            return
        }
        let planned = vault.agentPlan(request: request)
        guard let plan = planned.plan else {
            reply(VaultAgentGrantReply(status: planned.status))
            return
        }
        approvals.waitForAgentSubmission(
            session: session,
            plan: plan,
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
        operationGrants.eraseAll()
    }
}

private final class SerializedVaultAgentInjection: VitalAgentInjected {
    private let vault: SerializedVault
    private let session: ConnectionSession
    private var request: VaultAgentRequest?
    private var approvalID: UUID?
    private var prepared: SerializedVault.PreparedInjection?
    private var preparedProject: String?
    private var preparedRecord: String?
    private var consumed = false

    init(
        vault: SerializedVault,
        session: ConnectionSession,
        request: VaultAgentRequest,
        approvalID: UUID?
    ) {
        self.vault = vault
        self.session = session
        self.request = request
        self.approvalID = approvalID
    }

    func prepareUseOnce(project: String, record: String) -> VaultWireStatus {
        guard !consumed, let request else { return .denied }
        consumed = true
        self.request = nil
        let approvalID = self.approvalID
        self.approvalID = nil
        switch vault.prepareInjectedUseOnce(
            session: session,
            request: request,
            approvalID: approvalID,
            project: project,
            record: record
        ) {
        case .failure(let status):
            return status
        case .prepared(let prepared):
            self.prepared = prepared
            preparedProject = project
            preparedRecord = record
            return .ok
        }
    }

    func injectedUseOnce(
        project: String,
        record: String,
        secretBytes: NSMutableData
    ) -> VaultAgentReply {
        defer {
            secretBytes.resetBytes(in: NSRange(location: 0, length: secretBytes.length))
            secretBytes.length = 0
        }
        if prepared == nil, !consumed {
            let status = prepareUseOnce(project: project, record: record)
            guard status == .ok else { return VaultAgentReply(status: status) }
        }
        guard let prepared, preparedProject == project, preparedRecord == record else {
            return VaultAgentReply(status: .denied)
        }
        self.prepared = nil
        preparedProject = nil
        preparedRecord = nil
        return vault.injectedUseOnce(
            session: session,
            prepared: prepared,
            project: project,
            record: record,
            secretBytes: secretBytes
        )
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

    func bootstrapWorkspace(
        _ attestation: VaultWorkspaceLaunchAttestation,
        reply: @escaping (VaultReply) -> Void
    ) {
        guard allows([.mcp]), attestation.validationFailure() == nil,
              session.attachWorkspace(attestation)
        else {
            reply(VaultReply(status: .denied))
            return
        }
        reply(VaultReply(status: .ok))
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

    func requestAgentGrant(
        _ request: VaultAgentRequest,
        reply: @escaping (VaultAgentGrantReply) -> Void
    ) {
        guard allows([.mcp]) else {
            reply(VaultAgentGrantReply(status: .denied))
            return
        }
        if let failure = request.validationFailure() {
            reply(VaultAgentGrantReply(status: failure))
            return
        }
        broker.requestAgentGrant(session: session, request: request, reply: reply)
    }

    func agent(
        _ request: VaultAgentRequest,
        approvalID: NSUUID?,
        reply: @escaping (VaultAgentReply) -> Void
    ) {
        guard allows([.mcp]) else {
            reply(VaultAgentReply(status: .denied))
            return
        }
        if let failure = request.validationFailure() {
            reply(VaultAgentReply(status: failure))
            return
        }
        reply(broker.vault.agent(
            session: session,
            request: request,
            approvalID: approvalID.map { $0 as UUID }
        ))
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
        guard let admitted = peerValidator.admit(connection, identity: identity) else { return nil }
        connection.setCodeSigningRequirement(identity.requirement)
        let (service, session) = broker.makeConnection(
            role: identity.role,
            signingIdentity: admitted,
            identityRevalidator: { [peerValidator] in peerValidator.revalidate(admitted) }
        )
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
