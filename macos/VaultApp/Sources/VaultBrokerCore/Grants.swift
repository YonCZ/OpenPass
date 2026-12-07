import Foundation
import VaultCoreFFI
import VaultProtocol

public struct SystemVaultClock: VaultClock {
    public init() {}

    public func now() throws -> UInt64 {
        UInt64(Date().timeIntervalSince1970)
    }
}

struct ConnectionWorkspaceScope {
    let identity: VaultAdmittedIdentity
    let workspace: VaultWorkspaceLaunchAttestation
}

final class ConnectionSession: @unchecked Sendable {
    let id = UUID()
    let role: VaultConnectionRole
    let signingIdentity: VaultAdmittedIdentity?
    private let identityRevalidator: () -> Bool
    private let lock = NSLock()
    private var active = true
    private var attachedWorkspace: VaultWorkspaceLaunchAttestation?

    init(
        role: VaultConnectionRole = .cli,
        signingIdentity: VaultAdmittedIdentity? = nil,
        identityRevalidator: @escaping () -> Bool = { false }
    ) {
        self.role = role
        self.signingIdentity = signingIdentity
        self.identityRevalidator = identityRevalidator
    }

    var isActive: Bool {
        lock.lock()
        defer { lock.unlock() }
        return active
    }

    var workspaceScope: ConnectionWorkspaceScope? {
        lock.lock()
        defer { lock.unlock() }
        guard active, let identity = signingIdentity, let attachedWorkspace else { return nil }
        return ConnectionWorkspaceScope(identity: identity, workspace: attachedWorkspace)
    }

    func attachWorkspace(_ workspace: VaultWorkspaceLaunchAttestation) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard active, role == .mcp, signingIdentity?.role == .mcp,
              attachedWorkspace == nil,
              workspace.validationFailure() == nil,
              VaultWorkspaceLaunch.isCurrent(workspace)
        else { return false }
        attachedWorkspace = workspace
        return true
    }

    func revalidatePersistentAuthorization() -> Bool {
        lock.lock()
        let active = active
        let workspace = attachedWorkspace
        lock.unlock()
        guard active, let workspace, VaultWorkspaceLaunch.isCurrent(workspace), identityRevalidator() else {
            return false
        }
        return isActive
    }

    func invalidate() {
        lock.lock()
        active = false
        attachedWorkspace = nil
        lock.unlock()
    }
}

final class ConnectionGrantStore: @unchecked Sendable {
    struct Grant {
        let project: String
        let key: String
        let service: String?
        let expiresAt: UInt64
    }

    private let lock = NSLock()
    private let clock: any VaultClock
    private var grants: [UUID: [Grant]] = [:]

    init(clock: any VaultClock) {
        self.clock = clock
    }

    func grant(session: UUID, project: String, key: String, service: String? = nil, expiresAt: UInt64) {
        lock.lock()
        insert(
            session: session,
            project: project,
            key: key,
            service: service,
            expiresAt: expiresAt
        )
        lock.unlock()
    }

    func grantAll(
        session: UUID,
        credentials: [(project: String, key: String, service: String?)],
        expiresAt: UInt64,
        isActive: () -> Bool
    ) -> Bool {
        lock.lock()
        let previous = grants[session]
        for credential in credentials {
            insert(
                session: session,
                project: credential.project,
                key: credential.key,
                service: credential.service,
                expiresAt: expiresAt
            )
        }
        guard isActive() else {
            if let previous {
                grants[session] = previous
            } else {
                grants.removeValue(forKey: session)
            }
            lock.unlock()
            return false
        }
        lock.unlock()
        return true
    }

    private func insert(
        session: UUID,
        project: String,
        key: String,
        service: String?,
        expiresAt: UInt64
    ) {
        grants[session, default: []].removeAll {
            $0.project == project && $0.key == key && $0.service == service
        }
        grants[session, default: []].append(
            Grant(project: project, key: key, service: service, expiresAt: expiresAt)
        )
    }

    func revoke(session: UUID, project: String, key: String, service: String? = nil) {
        lock.lock()
        grants[session]?.removeAll {
            $0.project == project && $0.key == key && $0.service == service
        }
        lock.unlock()
    }

    func erase(session: UUID) {
        lock.lock()
        grants.removeValue(forKey: session)
        lock.unlock()
    }

    func eraseAll() {
        lock.lock()
        grants.removeAll()
        lock.unlock()
    }

    func decision(
        session: UUID,
        project: String,
        key: String,
        service: String? = nil
    ) -> VaultAuthorizationDecision {
        guard let now = try? clock.now() else { return .recordDenied }
        return decision(session: session, project: project, key: key, service: service, now: now)
    }

    func decision(
        session: UUID,
        project: String,
        key: String,
        service: String? = nil,
        now: UInt64
    ) -> VaultAuthorizationDecision {
        lock.lock()
        let candidates = grants[session]?.filter {
            $0.project == project && $0.key == key && $0.service == service
        } ?? []
        lock.unlock()
        guard !candidates.isEmpty else { return .recordDenied }
        return candidates.contains { now < $0.expiresAt } ? .allowed : .grantExpired
    }
}

final class ConnectionMetadataGrantStore: @unchecked Sendable {
    struct Grant {
        let project: String
        let expiresAt: UInt64
    }

    private let lock = NSLock()
    private let clock: any VaultClock
    private var grants: [UUID: [Grant]] = [:]

    init(clock: any VaultClock) {
        self.clock = clock
    }

    func grant(session: UUID, project: String, expiresAt: UInt64) {
        lock.lock()
        grants[session, default: []].removeAll { $0.project == project }
        grants[session, default: []].append(Grant(project: project, expiresAt: expiresAt))
        lock.unlock()
    }

    func revoke(session: UUID, project: String) {
        lock.lock()
        grants[session]?.removeAll { $0.project == project }
        lock.unlock()
    }

    func erase(session: UUID) {
        lock.lock()
        grants.removeValue(forKey: session)
        lock.unlock()
    }

    func eraseAll() {
        lock.lock()
        grants.removeAll()
        lock.unlock()
    }

    func decision(session: UUID, project: String) -> VaultAuthorizationDecision {
        guard let now = try? clock.now() else { return .recordDenied }
        return decision(session: session, project: project, now: now)
    }

    func decision(session: UUID, project: String, now: UInt64) -> VaultAuthorizationDecision {
        lock.lock()
        let granted = grants[session]?.contains { $0.project == project && now < $0.expiresAt } ?? false
        lock.unlock()
        return granted ? .allowed : .recordDenied
    }
}

final class OperationGrantStore: @unchecked Sendable {
    static let lifetime: UInt64 = 60

    struct ApprovedOperation {
        let plan: VaultAgentRequestPlan
        let records: Set<VaultAgentRecordBinding>
    }

    enum ConsumeResult {
        case approved(ApprovedOperation)
        case denied
        case expired
    }

    private struct Entry {
        let session: UUID
        let role: VaultConnectionRole
        let plan: VaultAgentRequestPlan
        let epoch: UInt64
        let expiresAt: UInt64
    }

    private let lock = NSLock()
    private let clock: any VaultClock
    private var entries: [UUID: Entry] = [:]

    init(clock: any VaultClock = SystemVaultClock()) {
        self.clock = clock
    }

    func insert(
        id: UUID,
        session: ConnectionSession,
        plan: VaultAgentRequestPlan,
        epoch: UInt64,
        expiresAt: UInt64,
        isActive: () -> Bool
    ) -> Bool {
        lock.lock()
        guard isActive() else {
            lock.unlock()
            return false
        }
        entries[id] = Entry(
            session: session.id,
            role: session.role,
            plan: plan,
            epoch: epoch,
            expiresAt: expiresAt
        )
        lock.unlock()
        return true
    }

    func consume(
        id: UUID?,
        session: ConnectionSession,
        plan: VaultAgentRequestPlan,
        epoch: UInt64,
        isActive: () -> Bool
    ) -> ConsumeResult {
        guard let id, let now = try? clock.now() else { return .denied }
        lock.lock()
        guard let entry = entries[id],
              isActive(),
              session.role == .mcp,
              entry.session == session.id,
              entry.role == session.role,
              entry.plan == plan,
              entry.epoch == epoch
        else {
            lock.unlock()
            return .denied
        }
        entries.removeValue(forKey: id)
        lock.unlock()
        guard now < entry.expiresAt else { return .expired }
        return .approved(ApprovedOperation(plan: entry.plan, records: Set(entry.plan.records)))
    }

    func erase(session: UUID) {
        lock.lock()
        entries = entries.filter { $0.value.session != session }
        lock.unlock()
    }

    func eraseAll() {
        lock.lock()
        entries.removeAll()
        lock.unlock()
    }
}

final class ScopedVaultAuthorization: VaultAuthorization, @unchecked Sendable {
    private enum Scope {
        case client(UUID)
        case approvedOperation(Set<VaultAgentRecordBinding>)
        case ownerPalette
        case ownerMetadataSearch(String)
    }

    private let grants: ConnectionGrantStore
    private var activeScope: Scope?

    init(grants: ConnectionGrantStore) {
        self.grants = grants
    }

    func scope(to session: UUID) {
        precondition(activeScope == nil)
        activeScope = .client(session)
    }

    func scopeToApprovedOperation(_ records: Set<VaultAgentRecordBinding>) {
        precondition(activeScope == nil)
        activeScope = .approvedOperation(records)
    }

    func scopeToOwnerPalette() {
        precondition(activeScope == nil)
        activeScope = .ownerPalette
    }

    func scopeToOwnerMetadataSearch(project: String) {
        precondition(activeScope == nil)
        activeScope = .ownerMetadataSearch(project)
    }

    func clearScope() {
        activeScope = nil
    }

    func authorize(project: String, name: String, now: UInt64) throws -> VaultAuthorizationDecision {
        switch activeScope {
        case .client(let session):
            grants.decision(session: session, project: project, key: name, now: now)
        case .approvedOperation(let records):
            records.contains(VaultAgentRecordBinding(project: project, record: name)) ? .allowed : .recordDenied
        case .ownerPalette:
            .allowed
        case .ownerMetadataSearch(let approvedProject):
            project == approvedProject ? .allowed : .recordDenied
        case nil:
            .recordDenied
        }
    }
}
