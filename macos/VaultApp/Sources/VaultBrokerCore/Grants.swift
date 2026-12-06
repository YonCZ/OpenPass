import Foundation
import VaultCoreFFI
import VaultProtocol

public struct SystemVaultClock: VaultClock {
    public init() {}

    public func now() throws -> UInt64 {
        UInt64(Date().timeIntervalSince1970)
    }
}

final class ConnectionSession: @unchecked Sendable {
    let id = UUID()
    let role: VaultConnectionRole
    private let lock = NSLock()
    private var active = true

    init(role: VaultConnectionRole = .cli) {
        self.role = role
    }

    var isActive: Bool {
        lock.lock()
        defer { lock.unlock() }
        return active
    }

    func invalidate() {
        lock.lock()
        active = false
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

final class ScopedVaultAuthorization: VaultAuthorization, @unchecked Sendable {
    private enum Scope {
        case client(UUID, String?)
        case ownerPalette
        case ownerMetadataSearch(String)
    }

    private let grants: ConnectionGrantStore
    private var activeScope: Scope?

    init(grants: ConnectionGrantStore) {
        self.grants = grants
    }

    func scope(to session: UUID, service: String? = nil) {
        precondition(activeScope == nil)
        activeScope = .client(session, service)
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
        case .client(let session, let service):
            grants.decision(session: session, project: project, key: name, service: service, now: now)
        case .ownerPalette:
            .allowed
        case .ownerMetadataSearch(let approvedProject):
            project == approvedProject ? .allowed : .recordDenied
        case nil:
            .recordDenied
        }
    }
}
