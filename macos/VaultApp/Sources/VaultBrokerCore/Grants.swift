import Foundation
import VaultCoreFFI

public struct SystemVaultClock: VaultClock {
    public init() {}

    public func now() throws -> UInt64 {
        UInt64(Date().timeIntervalSince1970)
    }
}

final class ConnectionSession: @unchecked Sendable {
    let id = UUID()
    private let lock = NSLock()
    private var active = true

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
        let expiresAt: UInt64
    }

    private let lock = NSLock()
    private let clock: any VaultClock
    private var grants: [UUID: [Grant]] = [:]

    init(clock: any VaultClock) {
        self.clock = clock
    }

    func grant(session: UUID, project: String, key: String, expiresAt: UInt64) {
        lock.lock()
        grants[session, default: []].removeAll { $0.project == project && $0.key == key }
        grants[session, default: []].append(Grant(project: project, key: key, expiresAt: expiresAt))
        lock.unlock()
    }

    func revoke(session: UUID, project: String, key: String) {
        lock.lock()
        grants[session]?.removeAll { $0.project == project && $0.key == key }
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

    func decision(session: UUID, project: String, key: String) -> VaultAuthorizationDecision {
        guard let now = try? clock.now() else { return .recordDenied }
        return decision(session: session, project: project, key: key, now: now)
    }

    func decision(session: UUID, project: String, key: String, now: UInt64) -> VaultAuthorizationDecision {
        lock.lock()
        let candidates = grants[session]?.filter { $0.project == project && $0.key == key } ?? []
        lock.unlock()
        guard !candidates.isEmpty else { return .recordDenied }
        return candidates.contains { now < $0.expiresAt } ? .allowed : .grantExpired
    }

    func projectDecision(session: UUID, project: String) -> VaultAuthorizationDecision {
        guard let now = try? clock.now() else { return .projectDenied }
        lock.lock()
        let candidates = grants[session]?.filter { $0.project == project } ?? []
        lock.unlock()
        guard !candidates.isEmpty else { return .projectDenied }
        return candidates.contains { now < $0.expiresAt } ? .allowed : .grantExpired
    }
}

final class ScopedVaultAuthorization: VaultAuthorization, @unchecked Sendable {
    private let grants: ConnectionGrantStore
    private var activeSession: UUID?

    init(grants: ConnectionGrantStore) {
        self.grants = grants
    }

    func scope(to session: UUID) {
        precondition(activeSession == nil)
        activeSession = session
    }

    func clearScope() {
        activeSession = nil
    }

    func authorize(project: String, name: String, now: UInt64) throws -> VaultAuthorizationDecision {
        guard let activeSession else { return .recordDenied }
        return grants.decision(session: activeSession, project: project, key: name, now: now)
    }
}
