import Foundation
import VaultCoreFFI
import VaultProtocol

public struct SystemVaultClock: VaultClock {
    public init() {}

    public func now() throws -> UInt64 {
        UInt64(Date().timeIntervalSince1970)
    }
}

struct TicketSelection {
    let origin: String
    let candidateIDs: Set<UUID>
}

final class ConnectionSession: @unchecked Sendable {
    private struct SelectionTicket {
        let origin: String
        let candidateIDs: Set<UUID>
        let expiresAt: UInt64
    }

    let id = UUID()
    let role: VaultConnectionRole
    private let lock = NSLock()
    private var active = true
    private var tickets: [UUID: SelectionTicket] = [:]

    init(role: VaultConnectionRole = .cli) {
        self.role = role
    }

    var isActive: Bool {
        lock.lock()
        defer { lock.unlock() }
        return active
    }

    func issue(origin: String, candidateIDs: Set<UUID>, now: UInt64) -> UUID? {
        lock.lock()
        defer { lock.unlock() }
        guard active, role == .native, candidateIDs.count <= VaultWireLimits.browserCandidateCount,
              now <= UInt64.max - 60 else { return nil }
        tickets.removeAll()
        let id = UUID()
        tickets[id] = SelectionTicket(origin: origin, candidateIDs: candidateIDs, expiresAt: now + 60)
        return id
    }

    func consume(ticket: UUID, id: UUID, now: UInt64) -> TicketSelection? {
        lock.lock()
        defer { lock.unlock() }
        guard active, role == .native, let selected = tickets.removeValue(forKey: ticket),
              now < selected.expiresAt, selected.candidateIDs.contains(id) else { return nil }
        return TicketSelection(origin: selected.origin, candidateIDs: selected.candidateIDs)
    }

    func clearTickets() {
        lock.lock()
        tickets.removeAll()
        lock.unlock()
    }

    func invalidate() {
        lock.lock()
        active = false
        tickets.removeAll()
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
    private enum Scope {
        case client(UUID)
        case ownerPalette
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

    func scopeToOwnerPalette() {
        precondition(activeScope == nil)
        activeScope = .ownerPalette
    }

    func clearScope() {
        activeScope = nil
    }

    func authorize(project: String, name: String, now: UInt64) throws -> VaultAuthorizationDecision {
        switch activeScope {
        case .client(let session):
            grants.decision(session: session, project: project, key: name, now: now)
        case .ownerPalette:
            .allowed
        case nil:
            .recordDenied
        }
    }
}
