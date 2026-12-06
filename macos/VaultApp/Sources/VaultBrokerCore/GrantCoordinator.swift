import Foundation
import VaultProtocol

public enum VaultGrantDuration: UInt64, CaseIterable, Sendable {
    case oneMinute = 60
    case fiveMinutes = 300
    case fifteenMinutes = 900
}

public enum VaultGrantCapability: Equatable, Sendable {
    case credentialUse(project: String, key: String, service: String?)
    case supabaseUse(service: String, projectRef: String, project: String)
    case metadataSearch(project: String)

    public var project: String {
        switch self {
        case .credentialUse(let project, _, _), .supabaseUse(_, _, let project),
             .metadataSearch(let project): project
        }
    }

    public var key: String? {
        switch self {
        case .credentialUse(_, let key, _): key
        case .supabaseUse, .metadataSearch: nil
        }
    }

    public var records: [String] {
        switch self {
        case .credentialUse(_, let key, _): [key]
        case .supabaseUse: ["SUPABASE_URL", "SUPABASE_KEY"]
        case .metadataSearch: []
        }
    }

    public var service: String? {
        switch self {
        case .credentialUse(_, _, let service): service
        case .supabaseUse(let service, _, _): service
        case .metadataSearch: nil
        }
    }

    public var projectRef: String? {
        switch self {
        case .supabaseUse(_, let projectRef, _): projectRef
        case .credentialUse, .metadataSearch: nil
        }
    }

    var requiredRole: VaultConnectionRole {
        switch self {
        case .metadataSearch, .supabaseUse: .mcp
        case .credentialUse(_, _, let service): service == nil ? .cli : .mcp
        }
    }

    public var maximumDuration: VaultGrantDuration {
        switch self {
        case .credentialUse, .supabaseUse: .fifteenMinutes
        case .metadataSearch: .fiveMinutes
        }
    }
}

public struct VaultGrantRequest: Identifiable, Equatable, Sendable {
    public let id: UUID
    public let role: VaultConnectionRole
    public let capability: VaultGrantCapability
    public let duration: VaultGrantDuration
    public let epoch: UInt64
    public let deadline: UInt64
    let sessionID: UUID

    public var project: String { capability.project }
    public var key: String { capability.key ?? "" }
    public var service: String? { capability.service }

    init(
        id: UUID,
        sessionID: UUID,
        role: VaultConnectionRole,
        capability: VaultGrantCapability,
        duration: VaultGrantDuration,
        epoch: UInt64,
        deadline: UInt64
    ) {
        self.id = id
        self.sessionID = sessionID
        self.role = role
        self.capability = capability
        self.duration = duration
        self.epoch = epoch
        self.deadline = deadline
    }

    init(
        id: UUID,
        sessionID: UUID,
        role: VaultConnectionRole,
        project: String,
        key: String,
        duration: VaultGrantDuration,
        epoch: UInt64,
        deadline: UInt64
    ) {
        self.init(
            id: id,
            sessionID: sessionID,
            role: role,
            capability: .credentialUse(project: project, key: key, service: nil),
            duration: duration,
            epoch: epoch,
            deadline: deadline
        )
    }

    func confirming(duration: VaultGrantDuration) -> VaultGrantRequest {
        VaultGrantRequest(
            id: id,
            sessionID: sessionID,
            role: role,
            capability: capability,
            duration: duration,
            epoch: epoch,
            deadline: deadline
        )
    }
}

protocol GrantDeadlineCancellable {
    func cancel()
}

extension DispatchWorkItem: GrantDeadlineCancellable {}

public final class GrantCoordinator: @unchecked Sendable {
    private struct Pending {
        let request: VaultGrantRequest
        let completion: (VaultReply) -> Void
        let timer: any GrantDeadlineCancellable
    }

    static let promptLifetime: UInt64 = 60
    private let lock = NSLock()
    private let schedule: (TimeInterval, @escaping () -> Void) -> any GrantDeadlineCancellable
    private var current: Pending?

    public init() {
        schedule = { delay, operation in
            let item = DispatchWorkItem(block: operation)
            DispatchQueue.global().asyncAfter(deadline: .now() + delay, execute: item)
            return item
        }
    }

    init(schedule: @escaping (TimeInterval, @escaping () -> Void) -> any GrantDeadlineCancellable) {
        self.schedule = schedule
    }

    public var presentationHandler: ((VaultGrantRequest?) -> Void)? {
        didSet { publish(pendingRequest) }
    }

    public var pendingRequest: VaultGrantRequest? {
        lock.lock()
        defer { lock.unlock() }
        return current?.request
    }

    func waitForSubmission(
        session: ConnectionSession,
        capability: VaultGrantCapability,
        epoch: UInt64,
        now: UInt64,
        reply: @escaping (VaultReply) -> Void
    ) {
        guard session.isActive,
              session.role == capability.requiredRole,
              now <= UInt64.max - Self.promptLifetime
        else {
            reply(VaultReply(status: .denied))
            return
        }
        let id = UUID()
        let grantRequest = VaultGrantRequest(
            id: id,
            sessionID: session.id,
            role: session.role,
            capability: capability,
            duration: .fiveMinutes,
            epoch: epoch,
            deadline: now + Self.promptLifetime
        )
        let timer = schedule(TimeInterval(Self.promptLifetime)) { [weak self] in
            self?.expire(id: id)
        }
        let replaced = replace(Pending(request: grantRequest, completion: reply, timer: timer))
        replaced?.timer.cancel()
        replaced?.completion(VaultReply(status: .denied))
        publish(grantRequest)
    }

    func approve(
        id: UUID,
        duration: VaultGrantDuration,
        now: UInt64,
        insert: (VaultGrantRequest, UInt64) -> VaultWireStatus
    ) -> VaultWireStatus {
        lock.lock()
        let pending = current
        lock.unlock()
        guard let pending, pending.request.id == id else { return .denied }
        guard now < pending.request.deadline else {
            finish(id: id, status: .grantExpired)
            return .grantExpired
        }
        guard duration.rawValue <= pending.request.capability.maximumDuration.rawValue else {
            finish(id: id, status: .denied)
            return .denied
        }
        let confirmation = pending.request.confirming(duration: duration)
        let taken = take(id: id)
        guard let taken else { return .denied }
        let status = insert(confirmation, now)
        taken.completion(VaultReply(status: status))
        return status
    }

    public func deny(id: UUID) {
        finish(id: id, status: .denied)
    }

    public func dismiss(id: UUID) {
        finish(id: id, status: .denied)
    }

    func cancel(session: UUID) {
        lock.lock()
        let matches = current?.request.sessionID == session
        let pending = matches ? current : nil
        if matches { current = nil }
        lock.unlock()
        guard let pending else { return }
        pending.timer.cancel()
        publish(nil)
        pending.completion(VaultReply(status: .denied))
    }

    func invalidateAll() {
        let pending = takeCurrent()
        pending?.timer.cancel()
        publish(nil)
        pending?.completion(VaultReply(status: .denied))
    }

    private func expire(id: UUID) {
        finish(id: id, status: .grantExpired)
    }

    private func finish(id: UUID, status: VaultWireStatus) {
        guard let pending = take(id: id) else { return }
        pending.completion(VaultReply(status: status))
    }

    private func replace(_ pending: Pending) -> Pending? {
        lock.lock()
        let previous = current
        current = pending
        lock.unlock()
        return previous
    }

    private func take(id: UUID) -> Pending? {
        lock.lock()
        guard current?.request.id == id else {
            lock.unlock()
            return nil
        }
        let pending = current
        current = nil
        lock.unlock()
        pending?.timer.cancel()
        publish(nil)
        return pending
    }

    private func takeCurrent() -> Pending? {
        lock.lock()
        let pending = current
        current = nil
        lock.unlock()
        return pending
    }

    private func publish(_ request: VaultGrantRequest?) {
        presentationHandler?(request)
    }
}
