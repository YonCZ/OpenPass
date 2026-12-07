import Combine
import Foundation
import VaultBrokerCore
import VaultProtocol

enum PalettePhase: Equatable {
    case loading
    case locked
    case empty
    case error
    case ready
}

@MainActor
final class OpenPassModel: ObservableObject {
    @Published var pendingGrant: VaultGrantRequest?
    @Published var selectedDuration: VaultGrantDuration = .fiveMinutes
    @Published var query = "" {
        didSet { updateVisibleRecords() }
    }
    @Published private(set) var phase: PalettePhase = .loading
    @Published private(set) var visibleRecords: [VaultMetadata] = []
    @Published private(set) var actionMessage = ""

    let broker: VaultBroker
    private let idleActivity: any IdleActivityProviding
    private let observeSystemNotifications: Bool
    private let host: VaultHostComposition?
    private let startupMessage: String
    private lazy var lifecycle = VaultLifecycleController(
        idleActivity: idleActivity,
        observeSystemNotifications: observeSystemNotifications
    ) { [weak self] in
        self?.lockFromLifecycle()
    }
    private var allRecords: [VaultMetadata] = []
    private var refreshNonce = UUID()
    private var started = false

    init(
        broker: VaultBroker,
        idleActivity: any IdleActivityProviding,
        observeSystemNotifications: Bool = true,
        host: VaultHostComposition? = nil,
        startupMessage: String = ""
    ) {
        self.broker = broker
        self.idleActivity = idleActivity
        self.observeSystemNotifications = observeSystemNotifications
        self.host = host
        self.startupMessage = startupMessage
        broker.approvals.presentationHandler = { [weak self] request in
            self?.presentGrantFromBroker(request)
        }
    }

    convenience init() {
        do {
            let host = try OpenPassProductionHost.start(injection: nil)
            guard let broker = host.broker else { throw VaultHostCompositionError.providerUnavailable }
            self.init(
                broker: broker,
                idleActivity: CGEventIdleActivity(),
                observeSystemNotifications: false,
                host: host
            )
        } catch {
            self.init(
                broker: VaultBroker(),
                idleActivity: CGEventIdleActivity(),
                startupMessage: "Production unlock provider unavailable"
            )
        }
    }

    func start() {
        guard !started else { return }
        started = true
        if host == nil { lifecycle.start() }
        refresh()
    }

    func refresh() {
        let nonce = UUID()
        refreshNonce = nonce
        phase = .loading
        actionMessage = startupMessage
        let broker = broker
        DispatchQueue.global().async { [weak self] in
            let reply = broker.vault.paletteMetadata()
            self?.applyRefreshFromExecutor(reply, nonce: nonce)
        }
    }

    func lock() {
        _ = broker.lock()
        allRecords = []
        visibleRecords = []
        phase = .locked
        actionMessage = "Vault locked"
    }

    func shutdown() {
        if let host {
            host.stop()
        } else {
            lifecycle.stop()
            lock()
        }
    }

    func approveGrant() {
        guard let pendingGrant else { return }
        _ = broker.approveGrant(id: pendingGrant.id, duration: selectedDuration)
    }

    func denyGrant() {
        guard let pendingGrant else { return }
        broker.approvals.deny(id: pendingGrant.id)
    }

    func dismissGrant() {
        guard let pendingGrant else { return }
        broker.approvals.dismiss(id: pendingGrant.id)
    }

    nonisolated private func lockFromLifecycle() {
        Task { @MainActor [weak self] in
            self?.lock()
        }
    }

    nonisolated private func presentGrantFromBroker(_ request: VaultGrantRequest?) {
        Task { @MainActor [weak self] in
            self?.pendingGrant = request
            if request != nil { self?.selectedDuration = .fiveMinutes }
        }
    }

    nonisolated private func applyRefreshFromExecutor(_ reply: VaultReply, nonce: UUID) {
        Task { @MainActor [weak self] in
            guard let self, self.refreshNonce == nonce else { return }
            self.apply(reply)
        }
    }

    private func updateVisibleRecords() {
        visibleRecords = PaletteFilter.records(allRecords, query: query)
    }

    private func apply(_ reply: VaultReply) {
        allRecords = []
        visibleRecords = []
        switch reply.status {
        case .ok:
            allRecords = reply.metadata
            phase = allRecords.isEmpty ? .empty : .ready
            updateVisibleRecords()
        case .locked:
            phase = .locked
        case .reloadRequired, .denied, .grantExpired, .notFound, .invalidRequest,
             .limitExceeded, .uiUnavailable, .unavailable, .conflict, nil:
            phase = .error
        }
    }
}
