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
    let clipboard: SecureClipboard
    private let idleActivity: any IdleActivityProviding
    private let observeSystemNotifications: Bool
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
        clipboard: SecureClipboard,
        idleActivity: any IdleActivityProviding,
        observeSystemNotifications: Bool = true
    ) {
        self.broker = broker
        self.clipboard = clipboard
        self.idleActivity = idleActivity
        self.observeSystemNotifications = observeSystemNotifications
        broker.approvals.presentationHandler = { [weak self] request in
            self?.presentGrantFromBroker(request)
        }
    }

    convenience init() {
        self.init(
            broker: VaultBroker(),
            clipboard: SecureClipboard(store: SystemClipboardStore(), scheduler: MainClipboardScheduler()),
            idleActivity: CGEventIdleActivity()
        )
    }

    func start() {
        guard !started else { return }
        started = true
        lifecycle.start()
        refresh()
    }

    func refresh() {
        let nonce = UUID()
        refreshNonce = nonce
        phase = .loading
        actionMessage = ""
        let broker = broker
        DispatchQueue.global().async { [weak self] in
            let reply = broker.vault.paletteMetadata()
            self?.applyRefreshFromExecutor(reply, nonce: nonce)
        }
    }

    func lock() {
        _ = broker.lock()
        clipboard.clearOnLock()
        allRecords = []
        visibleRecords = []
        phase = .locked
        actionMessage = "Vault locked"
    }

    func shutdown() {
        lifecycle.stop()
        lock()
        clipboard.clearOnTermination()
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

    func copy(_ record: VaultMetadata) {
        actionMessage = ""
        let vault = broker.vault
        DispatchQueue.global().async { [weak self] in
            var secret: String?
            let reply = vault.withPaletteSecret(id: record.id) { bytes in
                secret = String(decoding: bytes, as: UTF8.self)
            }
            self?.finishCopyOnMain(
                status: reply.status,
                secret: secret,
                key: record.key
            )
        }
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

    nonisolated private func finishCopyOnMain(
        status: VaultWireStatus?,
        secret: String?,
        key: String
    ) {
        Task { @MainActor [weak self] in
            guard let self else { return }
            guard status == .ok, let secret else {
                self.actionMessage = "Secret unavailable"
                return
            }
            self.actionMessage = self.clipboard.write(secret)
                ? "Copied \(key). Clipboard clears in 30 seconds if unchanged."
                : "Clipboard write failed"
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
