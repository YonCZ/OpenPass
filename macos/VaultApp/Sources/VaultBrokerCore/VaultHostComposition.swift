import Foundation
import VaultCoreFFI

public protocol ProductionVaultKeyProvider {
    var hybrid: any HybridCryptography { get }
    var signer: any VaultWriterSigner { get }
}

public struct VaultHostConfiguration {
    public let vaultID: UUID
    public let deviceID: UUID
    public let openingRecipientID: UUID
    public let retainedRecipientIDs: [UUID]
    public let teamID: String
    public let keychainAccessGroup: String?
    public let cliBundleID: String
    public let mcpBundleID: String

    public init(
        vaultID: UUID,
        deviceID: UUID,
        openingRecipientID: UUID,
        retainedRecipientIDs: [UUID],
        teamID: String,
        keychainAccessGroup: String? = nil,
        cliBundleID: String = "com.openpass.vault",
        mcpBundleID: String = "com.openpass.mcp"
    ) {
        self.vaultID = vaultID
        self.deviceID = deviceID
        self.openingRecipientID = openingRecipientID
        self.retainedRecipientIDs = retainedRecipientIDs
        self.teamID = teamID
        self.keychainAccessGroup = keychainAccessGroup
        self.cliBundleID = cliBundleID
        self.mcpBundleID = mcpBundleID
    }
}

public enum VaultHostCompositionError: Error, Equatable {
    case providerUnavailable
    case alreadyStarted
}

protocol VaultHostListening: AnyObject {
    var delegate: NSXPCListenerDelegate? { get set }
    func start()
    func invalidate()
}

extension NSXPCListener: VaultHostListening {
    func start() {
        resume()
    }
}

public final class VaultHostComposition {
    private let configuration: VaultHostConfiguration
    private let store: VaultFileStore
    private let keyProvider: (any ProductionVaultKeyProvider)?
    private let trustStore: (any WriterTrustStore)?
    private let revisions: any VaultRevisionStore
    private let clock: any VaultClock
    private let idleActivity: any IdleActivityProviding
    private let observeSystemNotifications: Bool
    private let makeListener: (String) -> any VaultHostListening
    private var listeners: [any VaultHostListening] = []
    private var delegates: [VaultListenerDelegate] = []

    public private(set) var broker: VaultBroker?
    public private(set) var lifecycle: VaultLifecycleController?

    public convenience init(
        configuration: VaultHostConfiguration,
        store: VaultFileStore,
        keyProvider: (any ProductionVaultKeyProvider)?,
        trustStore: (any WriterTrustStore)?,
        revisions: any VaultRevisionStore,
        clock: any VaultClock = SystemVaultClock(),
        idleActivity: any IdleActivityProviding = CGEventIdleActivity(),
        observeSystemNotifications: Bool = true
    ) {
        self.init(
            configuration: configuration,
            store: store,
            keyProvider: keyProvider,
            trustStore: trustStore,
            revisions: revisions,
            clock: clock,
            idleActivity: idleActivity,
            observeSystemNotifications: observeSystemNotifications,
            makeListener: { NSXPCListener(machServiceName: $0) }
        )
    }

    init(
        configuration: VaultHostConfiguration,
        store: VaultFileStore,
        keyProvider: (any ProductionVaultKeyProvider)?,
        trustStore: (any WriterTrustStore)?,
        revisions: any VaultRevisionStore,
        clock: any VaultClock,
        idleActivity: any IdleActivityProviding,
        observeSystemNotifications: Bool,
        makeListener: @escaping (String) -> any VaultHostListening
    ) {
        self.configuration = configuration
        self.store = store
        self.keyProvider = keyProvider
        self.trustStore = trustStore
        self.revisions = revisions
        self.clock = clock
        self.idleActivity = idleActivity
        self.observeSystemNotifications = observeSystemNotifications
        self.makeListener = makeListener
    }

    public func start(configure: (SerializedVault) throws -> Void = { _ in }) throws {
        guard broker == nil else { throw VaultHostCompositionError.alreadyStarted }
        guard let keyProvider, let trustStore else {
            throw VaultHostCompositionError.providerUnavailable
        }
        let profileStorage = configuration.keychainAccessGroup.map {
            KeychainWorkspaceProfileStore(vaultID: configuration.vaultID, accessGroup: $0)
        }
        let broker = VaultBroker(clock: clock, workspaceProfileStorage: profileStorage)
        let configuration = self.configuration
        let store = self.store
        let clock = self.clock
        let revisions = self.revisions
        do {
            try broker.load { authorization in
                let core = try VaultCore(
                    deviceID: configuration.deviceID,
                    hybrid: keyProvider.hybrid,
                    writers: trustStore,
                    authorization: authorization,
                    clock: clock,
                    signer: keyProvider.signer,
                    revisions: revisions
                )
                return try CoreVaultServing.load(
                    core: core,
                    store: store,
                    vaultID: configuration.vaultID,
                    openingRecipientID: configuration.openingRecipientID,
                    retainedRecipientIDs: configuration.retainedRecipientIDs
                )
            }
            try configure(broker.vault)
            let cliIdentity = try XPCClientIdentity(
                teamID: configuration.teamID,
                bundleID: configuration.cliBundleID,
                role: .cli
            )
            let mcpIdentity = try XPCClientIdentity(
                teamID: configuration.teamID,
                bundleID: configuration.mcpBundleID,
                role: .mcp
            )
            let cliDelegate = VaultListenerDelegate(broker: broker, identity: cliIdentity)
            let mcpDelegate = VaultListenerDelegate(broker: broker, identity: mcpIdentity)
            let cliListener = makeListener("com.openpass.broker.cli")
            let mcpListener = makeListener("com.openpass.broker.mcp")
            cliListener.delegate = cliDelegate
            mcpListener.delegate = mcpDelegate
            delegates = [cliDelegate, mcpDelegate]
            listeners = [cliListener, mcpListener]
            self.broker = broker
            cliListener.start()
            mcpListener.start()
            let lifecycle = VaultLifecycleController(
                idleActivity: idleActivity,
                observeSystemNotifications: observeSystemNotifications
            ) {
                _ = broker.lock()
            }
            self.lifecycle = lifecycle
            lifecycle.start()
        } catch {
            for listener in listeners { listener.invalidate() }
            listeners = []
            delegates = []
            _ = broker.lock()
            try? broker.vault.close()
            throw error
        }
    }

    public func stop() {
        lifecycle?.stop()
        lifecycle = nil
        for listener in listeners { listener.invalidate() }
        listeners = []
        delegates = []
        if let broker {
            _ = broker.lock()
            try? broker.vault.close()
        }
        broker = nil
    }

    deinit {
        stop()
    }
}
