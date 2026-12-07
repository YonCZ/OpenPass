import CryptoKit
import Foundation
@preconcurrency import LocalAuthentication
import VaultBrokerCore
import VaultCoreFFI

protocol SecureEnclaveAuthenticationContext: AnyObject {
    var touchIDAuthenticationAllowableReuseDuration: TimeInterval { get set }
    func evaluatePolicy(
        _ policy: LAPolicy,
        localizedReason: String,
        completion: @escaping @Sendable (Bool, (any Error)?) -> Void
    )
    func invalidate()
}

final class SystemSecureEnclaveAuthenticationContext: SecureEnclaveAuthenticationContext {
    let context = LAContext()

    var touchIDAuthenticationAllowableReuseDuration: TimeInterval {
        get { context.touchIDAuthenticationAllowableReuseDuration }
        set { context.touchIDAuthenticationAllowableReuseDuration = newValue }
    }

    func evaluatePolicy(
        _ policy: LAPolicy,
        localizedReason: String,
        completion: @escaping @Sendable (Bool, (any Error)?) -> Void
    ) {
        context.evaluatePolicy(policy, localizedReason: localizedReason) { success, error in
            completion(success, error)
        }
    }

    func invalidate() {
        context.invalidate()
    }
}

public enum SecureEnclaveProviderError: Error, Equatable, Sendable {
    case providerUnavailable
    case provisionFailed
    case provisioningRequired
    case alreadyProvisioned
    case incompleteProvisioning
    case rollbackCleanupFailure
    case noAccess
    case authenticationFailed
    case invalidConfiguration
    case untrustedRecipient
    case wrongVault
    case invalidPublicKey
    case invalidCiphertext
    case changedKeyRelationship
    case untrustedWriter
    case keyOperationFailed
}

public final class SecureEnclaveHybridProvider: ProductionVaultKeyProvider,
    HybridCryptography, VaultWriterSigner, @unchecked Sendable {
    private let vaultID: UUID
    private let deviceID: UUID
    private let recipientID: UUID
    private let store: any SecureEnclaveKeyStoring
    private let engine: any SecureEnclaveEngine
    private let makeContext: () -> any SecureEnclaveAuthenticationContext
    private let accessGroup: String
    private let operationLock = NSLock()

    public var hybrid: any HybridCryptography { self }
    public var signer: any VaultWriterSigner { self }

    public init(
        vaultID: UUID,
        deviceID: UUID,
        recipientID: UUID,
        accessGroup: String
    ) {
        self.vaultID = vaultID
        self.deviceID = deviceID
        self.recipientID = recipientID
        self.accessGroup = accessGroup
        self.store = SecureEnclaveKeyStore(accessGroup: accessGroup)
        self.engine = SystemSecureEnclaveEngine()
        self.makeContext = { SystemSecureEnclaveAuthenticationContext() }
    }

    init(
        vaultID: UUID,
        deviceID: UUID,
        recipientID: UUID,
        accessGroup: String,
        store: any SecureEnclaveKeyStoring,
        engine: any SecureEnclaveEngine,
        makeContext: @escaping () -> any SecureEnclaveAuthenticationContext
    ) {
        self.vaultID = vaultID
        self.deviceID = deviceID
        self.recipientID = recipientID
        self.accessGroup = accessGroup
        self.store = store
        self.engine = engine
        self.makeContext = makeContext
    }

    @discardableResult
    public func provision() throws -> SecureEnclavePublicIdentity {
        try serialized {
            try validateConfiguration()
            switch try storage({ try store.provisioningState(
                vaultID: vaultID,
                deviceID: deviceID,
                recipientID: recipientID
            ) }, provisioning: true) {
            case .complete:
                throw SecureEnclaveProviderError.alreadyProvisioned
            case .incomplete:
                throw SecureEnclaveProviderError.incompleteProvisioning
            case .empty:
                break
            }
            try requireAvailable()
            let accessControl = try mapEngine({ try engine.makeAccessControl() }, provisioning: true)
            return try withProtectedContext(reason: "Authenticate to create this device's vault keys") { context in
                let mlkem = try mapEngine({
                    try engine.generateMLKEM(accessControl: accessControl, context: context)
                }, provisioning: true)
                let p256 = try mapEngine({
                    try engine.generateP256(accessControl: accessControl, context: context)
                }, provisioning: true)
                let signingKey = Curve25519.Signing.PrivateKey()
                let identity = SecureEnclavePublicIdentity(
                    mlkemPublicKey: mlkem.publicKey,
                    p256PublicKey: p256.publicKey,
                    writerPublicKey: signingKey.publicKey.rawRepresentation
                )
                try validate(identity)
                try storage({
                    try store.addProvisionedIdentity(
                        identity,
                        handles: SecureEnclavePrivateHandles(mlkem: mlkem.handle, p256: p256.handle),
                        signingSeed: signingKey.rawRepresentation,
                        vaultID: vaultID,
                        deviceID: deviceID,
                        recipientID: recipientID
                    )
                }, provisioning: true)
                return identity
            }
        }
    }

    public func exportPublicIdentity() throws -> SecureEnclavePublicIdentity {
        try serialized {
            try validateConfiguration()
            try requireAvailable()
            return try withProtectedContext(reason: "Authenticate to export this device's vault identity") { _ in
                guard let identity = try storage({ try store.publicIdentity(
                    vaultID: vaultID,
                    deviceID: deviceID,
                    recipientID: recipientID
                ) }) else { throw SecureEnclaveProviderError.provisioningRequired }
                try validate(identity)
                return identity
            }
        }
    }

    public func encapsulate(vaultID: UUID, recipientID: UUID) throws -> HybridEncapsulation {
        try serialized {
            try validate(vaultID: vaultID, recipientID: recipientID)
            let identity = try requiredPublicIdentity()
            try requireAvailable()
            let mlkem = try mapEngine({ try engine.encapsulateMLKEM(
                publicKey: identity.mlkemPublicKey
            ) })
            let p256 = try mapEngine({ try engine.encapsulateP256(
                publicKey: identity.p256PublicKey
            ) })
            guard mlkem.ciphertext.count == 1088,
                  mlkem.sharedSecret.count == 32,
                  p256.ciphertext.count == 65,
                  p256.ciphertext.first == 4,
                  p256.sharedSecret.count == 32
            else { throw SecureEnclaveProviderError.keyOperationFailed }
            return HybridEncapsulation(
                mlkemCiphertext: mlkem.ciphertext,
                mlkemPublicKey: identity.mlkemPublicKey,
                p256Ciphertext: p256.ciphertext,
                p256PublicKey: identity.p256PublicKey,
                mlkemSharedSecret: mlkem.sharedSecret,
                p256SharedSecret: p256.sharedSecret
            )
        }
    }

    public func decapsulate(
        vaultID: UUID,
        recipientID: UUID,
        ciphertext: HybridCiphertext
    ) throws -> HybridSharedSecrets {
        try serialized {
            try validate(vaultID: vaultID, recipientID: recipientID)
            try validate(ciphertext)
            let identity = try requiredPublicIdentity()
            guard ciphertext.mlkemPublicKey == identity.mlkemPublicKey,
                  ciphertext.p256PublicKey == identity.p256PublicKey
            else { throw SecureEnclaveProviderError.changedKeyRelationship }
            try requireAvailable()
            return try withProtectedContext(reason: "Authenticate to unlock this vault") { context in
                guard let handles = try storage({ try store.privateHandles(
                    vaultID: self.vaultID,
                    deviceID: deviceID,
                    recipientID: self.recipientID
                ) }) else { throw SecureEnclaveProviderError.provisioningRequired }
                let mlkem = try mapEngine({ try engine.loadMLKEM(
                    handle: handles.mlkem,
                    context: context
                ) })
                let p256 = try mapEngine({ try engine.loadP256(
                    handle: handles.p256,
                    context: context
                ) })
                guard mlkem.publicKey == identity.mlkemPublicKey,
                      p256.publicKey == identity.p256PublicKey
                else { throw SecureEnclaveProviderError.changedKeyRelationship }
                let mlkemSecret = try mapEngine({ try mlkem.decapsulate(
                    ciphertext.mlkemCiphertext
                ) })
                let p256Secret = try mapEngine({ try p256.sharedSecret(
                    with: ciphertext.p256Ciphertext
                ) })
                guard mlkemSecret.count == 32, p256Secret.count == 32 else {
                    throw SecureEnclaveProviderError.keyOperationFailed
                }
                return HybridSharedSecrets(mlkem: mlkemSecret, p256: p256Secret)
            }
        }
    }

    public func sign(writerDeviceID: UUID, message: UnsafeRawBufferPointer) throws -> Data {
        try serialized {
            try validateConfiguration()
            guard writerDeviceID == deviceID else { throw SecureEnclaveProviderError.untrustedWriter }
            let identity = try requiredPublicIdentity()
            try requireAvailable()
            return try withProtectedContext(reason: "Authenticate to sign this vault revision") { _ in
                guard let seed = try storage({ try store.signingSeed(
                    vaultID: vaultID,
                    deviceID: deviceID,
                    recipientID: recipientID
                ) }), seed.count == 32 else {
                    throw SecureEnclaveProviderError.provisioningRequired
                }
                let signingKey = try mapEngine({
                    try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
                })
                guard signingKey.publicKey.rawRepresentation == identity.writerPublicKey else {
                    throw SecureEnclaveProviderError.changedKeyRelationship
                }
                let signature = try mapEngine({ try signingKey.signature(for: Data(message)) })
                guard signature.count == 64 else { throw SecureEnclaveProviderError.keyOperationFailed }
                return signature
            }
        }
    }

    private func requiredPublicIdentity() throws -> SecureEnclavePublicIdentity {
        guard let identity = try storage({ try store.publicIdentity(
            vaultID: vaultID,
            deviceID: deviceID,
            recipientID: recipientID
        ) }) else { throw SecureEnclaveProviderError.provisioningRequired }
        try validate(identity)
        return identity
    }

    private func validate(vaultID: UUID, recipientID: UUID) throws {
        try validateConfiguration()
        guard vaultID == self.vaultID else { throw SecureEnclaveProviderError.wrongVault }
        guard recipientID == self.recipientID else {
            throw SecureEnclaveProviderError.untrustedRecipient
        }
    }

    private func validateConfiguration() throws {
        let nilID = UUID(uuid: (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
        guard vaultID != nilID,
              deviceID != nilID,
              recipientID != nilID,
              !accessGroup.isEmpty,
              !accessGroup.contains("/"),
              !accessGroup.contains("\0"),
              accessGroup.rangeOfCharacter(from: .whitespacesAndNewlines) == nil
        else { throw SecureEnclaveProviderError.invalidConfiguration }
    }

    private func validate(_ identity: SecureEnclavePublicIdentity) throws {
        guard identity.mlkemPublicKey.count == 1184,
              identity.p256PublicKey.count == 65,
              identity.p256PublicKey.first == 4,
              identity.writerPublicKey.count == 32
        else { throw SecureEnclaveProviderError.invalidPublicKey }
    }

    private func validate(_ ciphertext: HybridCiphertext) throws {
        guard ciphertext.mlkemCiphertext.count == 1088,
              ciphertext.mlkemPublicKey.count == 1184,
              ciphertext.p256Ciphertext.count == 65,
              ciphertext.p256Ciphertext.first == 4,
              ciphertext.p256PublicKey.count == 65,
              ciphertext.p256PublicKey.first == 4
        else { throw SecureEnclaveProviderError.invalidCiphertext }
    }

    private func requireAvailable() throws {
        guard engine.isAvailable else { throw SecureEnclaveProviderError.providerUnavailable }
    }

    private func withProtectedContext<Result>(
        reason: String,
        operation: (any SecureEnclaveAuthenticationContext) throws -> Result
    ) throws -> Result {
        let context = makeContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        defer { context.invalidate() }
        let semaphore = DispatchSemaphore(value: 0)
        let result = SecureEnclaveAuthenticationResult()
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, _ in
            result.complete(success)
            semaphore.signal()
        }
        semaphore.wait()
        guard result.value else { throw SecureEnclaveProviderError.authenticationFailed }
        return try operation(context)
    }

    private func storage<Result>(
        _ operation: () throws -> Result,
        provisioning: Bool = false
    ) throws -> Result {
        do {
            return try operation()
        } catch SecureEnclaveKeyStoreError.duplicate {
            throw SecureEnclaveProviderError.alreadyProvisioned
        } catch SecureEnclaveKeyStoreError.malformed {
            throw provisioning
                ? SecureEnclaveProviderError.provisionFailed
                : SecureEnclaveProviderError.providerUnavailable
        } catch SecureEnclaveKeyStoreError.rollbackCleanupFailure {
            throw SecureEnclaveProviderError.rollbackCleanupFailure
        } catch SecureEnclaveKeyStoreError.security(let status) {
            switch status {
            case errSecMissingEntitlement, errSecAuthFailed, errSecInteractionNotAllowed,
                 errSecNotAvailable, errSecUserCanceled:
                throw SecureEnclaveProviderError.noAccess
            default:
                throw provisioning
                    ? SecureEnclaveProviderError.provisionFailed
                    : SecureEnclaveProviderError.providerUnavailable
            }
        }
    }

    private func mapEngine<Result>(
        _ operation: () throws -> Result,
        provisioning: Bool = false
    ) throws -> Result {
        do {
            return try operation()
        } catch let error as SecureEnclaveProviderError {
            throw error
        } catch {
            throw provisioning
                ? SecureEnclaveProviderError.provisionFailed
                : SecureEnclaveProviderError.keyOperationFailed
        }
    }

    private func serialized<Result>(_ operation: () throws -> Result) throws -> Result {
        operationLock.lock()
        defer { operationLock.unlock() }
        return try operation()
    }
}

private final class SecureEnclaveAuthenticationResult: @unchecked Sendable {
    private let lock = NSLock()
    var value = false

    func complete(_ value: Bool) {
        lock.lock()
        self.value = value
        lock.unlock()
    }
}
