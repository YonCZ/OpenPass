import CryptoKit
import Foundation
import LocalAuthentication
import Security
import Testing
@testable import VaultCoreFFI
@testable import VaultSecureEnclave

private enum StoreOperation: Equatable {
    case add
    case copy
    case delete
}

private struct StoreCall {
    let operation: StoreOperation
    let query: [String: Any]
}

private final class StoreBackend: SecureEnclaveSecurityBackend, @unchecked Sendable {
    private let lock = NSLock()
    private var values: [String: Data] = [:]
    private var recordedCalls: [StoreCall] = []
    private var plannedAddStatuses: [OSStatus?] = []
    private var nextCopyStatus: OSStatus?
    private var nextDeleteStatus: OSStatus?
    private var duplicateServiceOnAdd: String?
    private var duplicateValueOnAdd: Data?
    private var addGroup: DispatchGroup?
    private var addGroupArrivals = 0

    var calls: [StoreCall] {
        locked { recordedCalls }
    }

    func resetCalls() {
        locked { recordedCalls = [] }
    }

    func failNextAdd(_ status: OSStatus) {
        locked { plannedAddStatuses.append(status) }
    }

    func failAddAfter(_ successes: Int, _ status: OSStatus) {
        locked {
            plannedAddStatuses.append(contentsOf: repeatElement(nil, count: successes))
            plannedAddStatuses.append(status)
        }
    }

    func failNextCopy(_ status: OSStatus) {
        locked { nextCopyStatus = status }
    }

    func failNextDelete(_ status: OSStatus) {
        locked { nextDeleteStatus = status }
    }

    func duplicatePublicOnAdd(_ value: Data) {
        locked {
            duplicateServiceOnAdd = publicService
            duplicateValueOnAdd = value
        }
    }

    func armFirstAddBarrier() {
        locked {
            let group = DispatchGroup()
            group.enter()
            group.enter()
            addGroup = group
        }
    }

    func seed(_ data: Data, service: String, account: String, accessGroup: String) {
        locked { values[key(service, account, accessGroup)] = data }
    }

    func value(service: String, account: String, accessGroup: String) -> Data? {
        locked { values[key(service, account, accessGroup)] }
    }

    func remove(service: String, account: String, accessGroup: String) {
        locked { _ = values.removeValue(forKey: key(service, account, accessGroup)) }
    }

    func add(_ attributes: [String: Any]) -> OSStatus {
        let group = locked { () -> DispatchGroup? in
            guard addGroupArrivals < 2 else { return nil }
            addGroupArrivals += 1
            return addGroup
        }
        group?.leave()
        group?.wait()
        return locked {
            recordedCalls.append(StoreCall(operation: .add, query: attributes))
            if !plannedAddStatuses.isEmpty {
                let status = plannedAddStatuses.removeFirst()
                if let status { return status }
            }
            let itemKey = itemKey(attributes)
            if attributes[kSecAttrService as String] as? String == duplicateServiceOnAdd {
                values[itemKey] = duplicateValueOnAdd
                duplicateServiceOnAdd = nil
                duplicateValueOnAdd = nil
                return errSecDuplicateItem
            }
            guard values[itemKey] == nil else { return errSecDuplicateItem }
            guard let value = attributes[kSecValueData as String] as? Data else { return errSecParam }
            values[itemKey] = value
            return errSecSuccess
        }
    }

    func copy(_ query: [String: Any]) -> (status: OSStatus, value: Any?) {
        locked {
            recordedCalls.append(StoreCall(operation: .copy, query: query))
            if let status = nextCopyStatus {
                nextCopyStatus = nil
                return (status, nil)
            }
            guard let value = values[itemKey(query)] else { return (errSecItemNotFound, nil) }
            return (errSecSuccess, value)
        }
    }

    func delete(_ query: [String: Any]) -> OSStatus {
        locked {
            recordedCalls.append(StoreCall(operation: .delete, query: query))
            if let status = nextDeleteStatus {
                nextDeleteStatus = nil
                return status
            }
            guard values.removeValue(forKey: itemKey(query)) != nil else { return errSecItemNotFound }
            return errSecSuccess
        }
    }

    private func itemKey(_ query: [String: Any]) -> String {
        key(
            query[kSecAttrService as String] as? String ?? "",
            query[kSecAttrAccount as String] as? String ?? "",
            query[kSecAttrAccessGroup as String] as? String ?? ""
        )
    }

    private func key(_ service: String, _ account: String, _ group: String) -> String {
        "\(service)\u{0}\(account)\u{0}\(group)"
    }

    private func locked<Result>(_ body: () -> Result) -> Result {
        lock.lock()
        defer { lock.unlock() }
        return body()
    }
}

private enum FakeEngineFailure: Error {
    case failed
}

private final class FakeAuthenticationContext: SecureEnclaveAuthenticationContext {
    var touchIDAuthenticationAllowableReuseDuration = 30.0
    private(set) var policies: [LAPolicy] = []
    private(set) var invalidations = 0
    let result: Bool

    init(result: Bool = true) {
        self.result = result
    }

    func evaluatePolicy(
        _ policy: LAPolicy,
        localizedReason: String,
        completion: @escaping @Sendable (Bool, (any Error)?) -> Void
    ) {
        policies.append(policy)
        completion(result, nil)
    }

    func invalidate() {
        invalidations += 1
    }
}

private final class AuthenticationContexts: @unchecked Sendable {
    private let lock = NSLock()
    private var contexts: [FakeAuthenticationContext] = []
    var result = true

    var all: [FakeAuthenticationContext] {
        lock.lock()
        defer { lock.unlock() }
        return contexts
    }

    func make() -> any SecureEnclaveAuthenticationContext {
        lock.lock()
        defer { lock.unlock() }
        let context = FakeAuthenticationContext(result: result)
        contexts.append(context)
        return context
    }
}

private struct FakeMLKEMPrivateKey: SecureEnclaveMLKEMPrivateKey {
    let publicKey: Data
    let secret: Data

    func decapsulate(_ ciphertext: Data) throws -> Data { secret }
}

private struct FakeP256PrivateKey: SecureEnclaveP256PrivateKey {
    let publicKey: Data
    let secret: Data

    func sharedSecret(with ephemeralPublicKey: Data) throws -> Data { secret }
}

private final class FakeSecureEnclaveEngine: SecureEnclaveEngine, @unchecked Sendable {
    var isAvailable = true
    var generatedMLKEMContexts: [any SecureEnclaveAuthenticationContext] = []
    var generatedP256Contexts: [any SecureEnclaveAuthenticationContext] = []
    var loadedMLKEMContexts: [any SecureEnclaveAuthenticationContext] = []
    var loadedP256Contexts: [any SecureEnclaveAuthenticationContext] = []
    var mlkemPublicKey = Data(repeating: 11, count: 1184)
    var p256PublicKey = Data([4] + Array(repeating: 22, count: 64))
    var loadedMLKEMPublicKey: Data?
    var loadedP256PublicKey: Data?
    var mlkemSecret = Data(repeating: 33, count: 32)
    var p256Secret = Data(repeating: 44, count: 32)
    var encapsulatedMLKEMSecret = Data(repeating: 33, count: 32)
    var encapsulatedP256Secret = Data(repeating: 44, count: 32)
    var ephemeralCounter = 0
    var failOperations = false

    func makeAccessControl() throws -> SecAccessControl {
        if failOperations { throw FakeEngineFailure.failed }
        return try SystemSecureEnclaveEngine().makeAccessControl()
    }

    func generateMLKEM(
        accessControl: SecAccessControl,
        context: any SecureEnclaveAuthenticationContext
    ) throws -> SecureEnclaveGeneratedKey {
        if failOperations { throw FakeEngineFailure.failed }
        generatedMLKEMContexts.append(context)
        return SecureEnclaveGeneratedKey(handle: Data("mlkem-handle".utf8), publicKey: mlkemPublicKey)
    }

    func generateP256(
        accessControl: SecAccessControl,
        context: any SecureEnclaveAuthenticationContext
    ) throws -> SecureEnclaveGeneratedKey {
        if failOperations { throw FakeEngineFailure.failed }
        generatedP256Contexts.append(context)
        return SecureEnclaveGeneratedKey(handle: Data("p256-handle".utf8), publicKey: p256PublicKey)
    }

    func loadMLKEM(
        handle: Data,
        context: any SecureEnclaveAuthenticationContext
    ) throws -> any SecureEnclaveMLKEMPrivateKey {
        if failOperations { throw FakeEngineFailure.failed }
        loadedMLKEMContexts.append(context)
        return FakeMLKEMPrivateKey(publicKey: loadedMLKEMPublicKey ?? mlkemPublicKey, secret: mlkemSecret)
    }

    func loadP256(
        handle: Data,
        context: any SecureEnclaveAuthenticationContext
    ) throws -> any SecureEnclaveP256PrivateKey {
        if failOperations { throw FakeEngineFailure.failed }
        loadedP256Contexts.append(context)
        return FakeP256PrivateKey(publicKey: loadedP256PublicKey ?? p256PublicKey, secret: p256Secret)
    }

    func encapsulateMLKEM(publicKey: Data) throws -> SecureEnclaveEncapsulatedSecret {
        if failOperations { throw FakeEngineFailure.failed }
        return SecureEnclaveEncapsulatedSecret(
            ciphertext: Data(repeating: 55, count: 1088),
            sharedSecret: encapsulatedMLKEMSecret
        )
    }

    func encapsulateP256(publicKey: Data) throws -> SecureEnclaveEncapsulatedSecret {
        if failOperations { throw FakeEngineFailure.failed }
        ephemeralCounter += 1
        return SecureEnclaveEncapsulatedSecret(
            ciphertext: Data([4] + Array(repeating: UInt8(ephemeralCounter), count: 64)),
            sharedSecret: encapsulatedP256Secret
        )
    }
}

private let vaultID = UUID(uuidString: "11111111-1111-4111-8111-111111111111")!
private let deviceID = UUID(uuidString: "22222222-2222-4222-8222-222222222222")!
private let recipientID = UUID(uuidString: "33333333-3333-4333-8333-333333333333")!
private let otherID = UUID(uuidString: "44444444-4444-4444-8444-444444444444")!
private let accessGroup = "ABCDE12345.com.openpass.shared"
private let publicService = "com.openpass.secure-enclave.v1.identity.public"
private let handlesService = "com.openpass.secure-enclave.v1.identity.handles"
private let seedService = "com.openpass.secure-enclave.v1.writer-signing-seed"
private let scopedAccount = "\(vaultID.uuidString)/\(deviceID.uuidString)/\(recipientID.uuidString)"

private final class ConcurrentProvisionResults: @unchecked Sendable {
    private let lock = NSLock()
    private(set) var identities: [SecureEnclavePublicIdentity] = []
    private(set) var errors: [SecureEnclaveProviderError] = []

    func record(_ result: Result<SecureEnclavePublicIdentity, SecureEnclaveProviderError>) {
        lock.lock()
        defer { lock.unlock() }
        switch result {
        case .success(let identity): identities.append(identity)
        case .failure(let error): errors.append(error)
        }
    }
}

private final class ProviderFixture {
    let backend = StoreBackend()
    let engine = FakeSecureEnclaveEngine()
    let contexts = AuthenticationContexts()
    let provider: SecureEnclaveHybridProvider

    init() {
        provider = SecureEnclaveHybridProvider(
            vaultID: vaultID,
            deviceID: deviceID,
            recipientID: recipientID,
            accessGroup: accessGroup,
            store: SecureEnclaveKeyStore(accessGroup: accessGroup, backend: backend),
            engine: engine,
            makeContext: contexts.make
        )
    }

    @discardableResult
    func provision() throws -> SecureEnclavePublicIdentity {
        try provider.provision()
    }

    func ciphertext(_ identity: SecureEnclavePublicIdentity) throws -> HybridCiphertext {
        HybridCiphertext(
            mlkemCiphertext: Data(repeating: 55, count: 1088),
            mlkemPublicKey: identity.mlkemPublicKey,
            p256Ciphertext: Data([4] + Array(repeating: 1, count: 64)),
            p256PublicKey: identity.p256PublicKey
        )
    }

    func encapsulationCiphertext(_ value: HybridEncapsulation) -> HybridCiphertext {
        HybridCiphertext(
            mlkemCiphertext: value.mlkemCiphertext,
            mlkemPublicKey: value.mlkemPublicKey,
            p256Ciphertext: value.p256Ciphertext,
            p256PublicKey: value.p256PublicKey
        )
    }
}

private func expectProtectedGenericQuery(_ query: [String: Any], account: String = scopedAccount) {
    #expect(query[kSecClass as String] as? String == kSecClassGenericPassword as String)
    #expect(query[kSecAttrAccount as String] as? String == account)
    #expect(query[kSecAttrAccessGroup as String] as? String == accessGroup)
    #expect(query[kSecUseDataProtectionKeychain as String] as? Bool == true)
    #expect(query[kSecAttrSynchronizable as String] as? Bool == false)
    #expect(
        query[kSecAttrAccessible as String] as? String
            == kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String
    )
    #expect(query[kSecAttrServer as String] == nil)
    #expect(query[kSecAttrPort as String] == nil)
    #expect(query[kSecAttrProtocol as String] == nil)
    #expect(query[kSecAttrAuthenticationType as String] == nil)
}

@Test
func provisioningUsesOneContextForBothSecureEnclaveRolesAndNeverOverwrites() throws {
    let fixture = ProviderFixture()
    let identity = try fixture.provision()
    #expect(identity.mlkemPublicKey.count == 1184)
    #expect(identity.p256PublicKey.count == 65)
    #expect(identity.writerPublicKey.count == 32)
    let context = try #require(fixture.contexts.all.first)
    #expect(fixture.contexts.all.count == 1)
    #expect(context.policies == [.deviceOwnerAuthentication])
    #expect(context.touchIDAuthenticationAllowableReuseDuration == 0)
    #expect(context.invalidations == 1)
    #expect(fixture.engine.generatedMLKEMContexts.count == 1)
    #expect(fixture.engine.generatedP256Contexts.count == 1)
    #expect(fixture.engine.generatedMLKEMContexts[0] === context)
    #expect(fixture.engine.generatedP256Contexts[0] === context)
    #expect(fixture.backend.calls.map(\.operation) == [
        .copy, .copy, .copy, .copy, .copy, .copy, .add, .add, .add,
    ])
    for call in fixture.backend.calls { expectProtectedGenericQuery(call.query) }
    let originalPublic = fixture.backend.value(
        service: publicService,
        account: scopedAccount,
        accessGroup: accessGroup
    )
    #expect(throws: SecureEnclaveProviderError.alreadyProvisioned) {
        try fixture.provider.provision()
    }
    #expect(fixture.contexts.all.count == 1)
    #expect(fixture.engine.generatedMLKEMContexts.count == 1)
    #expect(fixture.backend.value(
        service: publicService,
        account: scopedAccount,
        accessGroup: accessGroup
    ) == originalPublic)
}

@Test
func exportUsesFreshZeroReuseContexts() throws {
    let fixture = ProviderFixture()
    let identity = try fixture.provision()
    #expect(try fixture.provider.exportPublicIdentity() == identity)
    #expect(try fixture.provider.exportPublicIdentity() == identity)
    let contexts = fixture.contexts.all
    #expect(contexts.count == 3)
    #expect(contexts[0] !== contexts[1])
    #expect(contexts[1] !== contexts[2])
    for context in contexts {
        #expect(context.policies == [.deviceOwnerAuthentication])
        #expect(context.touchIDAuthenticationAllowableReuseDuration == 0)
        #expect(context.invalidations == 1)
    }
}

@Test
func encapsulationUsesPublicRecordsAndFreshEphemeralP256WithoutProtectedReads() throws {
    let fixture = ProviderFixture()
    let identity = try fixture.provision()
    fixture.backend.resetCalls()
    let first = try fixture.provider.encapsulate(vaultID: vaultID, recipientID: recipientID)
    let second = try fixture.provider.encapsulate(vaultID: vaultID, recipientID: recipientID)
    #expect(first.mlkemCiphertext.count == 1088)
    #expect(first.mlkemPublicKey == identity.mlkemPublicKey)
    #expect(first.p256Ciphertext.count == 65)
    #expect(first.p256PublicKey == identity.p256PublicKey)
    #expect(first.mlkemSharedSecret.count == 32)
    #expect(first.p256SharedSecret.count == 32)
    #expect(first.p256Ciphertext != second.p256Ciphertext)
    #expect(fixture.contexts.all.count == 1)
    #expect(fixture.engine.loadedMLKEMContexts.isEmpty)
    #expect(fixture.engine.loadedP256Contexts.isEmpty)
    #expect(fixture.backend.calls.map(\.operation) == [.copy, .copy])
    for call in fixture.backend.calls {
        #expect(call.query[kSecAttrService as String] as? String == publicService)
        expectProtectedGenericQuery(call.query)
    }
}

@Test
func eachDecapsulationUsesOneFreshContextForBothPrivateKeysAndExactSecrets() throws {
    let fixture = ProviderFixture()
    _ = try fixture.provision()
    let encapsulated = try fixture.provider.encapsulate(vaultID: vaultID, recipientID: recipientID)
    let ciphertext = fixture.encapsulationCiphertext(encapsulated)
    for index in 0..<2 {
        let secrets = try fixture.provider.decapsulate(
            vaultID: vaultID,
            recipientID: recipientID,
            ciphertext: ciphertext
        )
        #expect(secrets.mlkem == fixture.engine.mlkemSecret)
        #expect(secrets.p256 == fixture.engine.p256Secret)
        #expect(secrets.mlkem.count == 32)
        #expect(secrets.p256.count == 32)
        let context = fixture.contexts.all[index + 1]
        #expect(fixture.engine.loadedMLKEMContexts[index] === context)
        #expect(fixture.engine.loadedP256Contexts[index] === context)
        #expect(context.policies == [.deviceOwnerAuthentication])
        #expect(context.touchIDAuthenticationAllowableReuseDuration == 0)
        #expect(context.invalidations == 1)
    }
    #expect(fixture.contexts.all.count == 3)
    #expect(fixture.contexts.all[1] !== fixture.contexts.all[2])
}

@Test
func vaultRecipientAndStanzaRelationshipsFailBeforeProtectedKeyUse() throws {
    let fixture = ProviderFixture()
    let identity = try fixture.provision()
    #expect(throws: SecureEnclaveProviderError.wrongVault) {
        _ = try fixture.provider.encapsulate(vaultID: otherID, recipientID: recipientID)
    }
    #expect(throws: SecureEnclaveProviderError.untrustedRecipient) {
        _ = try fixture.provider.encapsulate(vaultID: vaultID, recipientID: otherID)
    }
    let ciphertext = try fixture.ciphertext(identity)
    let wrongMLKEM = HybridCiphertext(
        mlkemCiphertext: ciphertext.mlkemCiphertext,
        mlkemPublicKey: Data(repeating: 99, count: 1184),
        p256Ciphertext: ciphertext.p256Ciphertext,
        p256PublicKey: ciphertext.p256PublicKey
    )
    #expect(throws: SecureEnclaveProviderError.changedKeyRelationship) {
        _ = try fixture.provider.decapsulate(
            vaultID: vaultID,
            recipientID: recipientID,
            ciphertext: wrongMLKEM
        )
    }
    #expect(fixture.contexts.all.count == 1)
    #expect(fixture.engine.loadedMLKEMContexts.isEmpty)
}

@Test
func loadedPublicKeysMustMatchProvisionedRecipientKeys() throws {
    let fixture = ProviderFixture()
    let identity = try fixture.provision()
    fixture.engine.loadedP256PublicKey = Data([4] + Array(repeating: 99, count: 64))
    #expect(throws: SecureEnclaveProviderError.changedKeyRelationship) {
        _ = try fixture.provider.decapsulate(
            vaultID: vaultID,
            recipientID: recipientID,
            ciphertext: try fixture.ciphertext(identity)
        )
    }
    #expect(fixture.engine.loadedMLKEMContexts.count == 1)
    #expect(fixture.engine.loadedP256Contexts.count == 1)
    #expect(fixture.engine.mlkemSecret == Data(repeating: 33, count: 32))
}

@Test
func invalidWidthsAndCryptographicFailuresNeverReturnZeroSecrets() throws {
    let fixture = ProviderFixture()
    let identity = try fixture.provision()
    let valid = try fixture.ciphertext(identity)
    for invalid in [
        HybridCiphertext(
            mlkemCiphertext: Data(count: 1087),
            mlkemPublicKey: valid.mlkemPublicKey,
            p256Ciphertext: valid.p256Ciphertext,
            p256PublicKey: valid.p256PublicKey
        ),
        HybridCiphertext(
            mlkemCiphertext: valid.mlkemCiphertext,
            mlkemPublicKey: valid.mlkemPublicKey,
            p256Ciphertext: Data(count: 65),
            p256PublicKey: valid.p256PublicKey
        )
    ] {
        #expect(throws: SecureEnclaveProviderError.invalidCiphertext) {
            _ = try fixture.provider.decapsulate(
                vaultID: vaultID,
                recipientID: recipientID,
                ciphertext: invalid
            )
        }
    }
    fixture.engine.mlkemSecret = Data(count: 31)
    #expect(throws: SecureEnclaveProviderError.keyOperationFailed) {
        _ = try fixture.provider.decapsulate(
            vaultID: vaultID,
            recipientID: recipientID,
            ciphertext: valid
        )
    }
    fixture.engine.mlkemSecret = Data(repeating: 33, count: 32)
    fixture.engine.failOperations = true
    #expect(throws: SecureEnclaveProviderError.keyOperationFailed) {
        _ = try fixture.provider.decapsulate(
            vaultID: vaultID,
            recipientID: recipientID,
            ciphertext: valid
        )
    }
}

@Test
func writerSigningIsEd25519AndScopedToConfiguredDevice() throws {
    let fixture = ProviderFixture()
    let identity = try fixture.provision()
    let message = Data("signed vault revision".utf8)
    let signature = try message.withUnsafeBytes { bytes in
        try fixture.provider.sign(writerDeviceID: deviceID, message: bytes)
    }
    #expect(signature.count == 64)
    let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: identity.writerPublicKey)
    #expect(publicKey.isValidSignature(signature, for: message))
    #expect(throws: SecureEnclaveProviderError.untrustedWriter) {
        _ = try message.withUnsafeBytes { bytes in
            try fixture.provider.sign(writerDeviceID: otherID, message: bytes)
        }
    }
}

@Test
func missingAndPartialRecordsNeverCreateReplacementKeys() throws {
    let fixture = ProviderFixture()
    let identity = try fixture.provision()
    fixture.backend.remove(service: handlesService, account: scopedAccount, accessGroup: accessGroup)
    #expect(throws: SecureEnclaveProviderError.provisioningRequired) {
        _ = try fixture.provider.decapsulate(
            vaultID: vaultID,
            recipientID: recipientID,
            ciphertext: try fixture.ciphertext(identity)
        )
    }
    #expect(fixture.engine.generatedMLKEMContexts.count == 1)
    #expect(fixture.engine.generatedP256Contexts.count == 1)
    #expect(throws: SecureEnclaveProviderError.incompleteProvisioning) {
        try fixture.provider.provision()
    }
    #expect(fixture.engine.generatedMLKEMContexts.count == 1)
    fixture.backend.remove(service: publicService, account: scopedAccount, accessGroup: accessGroup)
    #expect(throws: SecureEnclaveProviderError.provisioningRequired) {
        _ = try fixture.provider.encapsulate(vaultID: vaultID, recipientID: recipientID)
    }
}

@Test
func deniedCodeSigningAndKeychainAccessAreTypedAndDoNotFallback() throws {
    let fixture = ProviderFixture()
    fixture.backend.failNextCopy(errSecMissingEntitlement)
    #expect(throws: SecureEnclaveProviderError.noAccess) {
        try fixture.provider.provision()
    }
    #expect(fixture.contexts.all.isEmpty)
    #expect(fixture.engine.generatedMLKEMContexts.isEmpty)

    let provisioned = ProviderFixture()
    _ = try provisioned.provision()
    provisioned.backend.failNextCopy(errSecAuthFailed)
    #expect(throws: SecureEnclaveProviderError.noAccess) {
        _ = try provisioned.provider.encapsulate(vaultID: vaultID, recipientID: recipientID)
    }
    provisioned.backend.failNextCopy(errSecInteractionNotAllowed)
    #expect(throws: SecureEnclaveProviderError.noAccess) {
        _ = try provisioned.provider.exportPublicIdentity()
    }
}

@Test
func duplicateAndOtherProvisionFailuresAreNotSilentlyRepaired() throws {
    let duplicate = ProviderFixture()
    duplicate.backend.failNextAdd(errSecDuplicateItem)
    #expect(throws: SecureEnclaveProviderError.alreadyProvisioned) {
        try duplicate.provider.provision()
    }
    #expect(duplicate.backend.value(
        service: handlesService,
        account: scopedAccount,
        accessGroup: accessGroup
    ) == nil)

    let denied = ProviderFixture()
    denied.backend.failNextAdd(errSecMissingEntitlement)
    #expect(throws: SecureEnclaveProviderError.noAccess) {
        try denied.provider.provision()
    }

    let failed = ProviderFixture()
    failed.backend.failNextAdd(errSecParam)
    #expect(throws: SecureEnclaveProviderError.provisionFailed) {
        try failed.provider.provision()
    }
}

@Test
func authenticationDenialAndUnavailableHardwareFailClosed() throws {
    let denied = ProviderFixture()
    denied.contexts.result = false
    #expect(throws: SecureEnclaveProviderError.authenticationFailed) {
        try denied.provider.provision()
    }
    #expect(denied.engine.generatedMLKEMContexts.isEmpty)
    #expect(denied.backend.value(
        service: publicService,
        account: scopedAccount,
        accessGroup: accessGroup
    ) == nil)

    let unavailable = ProviderFixture()
    unavailable.engine.isAvailable = false
    #expect(throws: SecureEnclaveProviderError.providerUnavailable) {
        try unavailable.provider.provision()
    }
    #expect(unavailable.contexts.all.isEmpty)
}

@Test
func malformedAndInvalidStoredMaterialIsNotReplaced() throws {
    let malformed = ProviderFixture()
    malformed.backend.seed(Data(count: 8), service: publicService, account: scopedAccount, accessGroup: accessGroup)
    #expect(throws: SecureEnclaveProviderError.providerUnavailable) {
        _ = try malformed.provider.encapsulate(vaultID: vaultID, recipientID: recipientID)
    }
    #expect(malformed.engine.generatedMLKEMContexts.isEmpty)

    let invalid = ProviderFixture()
    _ = try invalid.provision()
    invalid.backend.seed(Data(count: 31), service: seedService, account: scopedAccount, accessGroup: accessGroup)
    #expect(throws: SecureEnclaveProviderError.providerUnavailable) {
        _ = try Data("message".utf8).withUnsafeBytes { bytes in
            try invalid.provider.sign(writerDeviceID: deviceID, message: bytes)
        }
    }
}

private func storedValue(_ backend: StoreBackend, service: String) -> Data? {
    backend.value(service: service, account: scopedAccount, accessGroup: accessGroup)
}

private func expectRollbackQuery(_ query: [String: Any], service: String) {
    #expect(query[kSecAttrService as String] as? String == service)
    expectProtectedGenericQuery(query)
    #expect(query[kSecValueData as String] == nil)
    #expect(query[kSecReturnData as String] == nil)
    #expect(query[kSecMatchLimit as String] == nil)
}

@Test
func firstProvisionWriteFailureAddsAndDeletesNothing() throws {
    let fixture = ProviderFixture()
    fixture.backend.failNextAdd(errSecParam)
    #expect(throws: SecureEnclaveProviderError.provisionFailed) {
        try fixture.provider.provision()
    }
    #expect(storedValue(fixture.backend, service: handlesService) == nil)
    #expect(storedValue(fixture.backend, service: seedService) == nil)
    #expect(storedValue(fixture.backend, service: publicService) == nil)
    #expect(fixture.backend.calls.filter { $0.operation == .delete }.isEmpty)
}

@Test
func secondProvisionWriteFailureRollsBackOnlyNewHandlesAndPreservesOriginalError() throws {
    let fixture = ProviderFixture()
    fixture.backend.failAddAfter(1, errSecParam)
    #expect(throws: SecureEnclaveProviderError.provisionFailed) {
        try fixture.provider.provision()
    }
    #expect(storedValue(fixture.backend, service: handlesService) == nil)
    #expect(storedValue(fixture.backend, service: seedService) == nil)
    #expect(storedValue(fixture.backend, service: publicService) == nil)
    let deletions = fixture.backend.calls.filter { $0.operation == .delete }
    #expect(deletions.count == 1)
    for deletion in deletions {
        expectRollbackQuery(deletion.query, service: handlesService)
    }
}

@Test
func thirdProvisionWriteFailureRollsBackBothProtectedItemsInReverseOrder() throws {
    let fixture = ProviderFixture()
    fixture.backend.failAddAfter(2, errSecParam)
    #expect(throws: SecureEnclaveProviderError.provisionFailed) {
        try fixture.provider.provision()
    }
    #expect(storedValue(fixture.backend, service: handlesService) == nil)
    #expect(storedValue(fixture.backend, service: seedService) == nil)
    #expect(storedValue(fixture.backend, service: publicService) == nil)
    let deletions = fixture.backend.calls.filter { $0.operation == .delete }
    #expect(deletions.count == 2)
    #expect(deletions[0].query[kSecAttrService as String] as? String == seedService)
    #expect(deletions[1].query[kSecAttrService as String] as? String == handlesService)
    for deletion in deletions {
        expectRollbackQuery(
            deletion.query,
            service: deletion.query[kSecAttrService as String] as? String ?? ""
        )
    }
}

@Test
func duplicateOwnedPublicIdentitySurvivesRollbackOfCurrentItems() throws {
    let fixture = ProviderFixture()
    let existingPublic = Data(repeating: 11, count: 1184)
        + Data([4] + Array(repeating: 22, count: 64))
        + Data(repeating: 91, count: 32)
    fixture.backend.duplicatePublicOnAdd(existingPublic)
    #expect(throws: SecureEnclaveProviderError.alreadyProvisioned) {
        try fixture.provider.provision()
    }
    #expect(storedValue(fixture.backend, service: handlesService) == nil)
    #expect(storedValue(fixture.backend, service: seedService) == nil)
    #expect(storedValue(fixture.backend, service: publicService) == existingPublic)
    let deletions = fixture.backend.calls.filter { $0.operation == .delete }
    #expect(deletions.count == 2)
    #expect(deletions.allSatisfy {
        $0.query[kSecAttrService as String] as? String != publicService
    })
    for deletion in deletions {
        expectRollbackQuery(
            deletion.query,
            service: deletion.query[kSecAttrService as String] as? String ?? ""
        )
    }
}

@Test
func rollbackDeletionFailureIsTerminalAndDistinct() throws {
    let fixture = ProviderFixture()
    fixture.backend.failAddAfter(1, errSecParam)
    fixture.backend.failNextDelete(errSecAuthFailed)
    #expect(throws: SecureEnclaveProviderError.rollbackCleanupFailure) {
        try fixture.provider.provision()
    }
    #expect(storedValue(fixture.backend, service: handlesService) != nil)
    #expect(storedValue(fixture.backend, service: seedService) == nil)
    #expect(storedValue(fixture.backend, service: publicService) == nil)
    #expect(throws: SecureEnclaveProviderError.incompleteProvisioning) {
        try fixture.provider.provision()
    }
}

@Test
func concurrentDuplicateProvisionerCannotDeleteWinningIdentity() throws {
    let backend = StoreBackend()
    backend.armFirstAddBarrier()
    let first = SecureEnclaveHybridProvider(
        vaultID: vaultID,
        deviceID: deviceID,
        recipientID: recipientID,
        accessGroup: accessGroup,
        store: SecureEnclaveKeyStore(accessGroup: accessGroup, backend: backend),
        engine: FakeSecureEnclaveEngine(),
        makeContext: { FakeAuthenticationContext() }
    )
    let second = SecureEnclaveHybridProvider(
        vaultID: vaultID,
        deviceID: deviceID,
        recipientID: recipientID,
        accessGroup: accessGroup,
        store: SecureEnclaveKeyStore(accessGroup: accessGroup, backend: backend),
        engine: FakeSecureEnclaveEngine(),
        makeContext: { FakeAuthenticationContext() }
    )
    let results = ConcurrentProvisionResults()
    DispatchQueue.concurrentPerform(iterations: 2) { index in
        let provider = index == 0 ? first : second
        do {
            results.record(.success(try provider.provision()))
        } catch let error as SecureEnclaveProviderError {
            results.record(.failure(error))
        } catch {
            fatalError("Unexpected provisioning error")
        }
    }
    #expect(results.identities.count == 1)
    #expect(results.errors == [.alreadyProvisioned])
    let identity = try #require(results.identities.first)
    #expect(storedValue(backend, service: publicService)
        == identity.mlkemPublicKey + identity.p256PublicKey + identity.writerPublicKey)
    #expect(storedValue(backend, service: handlesService) != nil)
    #expect(storedValue(backend, service: seedService) != nil)
    #expect(backend.calls.filter { $0.operation == .delete }.isEmpty)
}
