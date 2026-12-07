import CryptoKit
import Foundation
import LocalAuthentication
import Security

struct SecureEnclaveGeneratedKey: Equatable, Sendable {
    let handle: Data
    let publicKey: Data
}

struct SecureEnclaveEncapsulatedSecret: Equatable, Sendable {
    let ciphertext: Data
    let sharedSecret: Data
}

protocol SecureEnclaveMLKEMPrivateKey {
    var publicKey: Data { get }
    func decapsulate(_ ciphertext: Data) throws -> Data
}

protocol SecureEnclaveP256PrivateKey {
    var publicKey: Data { get }
    func sharedSecret(with ephemeralPublicKey: Data) throws -> Data
}

protocol SecureEnclaveEngine: Sendable {
    var isAvailable: Bool { get }
    func makeAccessControl() throws -> SecAccessControl
    func generateMLKEM(
        accessControl: SecAccessControl,
        context: any SecureEnclaveAuthenticationContext
    ) throws -> SecureEnclaveGeneratedKey
    func generateP256(
        accessControl: SecAccessControl,
        context: any SecureEnclaveAuthenticationContext
    ) throws -> SecureEnclaveGeneratedKey
    func loadMLKEM(
        handle: Data,
        context: any SecureEnclaveAuthenticationContext
    ) throws -> any SecureEnclaveMLKEMPrivateKey
    func loadP256(
        handle: Data,
        context: any SecureEnclaveAuthenticationContext
    ) throws -> any SecureEnclaveP256PrivateKey
    func encapsulateMLKEM(publicKey: Data) throws -> SecureEnclaveEncapsulatedSecret
    func encapsulateP256(publicKey: Data) throws -> SecureEnclaveEncapsulatedSecret
}

enum SecureEnclaveEngineError: Error {
    case invalidMaterial
    case accessControlUnavailable
}

struct SystemSecureEnclaveEngine: SecureEnclaveEngine {
    var isAvailable: Bool { SecureEnclave.isAvailable }

    func makeAccessControl() throws -> SecAccessControl {
        guard let accessControl = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .userPresence],
            nil
        ) else { throw SecureEnclaveEngineError.accessControlUnavailable }
        return accessControl
    }

    func generateMLKEM(
        accessControl: SecAccessControl,
        context: any SecureEnclaveAuthenticationContext
    ) throws -> SecureEnclaveGeneratedKey {
        let context = try systemContext(context)
        let key = try SecureEnclave.MLKEM768.PrivateKey(
            accessControl: accessControl,
            authenticationContext: context
        )
        return SecureEnclaveGeneratedKey(
            handle: key.dataRepresentation,
            publicKey: key.publicKey.rawRepresentation
        )
    }

    func generateP256(
        accessControl: SecAccessControl,
        context: any SecureEnclaveAuthenticationContext
    ) throws -> SecureEnclaveGeneratedKey {
        let context = try systemContext(context)
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            accessControl: accessControl,
            authenticationContext: context
        )
        return SecureEnclaveGeneratedKey(
            handle: key.dataRepresentation,
            publicKey: key.publicKey.rawRepresentation
        )
    }

    func loadMLKEM(
        handle: Data,
        context: any SecureEnclaveAuthenticationContext
    ) throws -> any SecureEnclaveMLKEMPrivateKey {
        let context = try systemContext(context)
        return SystemMLKEMPrivateKey(
            key: try SecureEnclave.MLKEM768.PrivateKey(
                dataRepresentation: handle,
                authenticationContext: context
            )
        )
    }

    func loadP256(
        handle: Data,
        context: any SecureEnclaveAuthenticationContext
    ) throws -> any SecureEnclaveP256PrivateKey {
        let context = try systemContext(context)
        return SystemP256PrivateKey(
            key: try SecureEnclave.P256.KeyAgreement.PrivateKey(
                dataRepresentation: handle,
                authenticationContext: context
            )
        )
    }

    func encapsulateMLKEM(publicKey: Data) throws -> SecureEnclaveEncapsulatedSecret {
        guard publicKey.count == 1184 else { throw SecureEnclaveEngineError.invalidMaterial }
        let key = try MLKEM768.PublicKey(rawRepresentation: publicKey)
        let result = try key.encapsulate()
        return SecureEnclaveEncapsulatedSecret(
            ciphertext: result.encapsulated,
            sharedSecret: result.sharedSecret.withUnsafeBytes { Data($0) }
        )
    }

    func encapsulateP256(publicKey: Data) throws -> SecureEnclaveEncapsulatedSecret {
        guard publicKey.count == 65, publicKey.first == 4 else {
            throw SecureEnclaveEngineError.invalidMaterial
        }
        let recipient = try P256.KeyAgreement.PublicKey(rawRepresentation: publicKey)
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let shared = try ephemeral.sharedSecretFromKeyAgreement(with: recipient)
        return SecureEnclaveEncapsulatedSecret(
            ciphertext: ephemeral.publicKey.rawRepresentation,
            sharedSecret: shared.withUnsafeBytes { Data($0) }
        )
    }

    private func systemContext(
        _ context: any SecureEnclaveAuthenticationContext
    ) throws -> LAContext {
        guard let context = context as? SystemSecureEnclaveAuthenticationContext else {
            throw SecureEnclaveEngineError.invalidMaterial
        }
        return context.context
    }
}

private struct SystemMLKEMPrivateKey: SecureEnclaveMLKEMPrivateKey {
    let key: SecureEnclave.MLKEM768.PrivateKey

    var publicKey: Data { key.publicKey.rawRepresentation }

    func decapsulate(_ ciphertext: Data) throws -> Data {
        try key.decapsulate(ciphertext).withUnsafeBytes { Data($0) }
    }
}

private struct SystemP256PrivateKey: SecureEnclaveP256PrivateKey {
    let key: SecureEnclave.P256.KeyAgreement.PrivateKey

    var publicKey: Data { key.publicKey.rawRepresentation }

    func sharedSecret(with ephemeralPublicKey: Data) throws -> Data {
        guard ephemeralPublicKey.count == 65, ephemeralPublicKey.first == 4 else {
            throw SecureEnclaveEngineError.invalidMaterial
        }
        let publicKey = try P256.KeyAgreement.PublicKey(rawRepresentation: ephemeralPublicKey)
        return try key.sharedSecretFromKeyAgreement(with: publicKey).withUnsafeBytes { Data($0) }
    }
}
