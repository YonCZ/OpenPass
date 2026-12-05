import CVaultCore
import Foundation

public struct HybridEncapsulation: Equatable, Sendable {
    public let mlkemCiphertext: Data
    public let mlkemPublicKey: Data
    public let p256Ciphertext: Data
    public let p256PublicKey: Data
    public let mlkemSharedSecret: Data
    public let p256SharedSecret: Data

    public init(
        mlkemCiphertext: Data,
        mlkemPublicKey: Data,
        p256Ciphertext: Data,
        p256PublicKey: Data,
        mlkemSharedSecret: Data,
        p256SharedSecret: Data
    ) {
        self.mlkemCiphertext = mlkemCiphertext
        self.mlkemPublicKey = mlkemPublicKey
        self.p256Ciphertext = p256Ciphertext
        self.p256PublicKey = p256PublicKey
        self.mlkemSharedSecret = mlkemSharedSecret
        self.p256SharedSecret = p256SharedSecret
    }
}

public struct HybridCiphertext: Equatable, Sendable {
    public let mlkemCiphertext: Data
    public let mlkemPublicKey: Data
    public let p256Ciphertext: Data
    public let p256PublicKey: Data

    public init(
        mlkemCiphertext: Data,
        mlkemPublicKey: Data,
        p256Ciphertext: Data,
        p256PublicKey: Data
    ) {
        self.mlkemCiphertext = mlkemCiphertext
        self.mlkemPublicKey = mlkemPublicKey
        self.p256Ciphertext = p256Ciphertext
        self.p256PublicKey = p256PublicKey
    }
}

public struct HybridSharedSecrets: Equatable, Sendable {
    public let mlkem: Data
    public let p256: Data

    public init(mlkem: Data, p256: Data) {
        self.mlkem = mlkem
        self.p256 = p256
    }
}

public protocol HybridCryptography {
    func encapsulate(vaultID: UUID, recipientID: UUID) throws -> HybridEncapsulation
    func decapsulate(
        vaultID: UUID,
        recipientID: UUID,
        ciphertext: HybridCiphertext
    ) throws -> HybridSharedSecrets
}

public protocol WriterTrustStore {
    func publicKey(for writerDeviceID: UUID) throws -> Data?
}

public enum VaultCoreError: Error, Equatable {
    case invalidBuffer
    case operation(code: Int32, message: String)
}

public final class VaultCore {
    private var handle: OpaquePointer?
    private let bridge: CallbackBridge

    public init(
        hybrid: any HybridCryptography,
        writers: any WriterTrustStore
    ) throws {
        let bridge = CallbackBridge(hybrid: hybrid, writers: writers)
        var callbacks = OpCallbacks()
        callbacks.context = Unmanaged.passUnretained(bridge).toOpaque()
        callbacks.encapsulate = vaultEncapsulate
        callbacks.decapsulate = vaultDecapsulate
        callbacks.trusted_writer = vaultTrustedWriter
        var handle: OpaquePointer?
        try Self.check(op_core_create(callbacks, &handle))
        self.handle = handle
        self.bridge = bridge
    }

    public func createVault(id: UUID) throws {
        let handle = try currentHandle()
        try withUUIDBytes(id) { vaultID in
            try Self.check(op_core_create_vault(handle, vaultID))
        }
    }

    public func seal(
        writerDeviceID: UUID,
        recipientID: UUID,
        writerSigningKey: Data
    ) throws -> Data {
        let handle = try currentHandle()
        guard writerSigningKey.count == Int(OP_ED25519_SIGNING_KEY_BYTES) else {
            throw VaultCoreError.invalidBuffer
        }
        var output = OpBuffer(data: nil, length: 0)
        defer { op_buffer_free(&output) }
        try withUUIDBytes(writerDeviceID) { writerID in
            try withUUIDBytes(recipientID) { recipient in
                try writerSigningKey.withUnsafeBytes { signingKey in
                    guard let signingKey = signingKey.bindMemory(to: UInt8.self).baseAddress else {
                        throw VaultCoreError.invalidBuffer
                    }
                    try Self.check(
                        op_core_seal(handle, writerID, recipient, signingKey, &output)
                    )
                }
            }
        }
        guard let data = output.data, output.length > 0 else {
            throw VaultCoreError.invalidBuffer
        }
        return Data(bytes: data, count: output.length)
    }

    public func open(_ envelope: Data, expectedVaultID: UUID, recipientID: UUID) throws {
        let handle = try currentHandle()
        try withUUIDBytes(expectedVaultID) { vaultID in
            try withUUIDBytes(recipientID) { recipient in
                try envelope.withUnsafeBytes { bytes in
                    let pointer = bytes.bindMemory(to: UInt8.self).baseAddress
                    try Self.check(
                        op_core_open(handle, pointer, bytes.count, vaultID, recipient)
                    )
                }
            }
        }
    }

    public func close() throws {
        guard let handle else { return }
        try Self.check(op_core_destroy(handle))
        self.handle = nil
    }

    deinit {
        if let handle {
            _ = op_core_destroy(handle)
        }
    }

    private func currentHandle() throws -> OpaquePointer {
        guard let handle else { throw VaultCoreError.invalidBuffer }
        return handle
    }

    private static func check(_ status: OpStatus) throws {
        guard status == OP_STATUS_OK else {
            let message = op_status_message(status).map { String(cString: $0) } ?? "unknown status"
            throw VaultCoreError.operation(code: status, message: message)
        }
    }
}

private final class CallbackBridge {
    let hybrid: any HybridCryptography
    let writers: any WriterTrustStore

    init(hybrid: any HybridCryptography, writers: any WriterTrustStore) {
        self.hybrid = hybrid
        self.writers = writers
    }
}

private func bridge(_ context: UnsafeMutableRawPointer?) -> CallbackBridge? {
    context.map { Unmanaged<CallbackBridge>.fromOpaque($0).takeUnretainedValue() }
}

private func uuid(from pointer: UnsafePointer<UInt8>?) -> UUID? {
    guard let pointer else { return nil }
    let bytes = UnsafeBufferPointer(start: pointer, count: Int(OP_UUID_BYTES))
    return UUID(uuid: (
        bytes[0], bytes[1], bytes[2], bytes[3],
        bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11],
        bytes[12], bytes[13], bytes[14], bytes[15]
    ))
}

private func withUUIDBytes<Result>(
    _ id: UUID,
    _ body: (UnsafePointer<UInt8>) throws -> Result
) rethrows -> Result {
    var value = id.uuid
    return try withUnsafeBytes(of: &value) { bytes in
        try body(bytes.bindMemory(to: UInt8.self).baseAddress!)
    }
}

private func data(from pointer: UnsafePointer<UInt8>?, length: Int) -> Data? {
    pointer.map { Data(bytes: $0, count: length) }
}

private func copy(_ source: Data, to pointer: UnsafeMutablePointer<UInt8>?, length: Int) -> Bool {
    guard let pointer, source.count == length else { return false }
    source.withUnsafeBytes { bytes in
        pointer.update(from: bytes.bindMemory(to: UInt8.self).baseAddress!, count: length)
    }
    return true
}

private func vaultEncapsulate(
    context: UnsafeMutableRawPointer?,
    vaultID: UnsafePointer<UInt8>?,
    recipientID: UnsafePointer<UInt8>?,
    publicMaterial: OpHybridPublicMaterial,
    secrets: OpHybridSecrets
) -> OpStatus {
    guard let bridge = bridge(context),
          let vaultID = uuid(from: vaultID),
          let recipientID = uuid(from: recipientID)
    else { return OP_STATUS_CALLBACK_FAILED }
    do {
        let material = try bridge.hybrid.encapsulate(vaultID: vaultID, recipientID: recipientID)
        guard copy(material.mlkemCiphertext, to: publicMaterial.mlkem_ciphertext, length: publicMaterial.mlkem_ciphertext_length),
              copy(material.mlkemPublicKey, to: publicMaterial.mlkem_public_key, length: publicMaterial.mlkem_public_key_length),
              copy(material.p256Ciphertext, to: publicMaterial.p256_ciphertext, length: publicMaterial.p256_ciphertext_length),
              copy(material.p256PublicKey, to: publicMaterial.p256_public_key, length: publicMaterial.p256_public_key_length),
              copy(material.mlkemSharedSecret, to: secrets.mlkem_shared_secret, length: secrets.mlkem_shared_secret_length),
              copy(material.p256SharedSecret, to: secrets.p256_shared_secret, length: secrets.p256_shared_secret_length)
        else { return OP_STATUS_CALLBACK_FAILED }
        return OP_STATUS_OK
    } catch {
        return OP_STATUS_CALLBACK_FAILED
    }
}

private func vaultDecapsulate(
    context: UnsafeMutableRawPointer?,
    vaultID: UnsafePointer<UInt8>?,
    recipientID: UnsafePointer<UInt8>?,
    input: OpHybridInput,
    secrets: OpHybridSecrets
) -> OpStatus {
    guard let bridge = bridge(context),
          let vaultID = uuid(from: vaultID),
          let recipientID = uuid(from: recipientID),
          let mlkemCiphertext = data(from: input.mlkem_ciphertext, length: input.mlkem_ciphertext_length),
          let mlkemPublicKey = data(from: input.mlkem_public_key, length: input.mlkem_public_key_length),
          let p256Ciphertext = data(from: input.p256_ciphertext, length: input.p256_ciphertext_length),
          let p256PublicKey = data(from: input.p256_public_key, length: input.p256_public_key_length)
    else { return OP_STATUS_CALLBACK_FAILED }
    let ciphertext = HybridCiphertext(
        mlkemCiphertext: mlkemCiphertext,
        mlkemPublicKey: mlkemPublicKey,
        p256Ciphertext: p256Ciphertext,
        p256PublicKey: p256PublicKey
    )
    do {
        let shared = try bridge.hybrid.decapsulate(
            vaultID: vaultID,
            recipientID: recipientID,
            ciphertext: ciphertext
        )
        guard copy(shared.mlkem, to: secrets.mlkem_shared_secret, length: secrets.mlkem_shared_secret_length),
              copy(shared.p256, to: secrets.p256_shared_secret, length: secrets.p256_shared_secret_length)
        else { return OP_STATUS_CALLBACK_FAILED }
        return OP_STATUS_OK
    } catch {
        return OP_STATUS_CALLBACK_FAILED
    }
}

private func vaultTrustedWriter(
    context: UnsafeMutableRawPointer?,
    writerDeviceID: UnsafePointer<UInt8>?,
    publicKey: UnsafeMutablePointer<UInt8>?,
    publicKeyLength: Int
) -> OpStatus {
    guard let bridge = bridge(context), let writerDeviceID = uuid(from: writerDeviceID) else {
        return OP_STATUS_UNTRUSTED_WRITER
    }
    do {
        guard let key = try bridge.writers.publicKey(for: writerDeviceID),
              copy(key, to: publicKey, length: publicKeyLength)
        else { return OP_STATUS_UNTRUSTED_WRITER }
        return OP_STATUS_OK
    } catch {
        return OP_STATUS_UNTRUSTED_WRITER
    }
}
