import CryptoKit
import Foundation
import Testing
import VaultCoreFFI

private struct ByteRun: Decodable {
    let byte: UInt8
    let count: Int

    var data: Data { Data(repeating: byte, count: count) }
}

private struct Pattern: Decodable {
    let start: UInt8
    let count: Int

    var data: Data {
        Data((0..<count).map { start &+ UInt8(truncatingIfNeeded: $0) })
    }
}

private struct Fixture: Decodable {
    let vaultID: UUID
    let writerDeviceID: UUID
    let recipientID: UUID
    let writerSigningKeyByte: UInt8
    let mlkemSharedSecret: ByteRun
    let p256SharedSecret: ByteRun
    let mlkemCiphertext: Pattern
    let mlkemPublicKey: Pattern
    let p256Ciphertext: Pattern
    let p256PublicKey: Pattern

    var writerSigningKey: Data { Data(repeating: writerSigningKeyByte, count: 32) }
    var writerPublicKey: Data {
        get throws {
            try Curve25519.Signing.PrivateKey(rawRepresentation: writerSigningKey)
                .publicKey.rawRepresentation
        }
    }

    static func load() throws -> Fixture {
        let url = Bundle.module.url(forResource: "hybrid-fixture", withExtension: "json")!
        return try JSONDecoder().decode(Fixture.self, from: Data(contentsOf: url))
    }
}

private final class FixtureHybrid: HybridCryptography {
    let fixture: Fixture
    var decapsulations = 0

    init(fixture: Fixture) {
        self.fixture = fixture
    }

    func encapsulate(vaultID: UUID, recipientID: UUID) throws -> HybridEncapsulation {
        #expect(vaultID == fixture.vaultID)
        #expect(recipientID == fixture.recipientID)
        return HybridEncapsulation(
            mlkemCiphertext: fixture.mlkemCiphertext.data,
            mlkemPublicKey: fixture.mlkemPublicKey.data,
            p256Ciphertext: fixture.p256Ciphertext.data,
            p256PublicKey: fixture.p256PublicKey.data,
            mlkemSharedSecret: fixture.mlkemSharedSecret.data,
            p256SharedSecret: fixture.p256SharedSecret.data
        )
    }

    func decapsulate(
        vaultID: UUID,
        recipientID: UUID,
        ciphertext: HybridCiphertext
    ) throws -> HybridSharedSecrets {
        decapsulations += 1
        #expect(vaultID == fixture.vaultID)
        #expect(recipientID == fixture.recipientID)
        #expect(ciphertext.mlkemCiphertext == fixture.mlkemCiphertext.data)
        #expect(ciphertext.mlkemPublicKey == fixture.mlkemPublicKey.data)
        #expect(ciphertext.p256Ciphertext == fixture.p256Ciphertext.data)
        #expect(ciphertext.p256PublicKey == fixture.p256PublicKey.data)
        return HybridSharedSecrets(
            mlkem: fixture.mlkemSharedSecret.data,
            p256: fixture.p256SharedSecret.data
        )
    }
}

private struct FixtureWriters: WriterTrustStore {
    let fixture: Fixture

    func publicKey(for writerDeviceID: UUID) throws -> Data? {
        guard writerDeviceID == fixture.writerDeviceID else { return nil }
        return try fixture.writerPublicKey
    }
}

@Test
func fixtureSealOpenReopenAndIdempotentClose() throws {
    let fixture = try Fixture.load()
    let hybrid = FixtureHybrid(fixture: fixture)
    let core = try VaultCore(hybrid: hybrid, writers: FixtureWriters(fixture: fixture))
    try core.createVault(id: fixture.vaultID)
    let sealed = try core.seal(
        writerDeviceID: fixture.writerDeviceID,
        recipientID: fixture.recipientID,
        writerSigningKey: fixture.writerSigningKey
    )
    #expect(!sealed.isEmpty)
    try core.open(sealed, expectedVaultID: fixture.vaultID, recipientID: fixture.recipientID)
    #expect(hybrid.decapsulations == 1)

    let resealed = try core.seal(
        writerDeviceID: fixture.writerDeviceID,
        recipientID: fixture.recipientID,
        writerSigningKey: fixture.writerSigningKey
    )
    #expect(sealed != resealed)
    try core.open(resealed, expectedVaultID: fixture.vaultID, recipientID: fixture.recipientID)
    #expect(hybrid.decapsulations == 2)
    try core.close()
    try core.close()
}

@Test
func wrapperRejectsInvalidBufferLengths() throws {
    let fixture = try Fixture.load()
    let hybrid = FixtureHybrid(fixture: fixture)
    let core = try VaultCore(hybrid: hybrid, writers: FixtureWriters(fixture: fixture))
    try core.createVault(id: fixture.vaultID)
    #expect(throws: VaultCoreError.invalidBuffer) {
        try core.seal(
            writerDeviceID: fixture.writerDeviceID,
            recipientID: fixture.recipientID,
            writerSigningKey: Data(repeating: 7, count: 31)
        )
    }
    #expect(throws: VaultCoreError.self) {
        try core.open(Data(), expectedVaultID: fixture.vaultID, recipientID: fixture.recipientID)
    }
    #expect(hybrid.decapsulations == 0)
}

@Test
func p256X963PublicKeyMatchesFFIWidth() throws {
    let key = P256.KeyAgreement.PrivateKey()
    let representation = key.publicKey.x963Representation
    #expect(representation.count == 65)
}
