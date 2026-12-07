import Foundation
import Security
import VaultCoreFFI
import VaultProtocol

public struct VaultAdmittedIdentity: Equatable, Hashable, Sendable {
    public static let maximumArchitectureHashes = 8

    public let teamID: String
    public let bundleID: String
    public let role: VaultConnectionRole
    public let cdHashes: [Data]

    public init(
        teamID: String,
        bundleID: String,
        role: VaultConnectionRole,
        cdHashes: [Data]
    ) throws {
        for value in [teamID, bundleID] {
            guard !value.isEmpty,
                  value.unicodeScalars.allSatisfy({
                      CharacterSet.alphanumerics.contains($0) || $0 == "." || $0 == "-"
                  })
            else { throw VaultPeerAdmissionError.invalidIdentity }
        }
        guard (1...Self.maximumArchitectureHashes).contains(cdHashes.count),
              cdHashes.allSatisfy({ $0.count == 20 })
        else { throw VaultPeerAdmissionError.invalidIdentity }
        let sorted = cdHashes.sorted { $0.lexicographicallyPrecedes($1) }
        guard Set(sorted).count == sorted.count else { throw VaultPeerAdmissionError.invalidIdentity }
        self.teamID = teamID
        self.bundleID = bundleID
        self.role = role
        self.cdHashes = sorted
    }

    var requirement: String {
        "anchor apple generic and certificate leaf[subject.OU] = \"\(teamID)\" and " +
            "identifier \"\(bundleID)\""
    }
}

public enum VaultPeerAdmissionError: Error {
    case invalidIdentity
}

protocol PeerValidating {
    func admit(
        _ connection: any XPCConnectionManaging,
        identity: XPCClientIdentity
    ) -> VaultAdmittedIdentity?
    func revalidate(_ identity: VaultAdmittedIdentity) -> Bool
}

final class SecurityPeerValidator: PeerValidating, @unchecked Sendable {
    let auditTokenProvider: (any XPCConnectionManaging) -> Data?
    let evaluator: (Data, XPCClientIdentity) -> VaultAdmittedIdentity?
    private let lock = NSLock()
    private var admittedTokens: [VaultAdmittedIdentity: Data] = [:]

    init(
        auditTokenProvider: @escaping (any XPCConnectionManaging) -> Data? = SecurityPeerValidator.auditToken(for:),
        evaluator: @escaping (Data, XPCClientIdentity) -> VaultAdmittedIdentity? = SecurityPeerValidator.evaluate(token:identity:)
    ) {
        self.auditTokenProvider = auditTokenProvider
        self.evaluator = evaluator
    }

    func admit(
        _ connection: any XPCConnectionManaging,
        identity: XPCClientIdentity
    ) -> VaultAdmittedIdentity? {
        guard let token = auditTokenProvider(connection),
              token.count == MemoryLayout<audit_token_t>.size
        else { return nil }
        guard let admitted = evaluator(token, identity) else { return nil }
        lock.lock()
        admittedTokens[admitted] = token
        lock.unlock()
        return admitted
    }

    func revalidate(_ identity: VaultAdmittedIdentity) -> Bool {
        lock.lock()
        let token = admittedTokens[identity]
        lock.unlock()
        guard let token,
              let expected = try? XPCClientIdentity(
                  teamID: identity.teamID,
                  bundleID: identity.bundleID,
                  role: identity.role
              ),
              let current = evaluator(token, expected)
        else { return false }
        return current == identity
    }

    static func auditToken(for connection: any XPCConnectionManaging) -> Data? {
        guard let object = connection as? NSObject else { return nil }
        let selector = NSSelectorFromString("auditToken")
        guard object.responds(to: selector),
              let value = object.value(forKey: "auditToken") as? NSValue,
              String(cString: value.objCType).hasPrefix("{audit_token_t=")
        else { return nil }
        var token = audit_token_t()
        value.getValue(&token, size: MemoryLayout<audit_token_t>.size)
        return withUnsafeBytes(of: &token) { Data($0) }
    }

    static func evaluate(token: Data, identity expected: XPCClientIdentity) -> VaultAdmittedIdentity? {
        guard let validated = validatedGuest(token: token, requirement: expected.requirement),
              let information = signingInformation(validated.staticCode),
              let teamID = information[kSecCodeInfoTeamIdentifier as String] as? String,
              let bundleID = information[kSecCodeInfoIdentifier as String] as? String,
              teamID == expected.teamID,
              bundleID == expected.bundleID,
              let values = information[kSecCodeInfoCdHashes as String] as? [Any]
        else { return nil }
        var hashes: [Data] = []
        for value in values {
            guard let hash = value as? Data, hash.count == 20 else { return nil }
            hashes.append(Data(hash))
        }
        return try? VaultAdmittedIdentity(
            teamID: teamID,
            bundleID: bundleID,
            role: expected.role,
            cdHashes: hashes
        )
    }

    static func validatedGuest(token: Data, requirement: String) -> (guest: SecCode, staticCode: SecStaticCode)? {
        var signingRequirement: SecRequirement?
        guard token.count == MemoryLayout<audit_token_t>.size,
              SecRequirementCreateWithString(requirement as CFString, [], &signingRequirement) == errSecSuccess,
              let signingRequirement
        else { return nil }

        var guest: SecCode?
        let attributes = [kSecGuestAttributeAudit: token as CFData] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &guest) == errSecSuccess,
              let guest,
              SecCodeCheckValidity(
                  guest,
                  SecCSFlags(rawValue: kSecCSCheckAllArchitectures),
                  signingRequirement
              ) == errSecSuccess
        else { return nil }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(guest, [], &staticCode) == errSecSuccess,
              let staticCode
        else { return nil }
        return (guest, staticCode)
    }

    static func signingInformation(_ staticCode: SecStaticCode) -> [String: Any]? {
        var rawInformation: CFDictionary?
        guard SecCodeCopySigningInformation(
            staticCode,
            SecCSFlags(rawValue: kSecCSSigningInformation),
            &rawInformation
        ) == errSecSuccess,
            let rawInformation = rawInformation as? [String: Any]
        else { return nil }
        return rawInformation
    }
}
