import Foundation
import Security

protocol PeerValidating {
    func validate(_ connection: any XPCConnectionManaging, requirement: String) -> Bool
}

struct SecurityPeerValidator: PeerValidating {
    let auditTokenProvider: (any XPCConnectionManaging) -> Data?
    let evaluator: (Data, String) -> Bool

    init(
        auditTokenProvider: @escaping (any XPCConnectionManaging) -> Data? = SecurityPeerValidator.auditToken(for:),
        evaluator: @escaping (Data, String) -> Bool = SecurityPeerValidator.evaluate(token:requirement:)
    ) {
        self.auditTokenProvider = auditTokenProvider
        self.evaluator = evaluator
    }

    func validate(_ connection: any XPCConnectionManaging, requirement: String) -> Bool {
        guard let token = auditTokenProvider(connection),
              token.count == MemoryLayout<audit_token_t>.size
        else { return false }
        return evaluator(token, requirement)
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

    static func evaluate(token: Data, requirement: String) -> Bool {
        var signingRequirement: SecRequirement?
        guard SecRequirementCreateWithString(requirement as CFString, [], &signingRequirement) == errSecSuccess,
              let signingRequirement
        else { return false }

        var guest: SecCode?
        let attributes = [kSecGuestAttributeAudit: token as CFData] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &guest) == errSecSuccess,
              let guest
        else { return false }

        return SecCodeCheckValidity(
            guest,
            SecCSFlags(rawValue: kSecCSCheckAllArchitectures),
            signingRequirement
        ) == errSecSuccess
    }
}
