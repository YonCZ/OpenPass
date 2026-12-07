@preconcurrency import Foundation

public enum VaultWorkspaceLimits {
    public static let pathUTF8Bytes = 4 * 1_024
}

@objc(VaultWorkspaceLaunchAttestation)
public final class VaultWorkspaceLaunchAttestation: NSObject, NSSecureCoding, @unchecked Sendable {
    public static var supportsSecureCoding: Bool { true }
    public let canonicalPath: String
    public let device: UInt64
    public let inode: UInt64

    public init(canonicalPath: String, device: UInt64, inode: UInt64) {
        self.canonicalPath = canonicalPath
        self.device = device
        self.inode = inode
    }

    public required init?(coder: NSCoder) {
        guard let path = VaultKeyRequest.decodeText(coder, key: "canonicalPath"),
              coder.containsValue(forKey: "device"),
              coder.containsValue(forKey: "inode")
        else { return nil }
        canonicalPath = path
        device = UInt64(bitPattern: coder.decodeInt64(forKey: "device"))
        inode = UInt64(bitPattern: coder.decodeInt64(forKey: "inode"))
        super.init()
        guard validationFailure() == nil else { return nil }
    }

    public func encode(with coder: NSCoder) {
        coder.encode(canonicalPath as NSString, forKey: "canonicalPath")
        coder.encode(Int64(bitPattern: device), forKey: "device")
        coder.encode(Int64(bitPattern: inode), forKey: "inode")
    }

    public func validationFailure() -> VaultWireStatus? {
        if canonicalPath.utf8.count > VaultWorkspaceLimits.pathUTF8Bytes { return .limitExceeded }
        guard canonicalPath.hasPrefix("/"), canonicalPath != "/", !canonicalPath.isEmpty,
              device != 0, inode != 0
        else { return .invalidRequest }
        return nil
    }

    public override var description: String { "VaultWorkspaceLaunchAttestation" }
    public override var debugDescription: String { "VaultWorkspaceLaunchAttestation" }
}
