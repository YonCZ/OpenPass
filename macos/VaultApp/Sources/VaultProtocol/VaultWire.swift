@preconcurrency import Foundation

public enum VaultWireLimits {
    public static let identifierUTF8Bytes = 1_024
    public static let secretBytes = 4 * 1_024 * 1_024
    public static let metadataCount = 16_384
    public static let agentServiceUTF8Bytes = 64
    public static let agentMethodUTF8Bytes = 8
    public static let agentPathUTF8Bytes = 8 * 1_024
    public static let agentHeaderCount = 16
    public static let agentHeaderNameUTF8Bytes = 64
    public static let agentHeaderValueUTF8Bytes = 1_024
    public static let agentBodyBytes = 64 * 1_024
    public static let searchProjectUTF8Bytes = 256
    public static let searchQueryUTF8Bytes = 128
    public static let searchResultCount = 32
}

@objc(VaultWireStatus)
public enum VaultWireStatus: Int32, Sendable {
    case ok = 0
    case locked = 1
    case reloadRequired = 2
    case denied = 3
    case grantExpired = 4
    case notFound = 5
    case invalidRequest = 6
    case limitExceeded = 7
    case uiUnavailable = 8
    case unavailable = 9
    case conflict = 10
}

@objc(VaultWireSecretKind)
public enum VaultWireSecretKind: Int32, Sendable {
    case env = 0
    case apiKey = 1
    case login = 2
    case note = 3
}

@objc(VaultKeyRequest)
public final class VaultKeyRequest: NSObject, NSSecureCoding, @unchecked Sendable {
    public static var supportsSecureCoding: Bool { true }
    public let project: String
    public let key: String

    public init(project: String, key: String) {
        self.project = project
        self.key = key
    }

    public required init?(coder: NSCoder) {
        guard let project = Self.decodeText(coder, key: "project"),
              let key = Self.decodeText(coder, key: "key")
        else { return nil }
        self.project = project
        self.key = key
    }

    public func encode(with coder: NSCoder) {
        coder.encode(project as NSString, forKey: "project")
        coder.encode(key as NSString, forKey: "key")
    }

    public func validationFailure() -> VaultWireStatus? {
        Self.validateIdentifiers(project: project, key: key)
    }

    public override var description: String { "VaultKeyRequest" }
    public override var debugDescription: String { "VaultKeyRequest" }

    static func validateIdentifiers(project: String, key: String) -> VaultWireStatus? {
        if project.utf8.count > VaultWireLimits.identifierUTF8Bytes ||
            key.utf8.count > VaultWireLimits.identifierUTF8Bytes {
            return .limitExceeded
        }
        guard !project.isEmpty, !key.isEmpty else { return .invalidRequest }
        return nil
    }

    static func decodeText(_ coder: NSCoder, key: String) -> String? {
        guard let value = coder.decodeObject(of: NSString.self, forKey: key) else { return nil }
        return decodeText(value)
    }

    static func decodeText(_ value: NSString) -> String? {
        guard !(value is NSMutableString) else { return nil }
        return decodeTextValue(value)
    }

    static func decodeTextValue(_ value: NSString) -> String? {
        guard let data = value.data(using: String.Encoding.utf8.rawValue),
              let decoded = String(data: data, encoding: .utf8),
              value.compare(decoded) == .orderedSame
        else { return nil }
        return decoded
    }
}

@objc(VaultSetRequest)
public final class VaultSetRequest: NSObject, NSSecureCoding, @unchecked Sendable {
    public static var supportsSecureCoding: Bool { true }
    public let project: String
    public let key: String
    public let kindRaw: Int32
    public let value: Data

    public var kind: VaultWireSecretKind? {
        VaultWireSecretKind(rawValue: kindRaw)
    }

    public init(project: String, key: String, kind: VaultWireSecretKind, value: Data) {
        self.project = project
        self.key = key
        kindRaw = kind.rawValue
        self.value = value
    }

    init(project: String, key: String, kindRaw: Int32, value: Data) {
        self.project = project
        self.key = key
        self.kindRaw = kindRaw
        self.value = value
    }

    public required init?(coder: NSCoder) {
        guard let project = VaultKeyRequest.decodeText(coder, key: "project"),
              let key = VaultKeyRequest.decodeText(coder, key: "key"),
              coder.containsValue(forKey: "kind"),
              let rawValue = coder.decodeObject(of: NSData.self, forKey: "value"),
              rawValue.length <= VaultWireLimits.secretBytes
        else { return nil }
        self.project = project
        self.key = key
        kindRaw = coder.decodeInt32(forKey: "kind")
        value = Data(bytes: rawValue.bytes, count: rawValue.length)
    }

    public func encode(with coder: NSCoder) {
        coder.encode(project as NSString, forKey: "project")
        coder.encode(key as NSString, forKey: "key")
        coder.encode(kindRaw, forKey: "kind")
        coder.encode(value as NSData, forKey: "value")
    }

    public func validationFailure() -> VaultWireStatus? {
        if let failure = VaultKeyRequest.validateIdentifiers(project: project, key: key) { return failure }
        guard kind != nil else { return .invalidRequest }
        if value.count > VaultWireLimits.secretBytes { return .limitExceeded }
        guard String(data: value, encoding: .utf8) != nil else { return .invalidRequest }
        return nil
    }

    public override var description: String { "VaultSetRequest" }
    public override var debugDescription: String { "VaultSetRequest" }
}

@objc(VaultMutation)
public final class VaultMutation: NSObject, NSSecureCoding, @unchecked Sendable {
    public static var supportsSecureCoding: Bool { true }
    public let id: UUID
    public let revision: UInt64

    public init(id: UUID, revision: UInt64) {
        self.id = id
        self.revision = revision
    }

    public required init?(coder: NSCoder) {
        guard let value = coder.decodeObject(of: NSUUID.self, forKey: "id"),
              coder.containsValue(forKey: "revision")
        else { return nil }
        id = value as UUID
        revision = UInt64(bitPattern: coder.decodeInt64(forKey: "revision"))
    }

    public func encode(with coder: NSCoder) {
        coder.encode(id as NSUUID, forKey: "id")
        coder.encode(Int64(bitPattern: revision), forKey: "revision")
    }
}

@objc(VaultMetadata)
public final class VaultMetadata: NSObject, NSSecureCoding, @unchecked Sendable {
    public static var supportsSecureCoding: Bool { true }
    public let id: UUID
    public let project: String
    public let key: String
    public let kindRaw: Int32
    public let url: String?
    public let username: String?
    public let modified: UInt64
    public let revision: UInt64

    public var kind: VaultWireSecretKind? {
        VaultWireSecretKind(rawValue: kindRaw)
    }

    public init(
        id: UUID,
        project: String,
        key: String,
        kind: VaultWireSecretKind,
        url: String?,
        username: String?,
        modified: UInt64,
        revision: UInt64
    ) {
        self.id = id
        self.project = project
        self.key = key
        kindRaw = kind.rawValue
        self.url = url
        self.username = username
        self.modified = modified
        self.revision = revision
    }

    init(
        id: UUID,
        project: String,
        key: String,
        kindRaw: Int32,
        url: String?,
        username: String?,
        modified: UInt64,
        revision: UInt64
    ) {
        self.id = id
        self.project = project
        self.key = key
        self.kindRaw = kindRaw
        self.url = url
        self.username = username
        self.modified = modified
        self.revision = revision
    }

    public required init?(coder: NSCoder) {
        guard let rawID = coder.decodeObject(of: NSUUID.self, forKey: "id"),
              let project = VaultKeyRequest.decodeText(coder, key: "project"),
              let key = VaultKeyRequest.decodeText(coder, key: "key"),
              coder.containsValue(forKey: "kind"),
              coder.containsValue(forKey: "modified"),
              coder.containsValue(forKey: "revision")
        else { return nil }
        id = rawID as UUID
        self.project = project
        self.key = key
        kindRaw = coder.decodeInt32(forKey: "kind")
        url = VaultKeyRequest.decodeOptionalText(coder, key: "url")
        username = VaultKeyRequest.decodeOptionalText(coder, key: "username")
        if coder.containsValue(forKey: "url"), url == nil { return nil }
        if coder.containsValue(forKey: "username"), username == nil { return nil }
        modified = UInt64(bitPattern: coder.decodeInt64(forKey: "modified"))
        revision = UInt64(bitPattern: coder.decodeInt64(forKey: "revision"))
    }

    public func encode(with coder: NSCoder) {
        coder.encode(id as NSUUID, forKey: "id")
        coder.encode(project as NSString, forKey: "project")
        coder.encode(key as NSString, forKey: "key")
        coder.encode(kindRaw, forKey: "kind")
        if let url { coder.encode(url as NSString, forKey: "url") }
        if let username { coder.encode(username as NSString, forKey: "username") }
        coder.encode(Int64(bitPattern: modified), forKey: "modified")
        coder.encode(Int64(bitPattern: revision), forKey: "revision")
    }

    public func validationFailure() -> VaultWireStatus? {
        guard kind != nil else { return .invalidRequest }
        for value in [project, key, url, username].compactMap({ $0 }) {
            if value.utf8.count > VaultWireLimits.identifierUTF8Bytes { return .limitExceeded }
        }
        return nil
    }

    public override var description: String { "VaultMetadata" }
    public override var debugDescription: String { "VaultMetadata" }
}

@objc(VaultReply)
public final class VaultReply: NSObject, NSSecureCoding, @unchecked Sendable {
    public static var supportsSecureCoding: Bool { true }
    public let statusRaw: Int32
    public let mutation: VaultMutation?
    public let metadata: [VaultMetadata]

    public var status: VaultWireStatus? {
        VaultWireStatus(rawValue: statusRaw)
    }

    public init(
        status: VaultWireStatus,
        mutation: VaultMutation? = nil,
        metadata: [VaultMetadata] = []
    ) {
        statusRaw = status.rawValue
        self.mutation = mutation
        self.metadata = metadata
        substitutedMetadata = nil
    }

    init(
        statusRaw: Int32,
        mutation: VaultMutation?,
        metadataObjects: NSArray
    ) {
        self.statusRaw = statusRaw
        self.mutation = mutation
        metadata = metadataObjects.compactMap { $0 as? VaultMetadata }
        substitutedMetadata = metadataObjects
    }

    private let substitutedMetadata: NSArray?

    public required init?(coder: NSCoder) {
        guard coder.containsValue(forKey: "status") else { return nil }
        statusRaw = coder.decodeInt32(forKey: "status")
        mutation = coder.decodeObject(of: VaultMutation.self, forKey: "mutation")
        if coder.containsValue(forKey: "mutation"), mutation == nil { return nil }
        guard let rawMetadata = coder.decodeObject(
            of: [NSArray.self, VaultMetadata.self],
            forKey: "metadata"
        ) as? NSArray else { return nil }
        guard !(rawMetadata is NSMutableArray), rawMetadata.count <= VaultWireLimits.metadataCount else {
            return nil
        }
        var decoded: [VaultMetadata] = []
        for case let item as VaultMetadata in rawMetadata {
            decoded.append(item)
        }
        guard decoded.count == rawMetadata.count else { return nil }
        metadata = decoded
        substitutedMetadata = rawMetadata
    }

    public func encode(with coder: NSCoder) {
        coder.encode(statusRaw, forKey: "status")
        if let mutation { coder.encode(mutation, forKey: "mutation") }
        coder.encode(metadata as NSArray, forKey: "metadata")
    }

    public func validationFailure() -> VaultWireStatus? {
        guard status != nil, substitutedMetadata == nil || !(substitutedMetadata is NSMutableArray) else {
            return .invalidRequest
        }
        if metadata.count > VaultWireLimits.metadataCount { return .limitExceeded }
        for item in metadata {
            if let failure = item.validationFailure() { return failure }
        }
        if status == .ok {
            if mutation != nil, !metadata.isEmpty { return .invalidRequest }
        } else if mutation != nil || !metadata.isEmpty {
            return .invalidRequest
        }
        for item in metadata where type(of: item) !== VaultMetadata.self {
            return .invalidRequest
        }
        return nil
    }

    public override var description: String { "VaultReply" }
    public override var debugDescription: String { "VaultReply" }
}

extension VaultKeyRequest {
    static func decodeOptionalText(_ coder: NSCoder, key: String) -> String? {
        guard coder.containsValue(forKey: key) else { return nil }
        return decodeText(coder, key: key)
    }
}

@objc(VaultAgentRequest)
public final class VaultAgentRequest: NSObject, NSSecureCoding, @unchecked Sendable {
    public static var supportsSecureCoding: Bool { true }
    public let service: String
    public let method: String
    public let path: String
    public let headers: [String: String]
    public let body: Data?

    public init(
        service: String,
        method: String,
        path: String,
        headers: [String: String] = [:],
        body: Data? = nil
    ) {
        self.service = service
        self.method = method
        self.path = path
        self.headers = headers
        self.body = body
    }

    public required init?(coder: NSCoder) {
        guard let rawService = coder.decodeObject(of: NSString.self, forKey: "service"),
              let rawMethod = coder.decodeObject(of: NSString.self, forKey: "method"),
              let rawPath = coder.decodeObject(of: NSString.self, forKey: "path"),
              let service = VaultKeyRequest.decodeTextValue(rawService),
              let method = VaultKeyRequest.decodeTextValue(rawMethod),
              let path = VaultKeyRequest.decodeTextValue(rawPath),
              service.utf8.count <= VaultWireLimits.agentServiceUTF8Bytes,
              method.utf8.count <= VaultWireLimits.agentMethodUTF8Bytes,
              path.utf8.count <= VaultWireLimits.agentPathUTF8Bytes,
              let rawHeaders = coder.decodeObject(
                  of: [NSDictionary.self, NSString.self],
                  forKey: "headers"
              ) as? NSDictionary,
              !(rawHeaders is NSMutableDictionary),
              rawHeaders.count <= VaultWireLimits.agentHeaderCount
        else { return nil }
        var headers: [String: String] = [:]
        for (rawName, rawValue) in rawHeaders {
            guard let rawName = rawName as? NSString,
                  let rawValue = rawValue as? NSString,
                  rawName.lengthOfBytes(using: String.Encoding.utf8.rawValue) <= VaultWireLimits.agentHeaderNameUTF8Bytes,
                  rawValue.lengthOfBytes(using: String.Encoding.utf8.rawValue) <= VaultWireLimits.agentHeaderValueUTF8Bytes,
                  let name = VaultKeyRequest.decodeTextValue(rawName),
                  let value = VaultKeyRequest.decodeTextValue(rawValue),
                  !name.isEmpty
            else { return nil }
            headers[name] = value
        }
        self.service = service
        self.method = method
        self.path = path
        self.headers = headers
        if let rawBody = coder.decodeObject(of: NSData.self, forKey: "body") {
            guard rawBody.length <= VaultWireLimits.agentBodyBytes else { return nil }
            body = Data(bytes: rawBody.bytes, count: rawBody.length)
        } else {
            if coder.containsValue(forKey: "body") { return nil }
            body = nil
        }
    }

    public func encode(with coder: NSCoder) {
        coder.encode(service as NSString, forKey: "service")
        coder.encode(method as NSString, forKey: "method")
        coder.encode(path as NSString, forKey: "path")
        coder.encode(headers as NSDictionary, forKey: "headers")
        if let body { coder.encode(body as NSData, forKey: "body") }
    }

    public func validationFailure() -> VaultWireStatus? {
        if service.utf8.count > VaultWireLimits.agentServiceUTF8Bytes ||
            method.utf8.count > VaultWireLimits.agentMethodUTF8Bytes ||
            path.utf8.count > VaultWireLimits.agentPathUTF8Bytes ||
            headers.count > VaultWireLimits.agentHeaderCount ||
            (body?.count ?? 0) > VaultWireLimits.agentBodyBytes {
            return .limitExceeded
        }
        guard !service.isEmpty, !method.isEmpty, !path.isEmpty else { return .invalidRequest }
        for (name, value) in headers {
            if name.utf8.count > VaultWireLimits.agentHeaderNameUTF8Bytes ||
                value.utf8.count > VaultWireLimits.agentHeaderValueUTF8Bytes {
                return .limitExceeded
            }
            guard !name.isEmpty else { return .invalidRequest }
        }
        if let body, String(data: body, encoding: .utf8) == nil { return .invalidRequest }
        return nil
    }

    public override var description: String { "VaultAgentRequest" }
    public override var debugDescription: String { "VaultAgentRequest" }
}

@objc(VaultAgentGrantReply)
public final class VaultAgentGrantReply: NSObject, NSSecureCoding, @unchecked Sendable {
    public static var supportsSecureCoding: Bool { true }
    public let statusRaw: Int32
    public let approvalID: UUID?

    public var status: VaultWireStatus? {
        VaultWireStatus(rawValue: statusRaw)
    }

    public init(status: VaultWireStatus, approvalID: UUID? = nil) {
        statusRaw = status.rawValue
        self.approvalID = approvalID
    }

    public required init?(coder: NSCoder) {
        guard coder.containsValue(forKey: "status") else { return nil }
        statusRaw = coder.decodeInt32(forKey: "status")
        if let rawID = coder.decodeObject(of: NSUUID.self, forKey: "approvalID") {
            approvalID = rawID as UUID
        } else {
            if coder.containsValue(forKey: "approvalID") { return nil }
            approvalID = nil
        }
        super.init()
        guard validationFailure() == nil else { return nil }
    }

    public func encode(with coder: NSCoder) {
        coder.encode(statusRaw, forKey: "status")
        if let approvalID { coder.encode(approvalID as NSUUID, forKey: "approvalID") }
    }

    public func validationFailure() -> VaultWireStatus? {
        guard let status else { return .invalidRequest }
        if status == .ok && approvalID == nil || status != .ok && approvalID != nil {
            return .invalidRequest
        }
        return nil
    }

    public override var description: String { "VaultAgentGrantReply" }
    public override var debugDescription: String { "VaultAgentGrantReply" }
}

@objc(VaultMissingSecret)
public final class VaultMissingSecret: NSObject, NSSecureCoding, @unchecked Sendable {
    public static var supportsSecureCoding: Bool { true }
    public let project: String
    public let recordName: String
    public let kindRaw: Int32
    public let missing = true

    public var kind: VaultWireSecretKind? {
        VaultWireSecretKind(rawValue: kindRaw)
    }

    public var nextActions: [String] { ["saveAndUse", "useOnce"] }

    public init(project: String, recordName: String, kind: VaultWireSecretKind) {
        self.project = project
        self.recordName = recordName
        kindRaw = kind.rawValue
    }

    public required init?(coder: NSCoder) {
        guard let project = VaultKeyRequest.decodeText(coder, key: "project"),
              let recordName = VaultKeyRequest.decodeText(coder, key: "recordName"),
              coder.containsValue(forKey: "kind"),
              coder.containsValue(forKey: "missing"),
              let rawActions = coder.decodeObject(
                  of: [NSArray.self, NSString.self],
                  forKey: "nextActions"
              ) as? NSArray,
              !(rawActions is NSMutableArray),
              let actions = rawActions as? [String]
        else { return nil }
        self.project = project
        self.recordName = recordName
        kindRaw = coder.decodeInt32(forKey: "kind")
        guard coder.decodeBool(forKey: "missing"), actions == ["saveAndUse", "useOnce"] else {
            return nil
        }
    }

    public func encode(with coder: NSCoder) {
        coder.encode(project as NSString, forKey: "project")
        coder.encode(recordName as NSString, forKey: "recordName")
        coder.encode(kindRaw, forKey: "kind")
        coder.encode(missing, forKey: "missing")
        coder.encode(nextActions as NSArray, forKey: "nextActions")
    }

    public func validationFailure() -> VaultWireStatus? {
        if VaultKeyRequest.validateIdentifiers(project: project, key: recordName) != nil {
            return .invalidRequest
        }
        return kind == nil ? .invalidRequest : nil
    }

    public override var description: String { "VaultMissingSecret" }
    public override var debugDescription: String { "VaultMissingSecret" }
}

@objc(VaultAgentReply)
public final class VaultAgentReply: NSObject, NSSecureCoding, @unchecked Sendable {
    public static var supportsSecureCoding: Bool { true }
    public let statusRaw: Int32
    public let httpStatus: UInt16
    public let body: String
    public let missingSecret: VaultMissingSecret?

    public var status: VaultWireStatus? {
        VaultWireStatus(rawValue: statusRaw)
    }

    public init(
        status: VaultWireStatus,
        httpStatus: UInt16 = 0,
        body: String = "",
        missingSecret: VaultMissingSecret? = nil
    ) {
        statusRaw = status.rawValue
        self.httpStatus = httpStatus
        self.body = body
        self.missingSecret = missingSecret
    }

    public required init?(coder: NSCoder) {
        guard coder.containsValue(forKey: "status"),
              coder.containsValue(forKey: "httpStatus")
        else { return nil }
        statusRaw = coder.decodeInt32(forKey: "status")
        let status = coder.decodeInt32(forKey: "httpStatus")
        guard status >= 0, status <= Int32(UInt16.max),
              let rawBody = coder.decodeObject(of: NSString.self, forKey: "body"),
              rawBody.lengthOfBytes(using: String.Encoding.utf8.rawValue) <= VaultWireLimits.agentBodyBytes,
              let body = VaultKeyRequest.decodeTextValue(rawBody)
        else { return nil }
        httpStatus = UInt16(status)
        self.body = body
        missingSecret = coder.decodeObject(of: VaultMissingSecret.self, forKey: "missingSecret")
        if coder.containsValue(forKey: "missingSecret"), missingSecret == nil { return nil }
    }

    public func encode(with coder: NSCoder) {
        coder.encode(statusRaw, forKey: "status")
        coder.encode(Int32(httpStatus), forKey: "httpStatus")
        coder.encode(body as NSString, forKey: "body")
        if let missingSecret { coder.encode(missingSecret, forKey: "missingSecret") }
    }

    public func validationFailure() -> VaultWireStatus? {
        guard let status else { return .invalidRequest }
        if body.utf8.count > VaultWireLimits.agentBodyBytes { return .limitExceeded }
        if let failure = missingSecret?.validationFailure() { return failure }
        if status == .ok {
            guard missingSecret == nil else { return .invalidRequest }
            return (100...599).contains(httpStatus) ? nil : .invalidRequest
        }
        if status == .notFound {
            return httpStatus == 0 && body.isEmpty && missingSecret != nil ? nil : .invalidRequest
        }
        return httpStatus == 0 && body.isEmpty && missingSecret == nil ? nil : .invalidRequest
    }

    public override var description: String { "VaultAgentReply" }
    public override var debugDescription: String { "VaultAgentReply" }
}

public enum VaultConnectionRole: String, Sendable {
    case cli
    case mcp

    public var machServiceName: String {
        "com.openpass.broker.\(rawValue)"
    }
}

@objc(VaultCLIServiceProtocol)
public protocol VaultCLIServiceProtocol {
    func status(reply: @escaping (VaultReply) -> Void)
    func lock(reply: @escaping (VaultReply) -> Void)
    func requestGrant(_ request: VaultKeyRequest, reply: @escaping (VaultReply) -> Void)
    func set(_ request: VaultSetRequest, reply: @escaping (VaultReply) -> Void)
    func remove(_ request: VaultKeyRequest, reply: @escaping (VaultReply) -> Void)
}

@objc(VaultMCPServiceProtocol)
public protocol VaultMCPServiceProtocol {
    func status(reply: @escaping (VaultReply) -> Void)
    func lock(reply: @escaping (VaultReply) -> Void)
    func bootstrapWorkspace(
        _ attestation: VaultWorkspaceLaunchAttestation,
        reply: @escaping (VaultReply) -> Void
    )
    func search(_ request: VaultSearchRequest, reply: @escaping (VaultSearchReply) -> Void)
    func requestMetadataGrant(_ project: String, reply: @escaping (VaultReply) -> Void)
    func requestAgentGrant(_ request: VaultAgentRequest, reply: @escaping (VaultAgentGrantReply) -> Void)
    func agent(
        _ request: VaultAgentRequest,
        approvalID: NSUUID?,
        reply: @escaping (VaultAgentReply) -> Void
    )
}

private func wireClasses(_ classes: [AnyClass]) -> Set<AnyHashable> {
    NSSet(array: classes) as! Set<AnyHashable>
}

private func vaultReplyClasses() -> Set<AnyHashable> {
    wireClasses([
        VaultReply.self, VaultMutation.self, VaultMetadata.self, NSArray.self,
        NSData.self, NSString.self, NSUUID.self
    ])
}

public enum VaultWireInterface {
    public static func make(role: VaultConnectionRole = .cli) -> NSXPCInterface {
        switch role {
        case .cli: makeCLI()
        case .mcp: makeMCP()
        }
    }

    private static func makeCLI() -> NSXPCInterface {
        let interface = NSXPCInterface(with: VaultCLIServiceProtocol.self)
        for selector in [
            #selector(VaultCLIServiceProtocol.status(reply:)),
            #selector(VaultCLIServiceProtocol.lock(reply:)),
            #selector(VaultCLIServiceProtocol.requestGrant(_:reply:)),
            #selector(VaultCLIServiceProtocol.set(_:reply:)),
            #selector(VaultCLIServiceProtocol.remove(_:reply:))
        ] {
            interface.setClasses(vaultReplyClasses(), for: selector, argumentIndex: 0, ofReply: true)
        }
        interface.setClasses(
            wireClasses([VaultSetRequest.self, NSString.self, NSData.self]),
            for: #selector(VaultCLIServiceProtocol.set(_:reply:)),
            argumentIndex: 0,
            ofReply: false
        )
        for selector in [
            #selector(VaultCLIServiceProtocol.requestGrant(_:reply:)),
            #selector(VaultCLIServiceProtocol.remove(_:reply:))
        ] {
            interface.setClasses(
                wireClasses([VaultKeyRequest.self, NSString.self]),
                for: selector,
                argumentIndex: 0,
                ofReply: false
            )
        }
        return interface
    }

    private static func makeMCP() -> NSXPCInterface {
        let interface = NSXPCInterface(with: VaultMCPServiceProtocol.self)
        for selector in [
            #selector(VaultMCPServiceProtocol.status(reply:)),
            #selector(VaultMCPServiceProtocol.lock(reply:)),
            #selector(VaultMCPServiceProtocol.bootstrapWorkspace(_:reply:))
        ] {
            interface.setClasses(vaultReplyClasses(), for: selector, argumentIndex: 0, ofReply: true)
        }
        interface.setClasses(
            wireClasses([VaultWorkspaceLaunchAttestation.self, NSString.self]),
            for: #selector(VaultMCPServiceProtocol.bootstrapWorkspace(_:reply:)),
            argumentIndex: 0,
            ofReply: false
        )
        interface.setClasses(
            wireClasses([VaultSearchRequest.self, NSString.self]),
            for: #selector(VaultMCPServiceProtocol.search(_:reply:)),
            argumentIndex: 0,
            ofReply: false
        )
        interface.setClasses(
            wireClasses([
                VaultSearchReply.self, VaultSearchRecord.self, NSArray.self, NSString.self
            ]),
            for: #selector(VaultMCPServiceProtocol.search(_:reply:)),
            argumentIndex: 0,
            ofReply: true
        )
        interface.setClasses(
            wireClasses([NSString.self]),
            for: #selector(VaultMCPServiceProtocol.requestMetadataGrant(_:reply:)),
            argumentIndex: 0,
            ofReply: false
        )
        interface.setClasses(
            vaultReplyClasses(),
            for: #selector(VaultMCPServiceProtocol.requestMetadataGrant(_:reply:)),
            argumentIndex: 0,
            ofReply: true
        )
        for selector in [
            #selector(VaultMCPServiceProtocol.requestAgentGrant(_:reply:)),
            #selector(VaultMCPServiceProtocol.agent(_:approvalID:reply:))
        ] {
            interface.setClasses(
                wireClasses([VaultAgentRequest.self, NSDictionary.self, NSString.self, NSData.self]),
                for: selector,
                argumentIndex: 0,
                ofReply: false
            )
        }
        interface.setClasses(
            wireClasses([VaultAgentGrantReply.self, NSUUID.self, NSString.self]),
            for: #selector(VaultMCPServiceProtocol.requestAgentGrant(_:reply:)),
            argumentIndex: 0,
            ofReply: true
        )
        interface.setClasses(
            wireClasses([NSUUID.self]),
            for: #selector(VaultMCPServiceProtocol.agent(_:approvalID:reply:)),
            argumentIndex: 1,
            ofReply: false
        )
        interface.setClasses(
            wireClasses([
                VaultAgentReply.self, VaultMissingSecret.self, NSArray.self, NSString.self
            ]),
            for: #selector(VaultMCPServiceProtocol.agent(_:approvalID:reply:)),
            argumentIndex: 0,
            ofReply: true
        )
        return interface
    }

}
