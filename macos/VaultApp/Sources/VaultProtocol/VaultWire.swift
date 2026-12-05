@preconcurrency import Foundation

public enum VaultWireLimits {
    public static let identifierUTF8Bytes = 1_024
    public static let secretBytes = 4 * 1_024 * 1_024
    public static let metadataCount = 16_384
    public static let agentServiceUTF8Bytes = 64
    public static let agentOperationUTF8Bytes = 128
    public static let agentArgumentCount = 32
    public static let agentArgumentNameUTF8Bytes = 64
    public static let agentArgumentValueUTF8Bytes = 1_024
    public static let agentBodyBytes = 64 * 1_024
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

@objc(VaultProjectRequest)
public final class VaultProjectRequest: NSObject, NSSecureCoding, @unchecked Sendable {
    public static var supportsSecureCoding: Bool { true }
    public let project: String

    public init(project: String) {
        self.project = project
    }

    public required init?(coder: NSCoder) {
        guard let project = VaultKeyRequest.decodeText(coder, key: "project") else { return nil }
        self.project = project
    }

    public func encode(with coder: NSCoder) {
        coder.encode(project as NSString, forKey: "project")
    }

    public func validationFailure() -> VaultWireStatus? {
        if project.utf8.count > VaultWireLimits.identifierUTF8Bytes { return .limitExceeded }
        return project.isEmpty ? .invalidRequest : nil
    }

    public override var description: String { "VaultProjectRequest" }
    public override var debugDescription: String { "VaultProjectRequest" }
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
              let rawValue = coder.decodeObject(of: NSData.self, forKey: "value")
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
        guard let value = coder.decodeObject(of: NSUUID.self, forKey: "id") else { return nil }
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
              let key = VaultKeyRequest.decodeText(coder, key: "key")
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
    public let secret: Data?

    public var status: VaultWireStatus? {
        VaultWireStatus(rawValue: statusRaw)
    }

    public init(
        status: VaultWireStatus,
        mutation: VaultMutation? = nil,
        metadata: [VaultMetadata] = [],
        secret: Data? = nil
    ) {
        statusRaw = status.rawValue
        self.mutation = mutation
        self.metadata = metadata
        self.secret = secret
        substitutedMetadata = nil
    }

    init(
        statusRaw: Int32,
        mutation: VaultMutation?,
        metadataObjects: NSArray,
        secret: Data?
    ) {
        self.statusRaw = statusRaw
        self.mutation = mutation
        metadata = metadataObjects.compactMap { $0 as? VaultMetadata }
        self.secret = secret
        substitutedMetadata = metadataObjects
    }

    private let substitutedMetadata: NSArray?

    public required init?(coder: NSCoder) {
        statusRaw = coder.decodeInt32(forKey: "status")
        mutation = coder.decodeObject(of: VaultMutation.self, forKey: "mutation")
        if coder.containsValue(forKey: "mutation"), mutation == nil { return nil }
        guard let rawMetadata = coder.decodeObject(
            of: [NSArray.self, VaultMetadata.self],
            forKey: "metadata"
        ) as? NSArray else { return nil }
        guard !(rawMetadata is NSMutableArray) else { return nil }
        var decoded: [VaultMetadata] = []
        for case let item as VaultMetadata in rawMetadata {
            decoded.append(item)
        }
        guard decoded.count == rawMetadata.count else { return nil }
        metadata = decoded
        substitutedMetadata = rawMetadata
        if let rawSecret = coder.decodeObject(of: NSData.self, forKey: "secret") {
            secret = Data(bytes: rawSecret.bytes, count: rawSecret.length)
        } else {
            if coder.containsValue(forKey: "secret") { return nil }
            secret = nil
        }
    }

    public func encode(with coder: NSCoder) {
        coder.encode(statusRaw, forKey: "status")
        if let mutation { coder.encode(mutation, forKey: "mutation") }
        coder.encode(metadata as NSArray, forKey: "metadata")
        if let secret { coder.encode(secret as NSData, forKey: "secret") }
    }

    public func validationFailure() -> VaultWireStatus? {
        guard status != nil, substitutedMetadata == nil || !(substitutedMetadata is NSMutableArray) else {
            return .invalidRequest
        }
        if metadata.count > VaultWireLimits.metadataCount || (secret?.count ?? 0) > VaultWireLimits.secretBytes {
            return .limitExceeded
        }
        for item in metadata {
            if let failure = item.validationFailure() { return failure }
        }
        if let secret, String(data: secret, encoding: .utf8) == nil { return .invalidRequest }
        if status == .ok {
            if mutation != nil, !metadata.isEmpty || secret != nil { return .invalidRequest }
            if secret != nil, mutation != nil || !metadata.isEmpty { return .invalidRequest }
        } else if mutation != nil || !metadata.isEmpty || secret != nil {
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
    public let operation: String
    public let arguments: [String: String]
    public let body: Data?

    public init(
        service: String,
        operation: String,
        arguments: [String: String] = [:],
        body: Data? = nil
    ) {
        self.service = service
        self.operation = operation
        self.arguments = arguments
        self.body = body
    }

    public required init?(coder: NSCoder) {
        guard let service = VaultKeyRequest.decodeText(coder, key: "service"),
              let operation = VaultKeyRequest.decodeText(coder, key: "operation"),
              let rawArguments = coder.decodeObject(
                  of: [NSDictionary.self, NSString.self],
                  forKey: "arguments"
              ) as? NSDictionary,
              !(rawArguments is NSMutableDictionary)
        else { return nil }
        var arguments: [String: String] = [:]
        for (rawName, rawValue) in rawArguments {
            guard let rawName = rawName as? NSString,
                  let rawValue = rawValue as? NSString,
                  let name = VaultKeyRequest.decodeTextValue(rawName),
                  let value = VaultKeyRequest.decodeTextValue(rawValue)
            else { return nil }
            arguments[name] = value
        }
        self.service = service
        self.operation = operation
        self.arguments = arguments
        if let rawBody = coder.decodeObject(of: NSData.self, forKey: "body") {
            body = Data(bytes: rawBody.bytes, count: rawBody.length)
        } else {
            if coder.containsValue(forKey: "body") { return nil }
            body = nil
        }
    }

    public func encode(with coder: NSCoder) {
        coder.encode(service as NSString, forKey: "service")
        coder.encode(operation as NSString, forKey: "operation")
        coder.encode(arguments as NSDictionary, forKey: "arguments")
        if let body { coder.encode(body as NSData, forKey: "body") }
    }

    public func validationFailure() -> VaultWireStatus? {
        if service.utf8.count > VaultWireLimits.agentServiceUTF8Bytes ||
            operation.utf8.count > VaultWireLimits.agentOperationUTF8Bytes ||
            arguments.count > VaultWireLimits.agentArgumentCount ||
            (body?.count ?? 0) > VaultWireLimits.agentBodyBytes {
            return .limitExceeded
        }
        guard !service.isEmpty, !operation.isEmpty else { return .invalidRequest }
        for (name, value) in arguments {
            if name.utf8.count > VaultWireLimits.agentArgumentNameUTF8Bytes ||
                value.utf8.count > VaultWireLimits.agentArgumentValueUTF8Bytes {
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

@objc(VaultAgentReply)
public final class VaultAgentReply: NSObject, NSSecureCoding, @unchecked Sendable {
    public static var supportsSecureCoding: Bool { true }
    public let statusRaw: Int32
    public let httpStatus: UInt16
    public let body: String

    public var status: VaultWireStatus? {
        VaultWireStatus(rawValue: statusRaw)
    }

    public init(status: VaultWireStatus, httpStatus: UInt16 = 0, body: String = "") {
        statusRaw = status.rawValue
        self.httpStatus = httpStatus
        self.body = body
    }

    public required init?(coder: NSCoder) {
        statusRaw = coder.decodeInt32(forKey: "status")
        let status = coder.decodeInt32(forKey: "httpStatus")
        guard status >= 0, status <= Int32(UInt16.max),
              let rawBody = coder.decodeObject(of: NSString.self, forKey: "body"),
              let body = VaultKeyRequest.decodeTextValue(rawBody)
        else { return nil }
        httpStatus = UInt16(status)
        self.body = body
    }

    public func encode(with coder: NSCoder) {
        coder.encode(statusRaw, forKey: "status")
        coder.encode(Int32(httpStatus), forKey: "httpStatus")
        coder.encode(body as NSString, forKey: "body")
    }

    public func validationFailure() -> VaultWireStatus? {
        guard let status else { return .invalidRequest }
        if body.utf8.count > VaultWireLimits.agentBodyBytes { return .limitExceeded }
        if status == .ok {
            return (100...599).contains(httpStatus) ? nil : .invalidRequest
        }
        return httpStatus == 0 && body.isEmpty ? nil : .invalidRequest
    }

    public override var description: String { "VaultAgentReply" }
    public override var debugDescription: String { "VaultAgentReply" }
}

@objc(VaultServiceProtocol)
public protocol VaultServiceProtocol {
    func status(reply: @escaping (VaultReply) -> Void)
    func lock(reply: @escaping (VaultReply) -> Void)
    func set(_ request: VaultSetRequest, reply: @escaping (VaultReply) -> Void)
    func get(_ request: VaultKeyRequest, reply: @escaping (VaultReply) -> Void)
    func list(_ request: VaultProjectRequest, reply: @escaping (VaultReply) -> Void)
    func remove(_ request: VaultKeyRequest, reply: @escaping (VaultReply) -> Void)
    func agent(_ request: VaultAgentRequest, reply: @escaping (VaultAgentReply) -> Void)
}

private func wireClasses(_ classes: [AnyClass]) -> Set<AnyHashable> {
    NSSet(array: classes) as! Set<AnyHashable>
}

public enum VaultWireInterface {
    public static func make() -> NSXPCInterface {
        let interface = NSXPCInterface(with: VaultServiceProtocol.self)
        for selector in [
            #selector(VaultServiceProtocol.set(_:reply:)),
            #selector(VaultServiceProtocol.get(_:reply:)),
            #selector(VaultServiceProtocol.list(_:reply:)),
            #selector(VaultServiceProtocol.remove(_:reply:))
        ] {
            interface.setClasses(
                wireClasses([VaultReply.self, VaultMutation.self, VaultMetadata.self, NSArray.self, NSData.self, NSString.self, NSUUID.self]),
                for: selector,
                argumentIndex: 0,
                ofReply: true
            )
        }
        for selector in [#selector(VaultServiceProtocol.status(reply:)), #selector(VaultServiceProtocol.lock(reply:))] {
            interface.setClasses(
                wireClasses([VaultReply.self, VaultMutation.self, VaultMetadata.self, NSArray.self, NSData.self, NSString.self, NSUUID.self]),
                for: selector,
                argumentIndex: 0,
                ofReply: true
            )
        }
        interface.setClasses(
            wireClasses([VaultSetRequest.self, NSString.self, NSData.self]),
            for: #selector(VaultServiceProtocol.set(_:reply:)),
            argumentIndex: 0,
            ofReply: false
        )
        for selector in [
            #selector(VaultServiceProtocol.get(_:reply:)),
            #selector(VaultServiceProtocol.remove(_:reply:))
        ] {
            interface.setClasses(
                wireClasses([VaultKeyRequest.self, NSString.self]),
                for: selector,
                argumentIndex: 0,
                ofReply: false
            )
        }
        interface.setClasses(
            wireClasses([VaultProjectRequest.self, NSString.self]),
            for: #selector(VaultServiceProtocol.list(_:reply:)),
            argumentIndex: 0,
            ofReply: false
        )
        interface.setClasses(
            wireClasses([VaultAgentRequest.self, NSDictionary.self, NSString.self, NSData.self]),
            for: #selector(VaultServiceProtocol.agent(_:reply:)),
            argumentIndex: 0,
            ofReply: false
        )
        interface.setClasses(
            wireClasses([VaultAgentReply.self, NSString.self]),
            for: #selector(VaultServiceProtocol.agent(_:reply:)),
            argumentIndex: 0,
            ofReply: true
        )
        return interface
    }
}
