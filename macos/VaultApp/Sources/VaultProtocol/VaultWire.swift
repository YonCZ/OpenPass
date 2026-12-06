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
    public static let browserOriginUTF8Bytes = 2_048
    public static let browserCandidateCount = 64
    public static let browserMetadataUTF8Bytes = 1_024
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
        if let rawSecret = coder.decodeObject(of: NSData.self, forKey: "secret") {
            guard rawSecret.length <= VaultWireLimits.secretBytes else { return nil }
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
              service.utf8.count <= VaultWireLimits.agentServiceUTF8Bytes,
              operation.utf8.count <= VaultWireLimits.agentOperationUTF8Bytes,
              let rawArguments = coder.decodeObject(
                  of: [NSDictionary.self, NSString.self],
                  forKey: "arguments"
              ) as? NSDictionary,
              !(rawArguments is NSMutableDictionary),
              rawArguments.count <= VaultWireLimits.agentArgumentCount
        else { return nil }
        var arguments: [String: String] = [:]
        for (rawName, rawValue) in rawArguments {
            guard let rawName = rawName as? NSString,
                  let rawValue = rawValue as? NSString,
                  rawName.lengthOfBytes(using: String.Encoding.utf8.rawValue) <= VaultWireLimits.agentArgumentNameUTF8Bytes,
                  rawValue.lengthOfBytes(using: String.Encoding.utf8.rawValue) <= VaultWireLimits.agentArgumentValueUTF8Bytes,
                  let name = VaultKeyRequest.decodeTextValue(rawName),
                  let value = VaultKeyRequest.decodeTextValue(rawValue),
                  !name.isEmpty
            else { return nil }
            arguments[name] = value
        }
        self.service = service
        self.operation = operation
        self.arguments = arguments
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

public enum VaultConnectionRole: String, Sendable {
    case cli
    case mcp
    case native

    public var machServiceName: String {
        "com.openpass.broker.\(rawValue)"
    }
}

@objc(VaultOriginRequest)
public final class VaultOriginRequest: NSObject, NSSecureCoding, @unchecked Sendable {
    public static var supportsSecureCoding: Bool { true }
    public let origin: String

    public init(origin: String) {
        self.origin = origin
    }

    public required init?(coder: NSCoder) {
        guard let origin = coder.decodeObject(of: NSString.self, forKey: "origin") else { return nil }
        self.origin = origin as String
    }

    public func encode(with coder: NSCoder) {
        coder.encode(origin as NSString, forKey: "origin")
    }

    public func validationFailure() -> VaultWireStatus? {
        if origin.utf8.count > VaultWireLimits.browserOriginUTF8Bytes { return .limitExceeded }
        return origin.isEmpty ? .invalidRequest : nil
    }

    public override var description: String { "VaultOriginRequest" }
    public override var debugDescription: String { "VaultOriginRequest" }
}

@objc(VaultBrowserCandidate)
public final class VaultBrowserCandidate: NSObject, NSSecureCoding, @unchecked Sendable {
    public static var supportsSecureCoding: Bool { true }
    public let ticket: UUID
    public let id: UUID
    public let name: String
    public let username: String

    public init(ticket: UUID, id: UUID, name: String, username: String) {
        self.ticket = ticket
        self.id = id
        self.name = name
        self.username = username
    }

    public required init?(coder: NSCoder) {
        guard let ticket = coder.decodeObject(of: NSUUID.self, forKey: "ticket"),
              let id = coder.decodeObject(of: NSUUID.self, forKey: "id"),
              let rawName = coder.decodeObject(of: NSString.self, forKey: "name"),
              let rawUsername = coder.decodeObject(of: NSString.self, forKey: "username"),
              let name = rawName as String?,
              let username = rawUsername as String?
        else { return nil }
        self.ticket = ticket as UUID
        self.id = id as UUID
        self.name = name
        self.username = username
    }

    public func encode(with coder: NSCoder) {
        coder.encode(ticket as NSUUID, forKey: "ticket")
        coder.encode(id as NSUUID, forKey: "id")
        coder.encode(name as NSString, forKey: "name")
        coder.encode(username as NSString, forKey: "username")
    }

    public func validationFailure() -> VaultWireStatus? {
        if name.utf8.count > VaultWireLimits.browserMetadataUTF8Bytes ||
            username.utf8.count > VaultWireLimits.browserMetadataUTF8Bytes {
            return .limitExceeded
        }
        return name.isEmpty ? .invalidRequest : nil
    }

    public override var description: String { "VaultBrowserCandidate" }
    public override var debugDescription: String { "VaultBrowserCandidate" }
}

@objc(VaultCandidatesReply)
public final class VaultCandidatesReply: NSObject, NSSecureCoding, @unchecked Sendable {
    public static var supportsSecureCoding: Bool { true }
    public let statusRaw: Int32
    public let candidates: [VaultBrowserCandidate]
    private let substitutedCandidates: NSArray?

    public var status: VaultWireStatus? {
        VaultWireStatus(rawValue: statusRaw)
    }

    public init(status: VaultWireStatus, candidates: [VaultBrowserCandidate] = []) {
        statusRaw = status.rawValue
        self.candidates = candidates
        substitutedCandidates = nil
    }

    init(statusRaw: Int32, candidateObjects: NSArray) {
        self.statusRaw = statusRaw
        candidates = candidateObjects.compactMap { $0 as? VaultBrowserCandidate }
        substitutedCandidates = candidateObjects
    }

    public required init?(coder: NSCoder) {
        guard coder.containsValue(forKey: "status") else { return nil }
        statusRaw = coder.decodeInt32(forKey: "status")
        guard let rawCandidates = coder.decodeObject(
            of: [NSArray.self, VaultBrowserCandidate.self, NSUUID.self, NSString.self],
            forKey: "candidates"
        ) as? NSArray, !(rawCandidates is NSMutableArray),
            rawCandidates.count <= VaultWireLimits.browserCandidateCount
        else { return nil }
        var decoded: [VaultBrowserCandidate] = []
        for case let item as VaultBrowserCandidate in rawCandidates {
            decoded.append(item)
        }
        guard decoded.count == rawCandidates.count else { return nil }
        candidates = decoded
        substitutedCandidates = rawCandidates
    }

    public func encode(with coder: NSCoder) {
        coder.encode(statusRaw, forKey: "status")
        coder.encode(candidates as NSArray, forKey: "candidates")
    }

    public func validationFailure() -> VaultWireStatus? {
        guard status != nil, substitutedCandidates == nil || !(substitutedCandidates is NSMutableArray) else {
            return .invalidRequest
        }
        if candidates.count > VaultWireLimits.browserCandidateCount { return .limitExceeded }
        if status != .ok && !candidates.isEmpty { return .invalidRequest }
        for item in candidates {
            if type(of: item) !== VaultBrowserCandidate.self { return .invalidRequest }
            if let failure = item.validationFailure() { return failure }
        }
        return nil
    }

    public override var description: String { "VaultCandidatesReply" }
    public override var debugDescription: String { "VaultCandidatesReply" }
}

@objc(VaultSelectionRequest)
public final class VaultSelectionRequest: NSObject, NSSecureCoding, @unchecked Sendable {
    public static var supportsSecureCoding: Bool { true }
    public let ticket: UUID
    public let id: UUID

    public init(ticket: UUID, id: UUID) {
        self.ticket = ticket
        self.id = id
    }

    public required init?(coder: NSCoder) {
        guard let ticket = coder.decodeObject(of: NSUUID.self, forKey: "ticket"),
              let id = coder.decodeObject(of: NSUUID.self, forKey: "id")
        else { return nil }
        self.ticket = ticket as UUID
        self.id = id as UUID
    }

    public func encode(with coder: NSCoder) {
        coder.encode(ticket as NSUUID, forKey: "ticket")
        coder.encode(id as NSUUID, forKey: "id")
    }

    public func validationFailure() -> VaultWireStatus? { nil }

    public override var description: String { "VaultSelectionRequest" }
    public override var debugDescription: String { "VaultSelectionRequest" }
}

@objc(VaultSelectedLoginReply)
public final class VaultSelectedLoginReply: NSObject, NSSecureCoding, @unchecked Sendable {
    public static var supportsSecureCoding: Bool { true }
    public let statusRaw: Int32
    public let password: Data?

    public var status: VaultWireStatus? {
        VaultWireStatus(rawValue: statusRaw)
    }

    public init(status: VaultWireStatus, password: Data? = nil) {
        statusRaw = status.rawValue
        self.password = password
    }

    public required init?(coder: NSCoder) {
        guard coder.containsValue(forKey: "status") else { return nil }
        statusRaw = coder.decodeInt32(forKey: "status")
        if let value = coder.decodeObject(of: NSData.self, forKey: "password") {
            guard value.length <= VaultWireLimits.secretBytes else { return nil }
            password = Data(bytes: value.bytes, count: value.length)
        } else {
            if coder.containsValue(forKey: "password") { return nil }
            password = nil
        }
    }

    public func encode(with coder: NSCoder) {
        coder.encode(statusRaw, forKey: "status")
        if let password { coder.encode(password as NSData, forKey: "password") }
    }

    public func validationFailure() -> VaultWireStatus? {
        guard status != nil else { return .invalidRequest }
        if (password?.count ?? 0) > VaultWireLimits.secretBytes { return .limitExceeded }
        if status == .ok {
            guard let password, String(data: password, encoding: .utf8) != nil else {
                return .invalidRequest
            }
            return nil
        }
        return password == nil ? nil : .invalidRequest
    }

    public override var description: String { "VaultSelectedLoginReply" }
    public override var debugDescription: String { "VaultSelectedLoginReply" }
}

@objc(VaultCLIServiceProtocol)
public protocol VaultCLIServiceProtocol {
    func status(reply: @escaping (VaultReply) -> Void)
    func lock(reply: @escaping (VaultReply) -> Void)
    func requestGrant(_ request: VaultKeyRequest, reply: @escaping (VaultReply) -> Void)
    func set(_ request: VaultSetRequest, reply: @escaping (VaultReply) -> Void)
    func get(_ request: VaultKeyRequest, reply: @escaping (VaultReply) -> Void)
    func list(_ request: VaultProjectRequest, reply: @escaping (VaultReply) -> Void)
    func remove(_ request: VaultKeyRequest, reply: @escaping (VaultReply) -> Void)
}

@objc(VaultMCPServiceProtocol)
public protocol VaultMCPServiceProtocol {
    func status(reply: @escaping (VaultReply) -> Void)
    func lock(reply: @escaping (VaultReply) -> Void)
    func agent(_ request: VaultAgentRequest, reply: @escaping (VaultAgentReply) -> Void)
}

@objc(VaultNativeServiceProtocol)
public protocol VaultNativeServiceProtocol {
    func candidates(_ request: VaultOriginRequest, reply: @escaping (VaultCandidatesReply) -> Void)
    func selectedLogin(_ request: VaultSelectionRequest, reply: @escaping (VaultSelectedLoginReply) -> Void)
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
        case .native: makeNative()
        }
    }

    private static func makeCLI() -> NSXPCInterface {
        let interface = NSXPCInterface(with: VaultCLIServiceProtocol.self)
        for selector in [
            #selector(VaultCLIServiceProtocol.status(reply:)),
            #selector(VaultCLIServiceProtocol.lock(reply:)),
            #selector(VaultCLIServiceProtocol.requestGrant(_:reply:)),
            #selector(VaultCLIServiceProtocol.set(_:reply:)),
            #selector(VaultCLIServiceProtocol.get(_:reply:)),
            #selector(VaultCLIServiceProtocol.list(_:reply:)),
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
            #selector(VaultCLIServiceProtocol.get(_:reply:)),
            #selector(VaultCLIServiceProtocol.remove(_:reply:))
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
            for: #selector(VaultCLIServiceProtocol.list(_:reply:)),
            argumentIndex: 0,
            ofReply: false
        )
        return interface
    }

    private static func makeMCP() -> NSXPCInterface {
        let interface = NSXPCInterface(with: VaultMCPServiceProtocol.self)
        for selector in [
            #selector(VaultMCPServiceProtocol.status(reply:)),
            #selector(VaultMCPServiceProtocol.lock(reply:))
        ] {
            interface.setClasses(vaultReplyClasses(), for: selector, argumentIndex: 0, ofReply: true)
        }
        interface.setClasses(
            wireClasses([VaultAgentRequest.self, NSDictionary.self, NSString.self, NSData.self]),
            for: #selector(VaultMCPServiceProtocol.agent(_:reply:)),
            argumentIndex: 0,
            ofReply: false
        )
        interface.setClasses(
            wireClasses([VaultAgentReply.self, NSString.self]),
            for: #selector(VaultMCPServiceProtocol.agent(_:reply:)),
            argumentIndex: 0,
            ofReply: true
        )
        return interface
    }

    private static func makeNative() -> NSXPCInterface {
        let interface = NSXPCInterface(with: VaultNativeServiceProtocol.self)
        interface.setClasses(
            wireClasses([VaultOriginRequest.self, NSString.self]),
            for: #selector(VaultNativeServiceProtocol.candidates(_:reply:)),
            argumentIndex: 0,
            ofReply: false
        )
        interface.setClasses(
            wireClasses([
                VaultCandidatesReply.self, VaultBrowserCandidate.self, NSArray.self,
                NSString.self, NSUUID.self
            ]),
            for: #selector(VaultNativeServiceProtocol.candidates(_:reply:)),
            argumentIndex: 0,
            ofReply: true
        )
        interface.setClasses(
            wireClasses([VaultSelectionRequest.self, NSUUID.self]),
            for: #selector(VaultNativeServiceProtocol.selectedLogin(_:reply:)),
            argumentIndex: 0,
            ofReply: false
        )
        interface.setClasses(
            wireClasses([VaultSelectedLoginReply.self, NSData.self]),
            for: #selector(VaultNativeServiceProtocol.selectedLogin(_:reply:)),
            argumentIndex: 0,
            ofReply: true
        )
        return interface
    }
}
