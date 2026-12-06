@preconcurrency import Foundation

private func decodeSearchText(_ coder: NSCoder, key: String, maximum: Int) -> String? {
    guard let raw = coder.decodeObject(of: NSString.self, forKey: key),
          raw.lengthOfBytes(using: String.Encoding.utf8.rawValue) <= maximum,
          let copy = raw.copy() as? NSString
    else { return nil }
    return VaultKeyRequest.decodeTextValue(copy)
}

@objc(VaultSearchRequest)
public final class VaultSearchRequest: NSObject, NSSecureCoding, @unchecked Sendable {
    public static var supportsSecureCoding: Bool { true }
    public let project: String
    public let query: String

    public init(project: String, query: String) {
        self.project = project
        self.query = query
    }

    public required init?(coder: NSCoder) {
        guard let project = decodeSearchText(
            coder,
            key: "project",
            maximum: VaultWireLimits.searchProjectUTF8Bytes
        ), let query = decodeSearchText(
            coder,
            key: "query",
            maximum: VaultWireLimits.searchQueryUTF8Bytes
        ) else { return nil }
        self.project = project
        self.query = query
    }

    public func encode(with coder: NSCoder) {
        coder.encode(project as NSString, forKey: "project")
        coder.encode(query as NSString, forKey: "query")
    }

    public func validationFailure() -> VaultWireStatus? {
        if project.utf8.count > VaultWireLimits.searchProjectUTF8Bytes ||
            query.utf8.count > VaultWireLimits.searchQueryUTF8Bytes {
            return .limitExceeded
        }
        guard !project.isEmpty, !query.isEmpty else { return .invalidRequest }
        return nil
    }

    public override var description: String { "VaultSearchRequest" }
    public override var debugDescription: String { "VaultSearchRequest" }
}

@objc(VaultSearchRecord)
public final class VaultSearchRecord: NSObject, NSSecureCoding, @unchecked Sendable {
    public static var supportsSecureCoding: Bool { true }
    public let project: String
    public let name: String
    public let kindRaw: Int32

    public var kind: VaultWireSecretKind? {
        VaultWireSecretKind(rawValue: kindRaw)
    }

    public init(project: String, name: String, kind: VaultWireSecretKind) {
        self.project = project
        self.name = name
        kindRaw = kind.rawValue
    }

    init(project: String, name: String, kindRaw: Int32) {
        self.project = project
        self.name = name
        self.kindRaw = kindRaw
    }

    public required init?(coder: NSCoder) {
        guard let project = decodeSearchText(
            coder,
            key: "project",
            maximum: VaultWireLimits.searchProjectUTF8Bytes
        ), let name = decodeSearchText(
            coder,
            key: "name",
            maximum: VaultWireLimits.identifierUTF8Bytes
        ), coder.containsValue(forKey: "kind") else { return nil }
        self.project = project
        self.name = name
        kindRaw = coder.decodeInt32(forKey: "kind")
    }

    public func encode(with coder: NSCoder) {
        coder.encode(project as NSString, forKey: "project")
        coder.encode(name as NSString, forKey: "name")
        coder.encode(kindRaw, forKey: "kind")
    }

    public func validationFailure() -> VaultWireStatus? {
        if project.utf8.count > VaultWireLimits.searchProjectUTF8Bytes ||
            name.utf8.count > VaultWireLimits.identifierUTF8Bytes {
            return .limitExceeded
        }
        guard kind != nil, !project.isEmpty, !name.isEmpty else { return .invalidRequest }
        return nil
    }

    public override var description: String { "VaultSearchRecord" }
    public override var debugDescription: String { "VaultSearchRecord" }
}

@objc(VaultSearchReply)
public final class VaultSearchReply: NSObject, NSSecureCoding, @unchecked Sendable {
    public static var supportsSecureCoding: Bool { true }
    public let statusRaw: Int32
    public let records: [VaultSearchRecord]
    public let truncated: Bool

    public var status: VaultWireStatus? {
        VaultWireStatus(rawValue: statusRaw)
    }

    public init(status: VaultWireStatus, records: [VaultSearchRecord] = [], truncated: Bool = false) {
        statusRaw = status.rawValue
        self.records = records
        self.truncated = truncated
        substitutedRecords = nil
    }

    init(statusRaw: Int32, recordObjects: NSArray, truncated: Bool) {
        self.statusRaw = statusRaw
        records = recordObjects.compactMap { $0 as? VaultSearchRecord }
        self.truncated = truncated
        substitutedRecords = recordObjects
    }

    private let substitutedRecords: NSArray?

    public required init?(coder: NSCoder) {
        guard coder.containsValue(forKey: "status"),
              coder.containsValue(forKey: "truncated"),
              let rawRecords = coder.decodeObject(
                  of: [NSArray.self, VaultSearchRecord.self],
                  forKey: "records"
              ) as? NSArray,
              !(rawRecords is NSMutableArray),
              rawRecords.count <= VaultWireLimits.searchResultCount
        else { return nil }
        var decoded: [VaultSearchRecord] = []
        for case let item as VaultSearchRecord in rawRecords {
            decoded.append(item)
        }
        guard decoded.count == rawRecords.count else { return nil }
        statusRaw = coder.decodeInt32(forKey: "status")
        records = decoded
        truncated = coder.decodeBool(forKey: "truncated")
        substitutedRecords = rawRecords
    }

    public func encode(with coder: NSCoder) {
        coder.encode(statusRaw, forKey: "status")
        coder.encode(records as NSArray, forKey: "records")
        coder.encode(truncated, forKey: "truncated")
    }

    public func validationFailure() -> VaultWireStatus? {
        guard status != nil, substitutedRecords == nil || !(substitutedRecords is NSMutableArray) else {
            return .invalidRequest
        }
        if records.count > VaultWireLimits.searchResultCount { return .limitExceeded }
        for record in records {
            if let failure = record.validationFailure() { return failure }
            if type(of: record) !== VaultSearchRecord.self { return .invalidRequest }
        }
        guard status == .ok || (records.isEmpty && !truncated) else { return .invalidRequest }
        return nil
    }

    public override var description: String { "VaultSearchReply" }
    public override var debugDescription: String { "VaultSearchReply" }
}
