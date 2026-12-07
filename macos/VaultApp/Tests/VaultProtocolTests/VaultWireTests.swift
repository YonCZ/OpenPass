import Foundation
import Testing
@testable import VaultProtocol

private func archive(_ value: some NSSecureCoding) throws -> Data {
    try NSKeyedArchiver.archivedData(withRootObject: value, requiringSecureCoding: true)
}

private func removingArchiveKeys(_ keys: Set<String>, from data: Data) throws -> Data {
    var format = PropertyListSerialization.PropertyListFormat.binary
    let propertyList = try PropertyListSerialization.propertyList(from: data, format: &format)
    var archive = try #require(propertyList as? [String: Any])
    var objects = try #require(archive["$objects"] as? [Any])
    var root = try #require(objects[1] as? [String: Any])
    for key in keys { root.removeValue(forKey: key) }
    objects[1] = root
    archive["$objects"] = objects
    return try PropertyListSerialization.data(fromPropertyList: archive, format: .binary, options: 0)
}

@Test
func requestsAndRepliesRoundTripWithSecureCoding() throws {
    let canary = "OPENPASS-CANARY-19bf73ac"
    let set = VaultSetRequest(
        project: "acme",
        key: "TOKEN",
        kind: .apiKey,
        value: Data(canary.utf8)
    )
    let encodedSet = try archive(set)
    let decodedSet = try #require(try NSKeyedUnarchiver.unarchivedObject(
        ofClass: VaultSetRequest.self,
        from: encodedSet
    ))
    #expect(decodedSet.project == "acme")
    #expect(decodedSet.key == "TOKEN")
    #expect(decodedSet.kind == .apiKey)
    #expect(decodedSet.value == Data(canary.utf8))
    #expect(decodedSet.validationFailure() == nil)
    #expect(!decodedSet.description.contains(canary))

    let id = UUID()
    let mutation = VaultMutation(id: id, revision: UInt64.max)
    let encodedMutation = try archive(mutation)
    let decodedMutation = try #require(try NSKeyedUnarchiver.unarchivedObject(
        ofClass: VaultMutation.self,
        from: encodedMutation
    ))
    #expect(decodedMutation.id == id)
    #expect(decodedMutation.revision == UInt64.max)

    let reply = VaultReply(
        status: .ok,
        metadata: [VaultMetadata(
            id: id,
            project: "acme",
            key: "TOKEN",
            kind: .apiKey,
            url: nil,
            username: nil,
            modified: 42,
            revision: 3
        )]
    )
    let encodedReply = try archive(reply)
    let decodedReply = try #require(try NSKeyedUnarchiver.unarchivedObject(
        ofClass: VaultReply.self,
        from: encodedReply
    ))
    #expect(decodedReply.status == .ok)
    #expect(decodedReply.metadata.count == 1)
    #expect(decodedReply.metadata[0].revision == 3)
    #expect(decodedReply.validationFailure() == nil)
}

@Test
func substitutedRootAndContainerClassesAreRejected() throws {
    let substituted = try archive(NSString(string: "not a request"))
    #expect((try? NSKeyedUnarchiver.unarchivedObject(ofClass: VaultKeyRequest.self, from: substituted)) == nil)

    let mutable = NSMutableArray()
    mutable.add(NSString(string: "substituted"))
    let reply = VaultReply(statusRaw: 0, mutation: nil, metadataObjects: mutable)
    #expect(reply.validationFailure() == .invalidRequest)
    #expect(reply.metadata.isEmpty)
}

@Test
func unknownEnumsInvalidUTF8AndLimitsHaveFixedFailures() {
    let unknownKind = VaultSetRequest(project: "acme", key: "TOKEN", kindRaw: 99, value: Data())
    #expect(unknownKind.kind == nil)
    #expect(unknownKind.validationFailure() == .invalidRequest)

    let invalidUTF8 = VaultSetRequest(project: "acme", key: "TOKEN", kind: .apiKey, value: Data([0xff]))
    #expect(invalidUTF8.validationFailure() == .invalidRequest)

    let unknownStatus = VaultReply(statusRaw: 99, mutation: nil, metadataObjects: NSArray())
    #expect(unknownStatus.status == nil)
    #expect(unknownStatus.validationFailure() == .invalidRequest)

    let longProject = String(repeating: "p", count: VaultWireLimits.identifierUTF8Bytes + 1)
    #expect(VaultKeyRequest(project: longProject, key: "TOKEN").validationFailure() == .limitExceeded)
    let oversized = VaultSetRequest(
        project: "acme",
        key: "TOKEN",
        kind: .apiKey,
        value: Data(repeating: 1, count: VaultWireLimits.secretBytes + 1)
    )
    #expect(oversized.validationFailure() == .limitExceeded)
}

@Test
func interfaceAllowlistsRequestsRepliesAndCollections() {
    let interface = VaultWireInterface.make()
    let setArguments = interface.classes(
        for: #selector(VaultCLIServiceProtocol.set(_:reply:)),
        argumentIndex: 0,
        ofReply: false
    )
    #expect(includesClass(setArguments, VaultSetRequest.self))
    #expect(includesClass(setArguments, NSString.self))
    #expect(includesClass(setArguments, NSData.self))
    #expect(!includesClass(setArguments, NSObject.self))

    let removeArguments = interface.classes(
        for: #selector(VaultCLIServiceProtocol.remove(_:reply:)),
        argumentIndex: 0,
        ofReply: false
    )
    #expect(includesClass(removeArguments, VaultKeyRequest.self))
    #expect(!includesClass(removeArguments, VaultSetRequest.self))

    let replies = interface.classes(
        for: #selector(VaultCLIServiceProtocol.remove(_:reply:)),
        argumentIndex: 0,
        ofReply: true
    )
    #expect(includesClass(replies, VaultReply.self))
    #expect(includesClass(replies, VaultMutation.self))
    #expect(includesClass(replies, VaultMetadata.self))
    #expect(includesClass(replies, NSArray.self))
    #expect(!includesClass(replies, NSObject.self))
}

@Test
func agentWireTypesBoundInputsAndExposeOnlySanitizedReplies() throws {
    let canary = "OPENPASS-XPC-CANARY-8f242ac4"
    let request = VaultAgentRequest(
        service: "github",
        method: "GET",
        path: "/repos/acme/vault/issues",
        headers: [
            "accept": "application/vnd.github+json",
            "authorization": "Bearer ${GITHUB_TOKEN}",
            "x-test": canary,
        ],
        body: Data(canary.utf8)
    )
    let encoded = try archive(request)
    let decoded = try #require(try NSKeyedUnarchiver.unarchivedObject(
        ofClass: VaultAgentRequest.self,
        from: encoded
    ))
    #expect(decoded.validationFailure() == nil)
    #expect(decoded.method == "GET")
    #expect(decoded.path == "/repos/acme/vault/issues")
    #expect(decoded.headers["authorization"] == "Bearer ${GITHUB_TOKEN}")
    #expect(!decoded.description.contains(canary))

    let reply = VaultAgentReply(status: .ok, httpStatus: 200, body: "sanitized")
    let decodedReply = try #require(try NSKeyedUnarchiver.unarchivedObject(
        ofClass: VaultAgentReply.self,
        from: archive(reply)
    ))
    #expect(decodedReply.validationFailure() == nil)
    #expect(decodedReply.httpStatus == 200)
    #expect(decodedReply.body == "sanitized")
    let missingReply = VaultAgentReply(
        status: .notFound,
        missingSecret: VaultMissingSecret(project: "acme", recordName: "TOKEN", kind: .apiKey)
    )
    let decodedMissing = try #require(try NSKeyedUnarchiver.unarchivedObject(
        ofClass: VaultAgentReply.self,
        from: archive(missingReply)
    ))
    #expect(decodedMissing.validationFailure() == nil)
    #expect(decodedMissing.missingSecret?.project == "acme")
    #expect(decodedMissing.missingSecret?.recordName == "TOKEN")
    #expect(decodedMissing.missingSecret?.kind == .apiKey)
    #expect(decodedMissing.missingSecret?.missing == true)
    #expect(decodedMissing.missingSecret?.nextActions == ["saveAndUse", "useOnce"])
    let largeReply = VaultAgentReply(
        status: .ok,
        httpStatus: 200,
        body: String(repeating: "s", count: VaultWireLimits.agentBodyBytes)
    )
    #expect(try NSKeyedUnarchiver.unarchivedObject(
        ofClass: VaultAgentReply.self,
        from: archive(largeReply)
    )?.validationFailure() == nil)
    let excessiveReply = VaultAgentReply(
        status: .ok,
        httpStatus: 200,
        body: String(repeating: "s", count: VaultWireLimits.agentBodyBytes + 1)
    )
    #expect((try? NSKeyedUnarchiver.unarchivedObject(
        ofClass: VaultAgentReply.self,
        from: archive(excessiveReply)
    )) == nil)
    #expect(VaultAgentReply(status: .denied, httpStatus: 200, body: canary).validationFailure() == .invalidRequest)
    #expect(VaultAgentReply(status: .ok).validationFailure() == .invalidRequest)
    let approvalID = UUID()
    let grant = VaultAgentGrantReply(status: .ok, approvalID: approvalID)
    let decodedGrant = try #require(try NSKeyedUnarchiver.unarchivedObject(
        ofClass: VaultAgentGrantReply.self,
        from: archive(grant)
    ))
    #expect(decodedGrant.approvalID == approvalID)
    #expect(decodedGrant.validationFailure() == nil)
    #expect(VaultAgentGrantReply(status: .ok).validationFailure() == .invalidRequest)
    #expect(VaultAgentGrantReply(status: .denied, approvalID: approvalID).validationFailure() == .invalidRequest)
    #expect(VaultAgentRequest(service: "", method: "GET", path: "/").validationFailure() == .invalidRequest)
    #expect(VaultAgentRequest(
        service: "github",
        method: "GET",
        path: "/repos/acme/vault/issues",
        body: Data(repeating: 1, count: VaultWireLimits.agentBodyBytes + 1)
    ).validationFailure() == .limitExceeded)
    #expect(VaultAgentRequest(
        service: "github",
        method: "GET",
        path: "/repos/acme/vault/issues",
        body: Data([0xff])
    ).validationFailure() == .invalidRequest)

    let interface = VaultWireInterface.make(role: .mcp)
    let requestClasses = interface.classes(
        for: #selector(VaultMCPServiceProtocol.agent(_:approvalID:reply:)),
        argumentIndex: 0,
        ofReply: false
    )
    #expect(includesClass(requestClasses, VaultAgentRequest.self))
    #expect(includesClass(requestClasses, NSDictionary.self))
    #expect(!includesClass(requestClasses, VaultSetRequest.self))
    let replyClasses = interface.classes(
        for: #selector(VaultMCPServiceProtocol.agent(_:approvalID:reply:)),
        argumentIndex: 0,
        ofReply: true
    )
    #expect(includesClass(replyClasses, VaultAgentReply.self))
    #expect(includesClass(replyClasses, VaultMissingSecret.self))
    #expect(!includesClass(replyClasses, VaultReply.self))
    let grantClasses = interface.classes(
        for: #selector(VaultMCPServiceProtocol.requestAgentGrant(_:reply:)),
        argumentIndex: 0,
        ofReply: true
    )
    #expect(includesClass(grantClasses, VaultAgentGrantReply.self))
    #expect(includesClass(grantClasses, NSUUID.self))
    #expect(!includesClass(grantClasses, VaultReply.self))
}

@Test
func agentDecoderRejectsOversizedContainersPathsAndBodiesBeforeCopying() throws {
    let headers = Dictionary(uniqueKeysWithValues: (0...VaultWireLimits.agentHeaderCount).map {
        ("key\($0)", "value")
    })
    let excessiveHeaders = VaultAgentRequest(
        service: "github",
        method: "GET",
        path: "/repos/acme/vault/issues",
        headers: headers
    )
    #expect((try? NSKeyedUnarchiver.unarchivedObject(
        ofClass: VaultAgentRequest.self,
        from: archive(excessiveHeaders)
    )) == nil)

    let excessiveBody = VaultAgentRequest(
        service: "github",
        method: "GET",
        path: "/repos/acme/vault/issues",
        body: Data(repeating: 1, count: VaultWireLimits.agentBodyBytes + 1)
    )
    #expect((try? NSKeyedUnarchiver.unarchivedObject(
        ofClass: VaultAgentRequest.self,
        from: archive(excessiveBody)
    )) == nil)

    let longName = VaultAgentRequest(
        service: "github",
        method: "GET",
        path: "/repos/acme/vault/issues",
        headers: [String(repeating: "n", count: VaultWireLimits.agentHeaderNameUTF8Bytes + 1): "value"]
    )
    #expect((try? NSKeyedUnarchiver.unarchivedObject(
        ofClass: VaultAgentRequest.self,
        from: archive(longName)
    )) == nil)

    let longPath = VaultAgentRequest(
        service: "github",
        method: "GET",
        path: "/" + String(repeating: "p", count: VaultWireLimits.agentPathUTF8Bytes)
    )
    #expect((try? NSKeyedUnarchiver.unarchivedObject(
        ofClass: VaultAgentRequest.self,
        from: archive(longPath)
    )) == nil)

    let boundary = VaultAgentRequest(
        service: "github",
        method: "GET",
        path: "/repos/acme/vault/issues",
        headers: Dictionary(uniqueKeysWithValues: (0..<VaultWireLimits.agentHeaderCount).map {
            ("key\($0)", "value")
        }),
        body: Data(repeating: 1, count: VaultWireLimits.agentBodyBytes)
    )
    let decoded = try #require(try NSKeyedUnarchiver.unarchivedObject(
        ofClass: VaultAgentRequest.self,
        from: archive(boundary)
    ))
    #expect(decoded.headers.count == VaultWireLimits.agentHeaderCount)
    #expect(decoded.body?.count == VaultWireLimits.agentBodyBytes)
}

@Test
func missingScalarKeysFailSecureUnarchivingInsteadOfDefaultingToZero() throws {
    let agentReply = try archive(VaultAgentReply(status: .ok, httpStatus: 200, body: "ok"))
    for key in ["status", "httpStatus"] {
        let data = try removingArchiveKeys([key], from: agentReply)
        #expect((try? NSKeyedUnarchiver.unarchivedObject(ofClass: VaultAgentReply.self, from: data)) == nil)
    }

    let set = try removingArchiveKeys(["kind"], from: archive(VaultSetRequest(
        project: "acme",
        key: "TOKEN",
        kind: .apiKey,
        value: Data("secret".utf8)
    )))
    #expect((try? NSKeyedUnarchiver.unarchivedObject(ofClass: VaultSetRequest.self, from: set)) == nil)

    let mutation = try removingArchiveKeys(["revision"], from: archive(VaultMutation(id: UUID(), revision: 1)))
    #expect((try? NSKeyedUnarchiver.unarchivedObject(ofClass: VaultMutation.self, from: mutation)) == nil)

    let metadata = try archive(VaultMetadata(
        id: UUID(),
        project: "acme",
        key: "TOKEN",
        kind: .apiKey,
        url: nil,
        username: nil,
        modified: 1,
        revision: 1
    ))
    for key in ["kind", "modified", "revision"] {
        let data = try removingArchiveKeys([key], from: metadata)
        #expect((try? NSKeyedUnarchiver.unarchivedObject(ofClass: VaultMetadata.self, from: data)) == nil)
    }

    let reply = try removingArchiveKeys(["status"], from: archive(VaultReply(status: .locked)))
    #expect((try? NSKeyedUnarchiver.unarchivedObject(ofClass: VaultReply.self, from: reply)) == nil)

}

@Test
func searchWireTypesAreIndependentBoundedAndRedacted() throws {
    let request = VaultSearchRequest(project: "acme", query: "SUPABASE_URL")
    let decoded = try #require(try NSKeyedUnarchiver.unarchivedObject(
        ofClass: VaultSearchRequest.self,
        from: archive(request)
    ))
    #expect(decoded.project == "acme")
    #expect(decoded.query == "SUPABASE_URL")
    #expect(decoded.validationFailure() == nil)
    #expect(VaultSearchRequest(project: "", query: "A").validationFailure() == .invalidRequest)
    #expect(VaultSearchRequest(project: "acme", query: "").validationFailure() == .invalidRequest)
    #expect(VaultSearchRequest(
        project: String(repeating: "é", count: 128),
        query: "A"
    ).validationFailure() == nil)
    #expect(VaultSearchRequest(
        project: String(repeating: "é", count: 129),
        query: "A"
    ).validationFailure() == .limitExceeded)
    #expect(VaultSearchRequest(
        project: "acme",
        query: String(repeating: "é", count: 65)
    ).validationFailure() == .limitExceeded)

    let record = VaultSearchRecord(project: "acme", name: "SUPABASE_URL", kind: .env)
    #expect(Set(Mirror(reflecting: record).children.compactMap(\.label)) == ["project", "name", "kindRaw"])
    #expect(record.validationFailure() == nil)
    #expect(VaultSearchRecord(project: "acme", name: "", kind: .env).validationFailure() == .invalidRequest)
    #expect(VaultSearchRecord(
        project: "acme",
        name: String(repeating: "n", count: VaultWireLimits.identifierUTF8Bytes + 1),
        kind: .env
    ).validationFailure() == .limitExceeded)
    #expect(VaultSearchRecord(project: "acme", name: "TOKEN", kindRaw: 99).validationFailure() == .invalidRequest)
}

@Test
func searchWireRejectsMissingKeysAndInvalidContainers() throws {
    let record = VaultSearchRecord(project: "acme", name: "SUPABASE_URL", kind: .env)
    let reply = VaultSearchReply(status: .ok, records: [record], truncated: false)
    let decodedReply = try #require(try NSKeyedUnarchiver.unarchivedObject(
        ofClass: VaultSearchReply.self,
        from: archive(reply)
    ))
    #expect(decodedReply.validationFailure() == nil)
    #expect(decodedReply.records.first?.name == "SUPABASE_URL")
    #expect(VaultSearchReply(status: .denied, records: [record]).validationFailure() == .invalidRequest)
    #expect(VaultSearchReply(status: .denied, truncated: true).validationFailure() == .invalidRequest)
    let mutable = NSMutableArray()
    mutable.add(record)
    #expect(VaultSearchReply(
        statusRaw: 0,
        recordObjects: mutable,
        truncated: false
    ).validationFailure() == .invalidRequest)

    let encodedRecord = try archive(record)
    let missingKind = try removingArchiveKeys(["kind"], from: encodedRecord)
    #expect((try? NSKeyedUnarchiver.unarchivedObject(ofClass: VaultSearchRecord.self, from: missingKind)) == nil)
    let encodedReply = try archive(reply)
    for key in ["status", "truncated"] {
        let missing = try removingArchiveKeys([key], from: encodedReply)
        #expect((try? NSKeyedUnarchiver.unarchivedObject(ofClass: VaultSearchReply.self, from: missing)) == nil)
    }

    let interface = VaultWireInterface.make(role: .mcp)
    let requestClasses = interface.classes(
        for: #selector(VaultMCPServiceProtocol.search(_:reply:)),
        argumentIndex: 0,
        ofReply: false
    )
    #expect(includesClass(requestClasses, VaultSearchRequest.self))
    #expect(!includesClass(requestClasses, VaultSetRequest.self))
    let replyClasses = interface.classes(
        for: #selector(VaultMCPServiceProtocol.search(_:reply:)),
        argumentIndex: 0,
        ofReply: true
    )
    #expect(includesClass(replyClasses, VaultSearchReply.self))
    #expect(includesClass(replyClasses, VaultSearchRecord.self))
    #expect(!includesClass(replyClasses, VaultMetadata.self))
    #expect(!includesClass(replyClasses, VaultMutation.self))
}

@Test
func excessiveSearchRepliesFailBeforeOrAfterDecoding() throws {
    let records = (0...VaultWireLimits.searchResultCount).map {
        VaultSearchRecord(project: "acme", name: "RECORD_\($0)", kind: .env)
    }
    let excessive = VaultSearchReply(status: .ok, records: records, truncated: true)
    #expect(excessive.validationFailure() == .limitExceeded)
    #expect((try? NSKeyedUnarchiver.unarchivedObject(
        ofClass: VaultSearchReply.self,
        from: archive(excessive)
    )) == nil)
}

private func includesClass(_ classes: Set<AnyHashable>, _ type: AnyClass) -> Bool {
    classes.contains { value in
        guard let candidate = value.base as? AnyClass else { return false }
        return candidate === type
    }
}
