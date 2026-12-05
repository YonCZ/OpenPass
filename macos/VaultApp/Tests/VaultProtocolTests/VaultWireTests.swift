import Foundation
import Testing
@testable import VaultProtocol

private func archive(_ value: some NSSecureCoding) throws -> Data {
    try NSKeyedArchiver.archivedData(withRootObject: value, requiringSecureCoding: true)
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
    let reply = VaultReply(statusRaw: 0, mutation: nil, metadataObjects: mutable, secret: nil)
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

    let unknownStatus = VaultReply(statusRaw: 99, mutation: nil, metadataObjects: NSArray(), secret: nil)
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

    let listArguments = interface.classes(
        for: #selector(VaultCLIServiceProtocol.list(_:reply:)),
        argumentIndex: 0,
        ofReply: false
    )
    #expect(includesClass(listArguments, VaultProjectRequest.self))
    #expect(!includesClass(listArguments, VaultKeyRequest.self))

    let replies = interface.classes(
        for: #selector(VaultCLIServiceProtocol.get(_:reply:)),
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
        operation: "issues.list",
        arguments: ["owner": "acme", "repo": "vault", "url": canary],
        body: Data(canary.utf8)
    )
    let decoded = try #require(try NSKeyedUnarchiver.unarchivedObject(
        ofClass: VaultAgentRequest.self,
        from: archive(request)
    ))
    #expect(decoded.validationFailure() == nil)
    #expect(decoded.arguments["owner"] == "acme")
    #expect(!decoded.description.contains(canary))

    let reply = VaultAgentReply(status: .ok, httpStatus: 200, body: "sanitized")
    let decodedReply = try #require(try NSKeyedUnarchiver.unarchivedObject(
        ofClass: VaultAgentReply.self,
        from: archive(reply)
    ))
    #expect(decodedReply.validationFailure() == nil)
    #expect(decodedReply.httpStatus == 200)
    #expect(decodedReply.body == "sanitized")
    let largeReply = VaultAgentReply(
        status: .ok,
        httpStatus: 200,
        body: String(repeating: "s", count: VaultWireLimits.agentBodyBytes)
    )
    #expect(try NSKeyedUnarchiver.unarchivedObject(
        ofClass: VaultAgentReply.self,
        from: archive(largeReply)
    )?.validationFailure() == nil)
    #expect(VaultAgentReply(status: .denied, httpStatus: 200, body: canary).validationFailure() == .invalidRequest)
    #expect(VaultAgentReply(status: .ok).validationFailure() == .invalidRequest)
    #expect(VaultAgentRequest(service: "", operation: "issues.list").validationFailure() == .invalidRequest)
    #expect(VaultAgentRequest(
        service: "github",
        operation: "issues.list",
        body: Data(repeating: 1, count: VaultWireLimits.agentBodyBytes + 1)
    ).validationFailure() == .limitExceeded)
    #expect(VaultAgentRequest(
        service: "github",
        operation: "issues.list",
        body: Data([0xff])
    ).validationFailure() == .invalidRequest)

    let interface = VaultWireInterface.make(role: .mcp)
    let requestClasses = interface.classes(
        for: #selector(VaultMCPServiceProtocol.agent(_:reply:)),
        argumentIndex: 0,
        ofReply: false
    )
    #expect(includesClass(requestClasses, VaultAgentRequest.self))
    #expect(includesClass(requestClasses, NSDictionary.self))
    #expect(!includesClass(requestClasses, VaultSetRequest.self))
    let replyClasses = interface.classes(
        for: #selector(VaultMCPServiceProtocol.agent(_:reply:)),
        argumentIndex: 0,
        ofReply: true
    )
    #expect(includesClass(replyClasses, VaultAgentReply.self))
    #expect(!includesClass(replyClasses, VaultReply.self))
}

@Test
func nativeWireRoundTripsOnlyCandidateAndSelectedLoginTypes() throws {
    let origin = VaultOriginRequest(origin: "https://example.com")
    let decodedOrigin = try #require(try NSKeyedUnarchiver.unarchivedObject(
        ofClasses: [VaultOriginRequest.self, NSString.self],
        from: archive(origin)
    ) as? VaultOriginRequest)
    #expect(decodedOrigin.origin == "https://example.com")
}

@Test
func nativeCandidatesRoundTripWithoutGeneralMetadata() throws {
    let id = UUID()
    let ticket = UUID()
    let candidates = VaultCandidatesReply(status: .ok, candidates: [
        VaultBrowserCandidate(ticket: ticket, id: id, name: "Login", username: "dev@example.test")
    ])
    let decodedCandidates = try #require(try NSKeyedUnarchiver.unarchivedObject(
        ofClasses: [
            VaultCandidatesReply.self, VaultBrowserCandidate.self, NSArray.self,
            NSString.self, NSUUID.self
        ],
        from: archive(candidates)
    ) as? VaultCandidatesReply)
    #expect(decodedCandidates.validationFailure() == nil)
    #expect(decodedCandidates.candidates[0].ticket == ticket)
    #expect(decodedCandidates.candidates[0].id == id)
    #expect(VaultCandidatesReply(status: .denied, candidates: candidates.candidates).validationFailure() == .invalidRequest)
}

@Test
func nativeSelectedLoginRoundTripAndNativeInterfaceStayScoped() throws {
    let selected = VaultSelectedLoginReply(status: .ok, password: Data("fixture".utf8))
    let decodedSelected = try #require(try NSKeyedUnarchiver.unarchivedObject(
        ofClass: VaultSelectedLoginReply.self,
        from: archive(selected)
    ))
    #expect(decodedSelected.validationFailure() == nil)
    #expect(!decodedSelected.description.contains("fixture"))
    #expect(VaultSelectedLoginReply(status: .denied, password: Data("fixture".utf8)).validationFailure() == .invalidRequest)
    #expect(VaultOriginRequest(
        origin: String(repeating: "o", count: VaultWireLimits.browserOriginUTF8Bytes + 1)
    ).validationFailure() == .limitExceeded)

    let interface = VaultWireInterface.make(role: .native)
    let requestClasses = interface.classes(
        for: #selector(VaultNativeServiceProtocol.candidates(_:reply:)),
        argumentIndex: 0,
        ofReply: false
    )
    #expect(includesClass(requestClasses, VaultOriginRequest.self))
    #expect(!includesClass(requestClasses, VaultSetRequest.self))
    let replyClasses = interface.classes(
        for: #selector(VaultNativeServiceProtocol.selectedLogin(_:reply:)),
        argumentIndex: 0,
        ofReply: true
    )
    #expect(includesClass(replyClasses, VaultSelectedLoginReply.self))
    #expect(includesClass(replyClasses, NSData.self))
    #expect(!includesClass(replyClasses, VaultReply.self))
}

private func includesClass(_ classes: Set<AnyHashable>, _ type: AnyClass) -> Bool {
    classes.contains { value in
        guard let candidate = value.base as? AnyClass else { return false }
        return candidate === type
    }
}
