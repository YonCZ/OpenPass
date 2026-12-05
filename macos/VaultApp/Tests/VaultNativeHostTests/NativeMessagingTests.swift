import Foundation
import Testing
import VaultProtocol
@testable import VaultNativeHost

private final class NativeRemote: VaultNativeRemote {
    let id = UUID()
    let ticket = UUID()
    var candidateRequests = 0
    var fetchRequests = 0

    func candidates(origin: String) -> VaultCandidatesReply {
        candidateRequests += 1
        guard origin == "https://example.com" else { return VaultCandidatesReply(status: .denied) }
        return VaultCandidatesReply(status: .ok, candidates: [
            VaultBrowserCandidate(ticket: ticket, id: id, name: "Development login", username: "dev@example.test")
        ])
    }

    func selectedLogin(ticket: UUID, id: UUID) -> VaultSelectedLoginReply {
        fetchRequests += 1
        guard ticket == self.ticket, id == self.id else { return VaultSelectedLoginReply(status: .denied) }
        return VaultSelectedLoginReply(status: .ok, password: Data("fixture-password".utf8))
    }
}

private func json(_ data: Data) throws -> [String: Any] {
    let object = try JSONSerialization.jsonObject(with: data)
    return try #require(object as? [String: Any])
}

private func lengthPrefix(_ length: UInt32) -> Data {
    var littleEndian = length.littleEndian
    return withUnsafeBytes(of: &littleEndian) { Data($0) }
}

@Test
func decoderRejectsZeroShortTruncatedAndOversizedWithoutAllocatingDeclaredBodies() {
    let zeroAndValid = lengthPrefix(0) + lengthPrefix(3) + Data("abc".utf8)
    let decoder = NativeFrameDecoder()
    #expect(decoder.push(zeroAndValid) == [.invalid, .frame(Data("abc".utf8))])
    #expect(decoder.finish() == nil)

    let short = NativeFrameDecoder()
    #expect(short.push(Data([1, 0])).isEmpty)
    #expect(short.finish() == .truncated)

    let truncated = NativeFrameDecoder()
    #expect(truncated.push(lengthPrefix(4) + Data("ab".utf8)).isEmpty)
    #expect(truncated.finish() == .truncated)

    let huge = NativeFrameDecoder()
    #expect(huge.push(lengthPrefix(UInt32.max)) == [.tooLarge])
    #expect(huge.push(Data(repeating: 1, count: 8_192)).isEmpty)
    #expect(huge.finish() == .truncated)
}

@Test
func decoderAcceptsConsecutiveFramesAcrossChunkBoundaries() {
    let first = Data("first".utf8)
    let second = Data("second".utf8)
    let stream = lengthPrefix(UInt32(first.count)) + first + lengthPrefix(UInt32(second.count)) + second
    let decoder = NativeFrameDecoder()
    var outcomes: [NativeFrameOutcome] = []
    for byte in stream {
        outcomes.append(contentsOf: decoder.push(Data([byte])))
    }
    #expect(outcomes == [.frame(first), .frame(second)])
    #expect(decoder.finish() == nil)
}

@Test
func nativeProcessorUsesStrictCandidateAndFetchRequestsOnly() throws {
    let remote = NativeRemote()
    let processor = NativeHostProcessor(client: remote)
    let candidateReply = processor.process(Data(#"{"method":"candidates","origin":"https://example.com"}"#.utf8))
    let candidates = try json(candidateReply)
    #expect(candidates["ok"] as? Bool == true)
    #expect(remote.candidateRequests == 1)
    let items = try #require(candidates["candidates"] as? [[String: Any]])
    #expect(Set(items[0].keys) == Set(["ticket", "id", "name", "username"]))
    #expect(items[0]["password"] == nil)

    let fetchReply = processor.process(Data(
        #"{"method":"fetch","ticket":"\#(remote.ticket.uuidString)","id":"\#(remote.id.uuidString)"}"#.utf8
    ))
    #expect(try json(fetchReply)["password"] as? String == "fixture-password")
    #expect(remote.fetchRequests == 1)

    for invalid in [
        #"{"method":"get","project":"acme","key":"TOKEN"}"#,
        #"{"method":"candidates","origin":"https://example.com","project":"acme"}"#,
        #"{"method":"fetch","ticket":"\#(remote.ticket.uuidString)","id":"\#(remote.id.uuidString)","grant":true}"#,
        #"{"method":"candidates","origin":42}"#,
        #"{"method":"candidates","origin":"https://example.com","timestamp":0}"#
    ] {
        let reply = processor.process(Data(invalid.utf8))
        #expect(reply == Data(#"{"error":"invalid_request","ok":false}"#.utf8))
    }
    #expect(remote.candidateRequests == 1)
    #expect(remote.fetchRequests == 1)
}

@Test
func malformedJSONUTF8AndHostFailuresHaveFixedNonsecretErrors() throws {
    let remote = NativeRemote()
    let processor = NativeHostProcessor(client: remote)
    for malformed in [Data("{".utf8), Data([0xff]), Data("[]".utf8)] {
        #expect(processor.process(malformed) == Data(#"{"error":"invalid_request","ok":false}"#.utf8))
    }
    #expect(processor.process(Data(
        #"{"method":"candidates","origin":"https://wrong.example"}"#.utf8
    )) == Data(#"{"error":"denied","ok":false}"#.utf8))
    #expect(!String(decoding: processor.process(Data([0xff])), as: UTF8.self).contains("fixture-password"))
}
