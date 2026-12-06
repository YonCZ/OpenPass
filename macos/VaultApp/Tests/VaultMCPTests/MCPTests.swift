import Foundation
import Testing
import VaultProtocol
@testable import VaultMCP

private final class MCPRemote: VaultRemote {
    var calls = 0
    var reply = VaultAgentReply(status: .ok, httpStatus: 200, body: "sanitized [REDACTED]")
    var searchReply = VaultSearchReply(status: .ok)
    var requests: [VaultAgentRequest] = []
    var searchRequests: [VaultSearchRequest] = []

    func status() -> VaultReply { VaultReply(status: .ok) }
    func lock() -> VaultReply { VaultReply(status: .ok) }
    func set(project: String, key: String, value: Data) -> VaultReply { VaultReply(status: .ok) }
    func remove(project: String, key: String) -> VaultReply { VaultReply(status: .ok) }

    func search(project: String, query: String) -> VaultSearchReply {
        searchRequests.append(VaultSearchRequest(project: project, query: query))
        return searchReply
    }

    func agent(
        service: String,
        operation: String,
        arguments: [String: String],
        body: String?
    ) -> VaultAgentReply {
        calls += 1
        requests.append(VaultAgentRequest(
            service: service,
            operation: operation,
            arguments: arguments,
            body: body.map { Data($0.utf8) }
        ))
        return reply
    }
}

private let initializeFrames = """
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}

"""

private func text(_ value: String) -> Data {
    Data(value.utf8)
}

private func initialized(_ remote: MCPRemote) -> MCPServer {
    let server = MCPServer(client: remote)
    let responses = server.process(text(initializeFrames))
    #expect(responses.count == 1)
    #expect(remote.calls == 0)
    return server
}

private func call(id: Int = 2, body: String? = nil, extra: String = "") -> String {
    let bodyField = body.map { ",\"body\":\"" + $0 + "\"" } ?? ""
    let extraField = extra.isEmpty ? "" : "," + extra
    return "{\"jsonrpc\":\"2.0\",\"id\":\(id),\"method\":\"tools/call\",\"params\":{\"name\":\"http_request\",\"arguments\":{\"service\":\"github\",\"operation\":\"issues.list\",\"arguments\":{\"owner\":\"acme\",\"repo\":\"vault\"}\(bodyField)\(extraField)}}}\n"
}

private func supabaseCall(
    id: Int = 2,
    service: String = "supabase.acme",
    operation: String = "rows.list",
    extra: String = ""
) -> String {
    let arguments = operation == "rows.eq"
        ? "\"table\":\"people\",\"column\":\"id\",\"value\":\"1\""
        : "\"table\":\"people\",\"select\":\"id,name\",\"limit\":\"25\""
    let extraField = extra.isEmpty ? "" : "," + extra
    return "{\"jsonrpc\":\"2.0\",\"id\":\(id),\"method\":\"tools/call\",\"params\":{\"name\":\"http_request\",\"arguments\":{\"service\":\"\(service)\",\"operation\":\"\(operation)\",\"arguments\":{\(arguments)\(extraField)}}}}\n"
}

private func searchCall(id: Int = 2, project: String = "acme", query: String = "SUPABASE") -> String {
    "{\"jsonrpc\":\"2.0\",\"id\":\(id),\"method\":\"tools/call\",\"params\":{\"name\":\"vault_search\",\"arguments\":{\"project\":\"\(project)\",\"query\":\"\(query)\"}}}\n"
}

private func object(_ data: Data) throws -> [String: Any] {
    try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
}

@Test
func initializationListAndConsecutiveCallsUseOnlyTypedTool() throws {
    let remote = MCPRemote()
    let server = initialized(remote)
    let input = text("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n" + call(id: 3) + call(id: 4))
    let responses = server.process(input)
    #expect(responses.count == 3)
    let listed = try object(responses[0])
    let result = try #require(listed["result"] as? [String: Any])
    let tools = try #require(result["tools"] as? [[String: Any]])
    #expect(tools.count == 2)
    #expect(tools[0]["name"] as? String == "http_request")
    #expect(tools[1]["name"] as? String == "vault_search")
    let completed = try object(responses[1])
    let completedResult = try #require(completed["result"] as? [String: Any])
    let structured = try #require(completedResult["structuredContent"] as? [String: Any])
    #expect(structured["status"] as? Int == 200)
    #expect(structured["body"] as? String == "sanitized [REDACTED]")
    #expect(remote.calls == 2)
    #expect(remote.requests.allSatisfy { $0.service == "github" && $0.operation == "issues.list" })
}

@Test
func lineBoundsTruncationAndChunkBoundariesRecoverOnNextFrame() throws {
    let remote = MCPRemote()
    let server = initialized(remote)
    let oversized = Data(repeating: 0x20, count: MCPServer.maximumLineBytes + 1) + Data("\n".utf8)
    let responses = server.process(oversized + text("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n"))
    #expect(responses.count == 2)
    #expect(try object(responses[0])["error"] != nil)
    #expect(try object(responses[1])["result"] != nil)

    let fresh = initialized(MCPRemote())
    #expect(fresh.process(text("{\"jsonrpc\"")).isEmpty)
    #expect(fresh.finish().count == 1)

    let split = initialized(MCPRemote())
    let frame = text(call())
    let midpoint = frame.count / 2
    #expect(split.process(frame.prefix(midpoint)).isEmpty)
    #expect(split.process(frame.suffix(frame.count - midpoint)).count == 1)
}

@Test
func malformedJSONBatchesAndDuplicateKeysNeverCallClient() throws {
    let remote = MCPRemote()
    let server = initialized(remote)
    let canary = "OPENPASS-MCP-CANARY-916a57fe"
    let inputs = [
        "not-json\n",
        "[]\n",
        "[{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}]\n",
        "{\"jsonrpc\":\"2.0\",\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"http_request\",\"arguments\":{\"service\":\"github\",\"operation\":\"issues.list\",\"arguments\":{\"owner\":\"acme\",\"owner\":\"\(canary)\",\"repo\":\"vault\"}}}}\n",
    ]
    for input in inputs {
        let responses = server.process(text(input))
        #expect(responses.count == 1)
        let response = try #require(responses.first)
        #expect(!String(decoding: response, as: UTF8.self).contains(canary))
    }
    #expect(remote.calls == 0)
}

@Test
func callsBeforeInitializationAndSideEffectNotificationsDoNotExecute() throws {
    let remote = MCPRemote()
    let server = MCPServer(client: remote)
    let before = server.process(text(call()))
    #expect(before.count == 1)
    #expect(remote.calls == 0)
    _ = server.process(text(initializeFrames))
    let notification = call().replacingOccurrences(of: "\"id\":2,", with: "")
    #expect(server.process(text(notification)).isEmpty)
    #expect(server.process(text("{\"jsonrpc\":\"2.0\",\"method\":\"unknown\",\"params\":{}}\n")).isEmpty)
    #expect(remote.calls == 0)
}

@Test
func invalidFieldsServicesOperationsAndArgumentTypesAreRejectedBeforeClient() throws {
    let remote = MCPRemote()
    let server = initialized(remote)
    let canary = "OPENPASS-MCP-CANARY-916a57fe"
    var requests = [
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"unknown\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"other\",\"arguments\":{}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"extra\":\"\(canary)\"}\n",
        call(extra: "\"url\":\"https://\(canary).invalid\""),
        call(extra: "\"origin\":\"https://\(canary).invalid\""),
        call(extra: "\"method\":\"POST\""),
        call(extra: "\"headers\":{\"authorization\":\"\(canary)\"}"),
        call(extra: "\"project\":\"\(canary)\""),
        call(extra: "\"record\":\"\(canary)\""),
        call(extra: "\"unexpected\":\"\(canary)\""),
        call(body: String(repeating: "x", count: 65_537)),
    ]
    for service in ["unknown", canary] {
        requests.append(call().replacingOccurrences(of: "\"service\":\"github\"", with: "\"service\":\"\(service)\""))
    }
    requests.append(call().replacingOccurrences(of: "issues.list", with: "unknown"))
    requests.append(call().replacingOccurrences(of: "\"repo\":\"vault\"", with: "\"repo\":7"))
    requests.append(call().replacingOccurrences(of: "\"repo\":\"vault\"", with: "\"repo\":\"\(canary)\",\"url\":\"\(canary)\""))
    for request in requests {
        let responses = server.process(text(request))
        #expect(responses.count == 1)
        let response = try #require(responses.first)
        #expect(try object(response)["result"] == nil)
        #expect(!String(decoding: response, as: UTF8.self).contains(canary))
    }
    #expect(remote.calls == 0)
}

@Test
func supabaseAliasesAllowOnlyTypedReadOperations() throws {
    let remote = MCPRemote()
    let server = initialized(remote)
    let first = server.process(text(supabaseCall()))
    let second = server.process(text(supabaseCall(
        id: 3,
        service: "supabase.other-service_2",
        operation: "rows.eq"
    )))
    #expect(first.count == 1 && second.count == 1)
    for response in first + second {
        let object = try object(response)
        let result = try #require(object["result"] as? [String: Any])
        let structured = try #require(result["structuredContent"] as? [String: Any])
        #expect(Set(structured.keys) == ["status", "body"])
        #expect(structured["status"] as? Int == 200)
        #expect(structured["body"] as? String == "sanitized [REDACTED]")
    }
    #expect(remote.requests.map(\.service) == ["supabase.acme", "supabase.other-service_2"])
    #expect(remote.requests.map(\.operation) == ["rows.list", "rows.eq"])

    let accepted = remote.calls
    var rejected = [
        supabaseCall(service: "supabase.acme", operation: "rows.delete"),
        supabaseCall(service: "supabase.acme.evil"),
        supabaseCall(service: "acme"),
        supabaseCall(service: "supabase."),
        supabaseCall(service: "supabase.abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdef")
    ]
    for name in ["url", "origin", "method", "header", "headers", "project", "record", "projectRef"] {
        rejected.append(supabaseCall(extra: "\"\(name)\":\"forbidden\""))
    }
    for request in rejected {
        let response = server.process(text(request))
        #expect(response.count == 1)
        #expect(try object(response[0])["result"] == nil)
    }
    #expect(remote.calls == accepted)
}

@Test
func searchReturnsOnlyRedactedMetadataWithExactKeys() throws {
    let remote = MCPRemote()
    remote.searchReply = VaultSearchReply(status: .ok, records: [
        VaultSearchRecord(project: "acme", name: "SUPABASE_URL", kind: .env),
        VaultSearchRecord(project: "acme", name: "SUPABASE_KEY", kind: .apiKey),
    ], truncated: true)
    let server = initialized(remote)
    let responses = server.process(text(searchCall(query: "SUPA.*")))
    #expect(responses.count == 1)
    let response = try object(responses[0])
    let result = try #require(response["result"] as? [String: Any])
    let structured = try #require(result["structuredContent"] as? [String: Any])
    #expect(Set(structured.keys) == ["records", "truncated"])
    #expect(structured["truncated"] as? Bool == true)
    let records = try #require(structured["records"] as? [[String: Any]])
    #expect(records.count == 2)
    #expect(records.allSatisfy { Set($0.keys) == ["project", "name", "kind"] })
    #expect(records[0]["project"] as? String == "acme")
    #expect(records[0]["name"] as? String == "SUPABASE_URL")
    #expect(records[0]["kind"] as? String == "env")
    #expect(records[1]["kind"] as? String == "apiKey")
    #expect(remote.searchRequests.map(\.query) == ["SUPA.*"])
    #expect(remote.calls == 0)
    let canary = "OPENPASS-SEARCH-MCP-VALUE-6c35db68"
    #expect(!String(decoding: responses[0], as: UTF8.self).contains(canary))
}

@Test
func searchRejectsUnknownDuplicateAndOversizedFieldsBeforeClient() throws {
    let remote = MCPRemote()
    let server = initialized(remote)
    let canary = "OPENPASS-SEARCH-MCP-VALUE-6c35db68"
    let requests = [
        searchCall().replacingOccurrences(of: "\"query\":\"SUPABASE\"", with: "\"query\":\"SUPABASE\",\"query\":\"\(canary)\""),
        searchCall().replacingOccurrences(of: "\"query\":\"SUPABASE\"", with: "\"query\":\"SUPABASE\",\"value\":\"\(canary)\""),
        searchCall().replacingOccurrences(of: "\"query\":\"SUPABASE\"", with: "\"value\":\"SUPABASE\""),
        searchCall(query: ""),
        searchCall(project: ""),
        searchCall(project: String(repeating: "é", count: 129)),
        searchCall(query: String(repeating: "é", count: 65)),
        searchCall().replacingOccurrences(of: "\"query\":\"SUPABASE\"", with: "\"query\":7"),
    ]
    for request in requests {
        let responses = server.process(text(request))
        #expect(responses.count == 1)
        let response = try #require(responses.first)
        #expect(try object(response)["error"] != nil)
        #expect(!String(decoding: response, as: UTF8.self).contains(canary))
    }
    #expect(remote.searchRequests.isEmpty)
    #expect(remote.calls == 0)
}

@Test
func searchFailuresHaveFixedErrorsWithoutInputEcho() throws {
    let remote = MCPRemote()
    remote.searchReply = VaultSearchReply(status: .denied)
    let server = initialized(remote)
    let canary = "OPENPASS-SEARCH-MCP-VALUE-6c35db68"
    let responses = server.process(text(searchCall(project: canary, query: canary)))
    #expect(responses.count == 1)
    #expect(try object(responses[0])["error"] != nil)
    #expect(!String(decoding: responses[0], as: UTF8.self).contains(canary))
}

@Test
func brokerFailuresAndSanitizedBodiesCannotEchoCanaries() throws {
    let remote = MCPRemote()
    let server = initialized(remote)
    let secret = "OPENPASS-MCP-STORED-CANARY-916a57fe"
    remote.reply = VaultAgentReply(status: .ok, httpStatus: 200, body: "prefix [REDACTED] suffix")
    let successful = server.process(text(call().replacingOccurrences(of: "vault", with: secret)))
    #expect(successful.count == 1)
    let output = String(decoding: successful[0], as: UTF8.self)
    #expect(output.contains("[REDACTED]"))
    #expect(!output.contains(secret))
    #expect(remote.calls == 1)

    remote.reply = VaultAgentReply(status: .unavailable, httpStatus: 0, body: "")
    let failed = server.process(text(call().replacingOccurrences(of: "vault", with: secret)))
    #expect(failed.count == 1)
    #expect(!String(decoding: failed[0], as: UTF8.self).contains(secret))
    #expect(remote.calls == 2)

    let empty = server.process(Data())
    #expect(empty.isEmpty)
}
