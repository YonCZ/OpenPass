import Foundation
import VaultProtocol

final class MCPServer {
    static let maximumLineBytes = 256 * 1_024

    private enum State {
        case uninitialized
        case awaitingInitialized
        case ready
    }

    private let client: any VaultRemote
    private var state = State.uninitialized

    init(client: any VaultRemote) {
        self.client = client
    }

    func process(_ input: Data) -> [Data] {
        lines.push(input).map { outcome in
            switch outcome {
            case .invalid:
                return MCPJSON.textResponse(id: nil, code: -32700, message: "Parse error").encodedLine()
            case .frame(let frame):
                return handle(frame)?.encodedLine() ?? Data()
            }
        }.filter { !$0.isEmpty }
    }

    func finish() -> [Data] {
        guard lines.finish() else { return [] }
        return [MCPJSON.textResponse(id: nil, code: -32700, message: "Parse error").encodedLine()]
    }

    private lazy var lines = MCPLineDecoder(maximumBytes: Self.maximumLineBytes)

    private func handle(_ frame: Data) -> MCPJSON? {
        let root: MCPJSON
        do {
            var parser = MCPJSONParser(frame)
            root = try parser.parse()
        } catch {
            return .textResponse(id: nil, code: -32700, message: "Parse error")
        }
        guard root.object != nil else {
            return .textResponse(id: nil, code: -32600, message: "Invalid Request")
        }
        guard root.hasExactFields(
            allowed: ["jsonrpc", "id", "method", "params"],
            required: ["jsonrpc", "method"]
        ), root.field("jsonrpc") == .string("2.0"),
            let method = root.field("method")?.string,
            validID(root.field("id"))
        else {
            return .textResponse(id: root.field("id"), code: -32600, message: "Invalid Request")
        }
        let id = root.field("id")
        let params = root.field("params")
        if params != nil && params?.object == nil {
            return .textResponse(id: id, code: -32600, message: "Invalid Request")
        }
        if method == "notifications/initialized" {
            if id == nil, state == .awaitingInitialized, params == nil || params?.isEmptyObject == true {
                state = .ready
            }
            return nil
        }
        guard let id else { return nil }
        if method == "initialize" {
            guard state == .uninitialized,
                  let version = initializeVersion(params)
            else { return .textResponse(id: id, code: -32600, message: "Invalid Request") }
            state = .awaitingInitialized
            return .result(id: id, result: .object([
                ("protocolVersion", .string(version)),
                ("capabilities", .object([
                    ("tools", .object([("listChanged", .bool(false))])),
                ])),
                ("serverInfo", .object([
                    ("name", .string("openpass")),
                    ("version", .string("0.1.0")),
                ])),
            ]))
        }
        guard state == .ready else {
            return .textResponse(id: id, code: -32002, message: "Server not initialized")
        }
        switch method {
        case "tools/list":
            guard params == nil || params?.isEmptyObject == true else {
                return .textResponse(id: id, code: -32602, message: "Invalid params")
            }
            return .result(id: id, result: .object([
                ("tools", .array([httpToolDefinition(), searchToolDefinition()])),
            ]))
        case "tools/call":
            return callTool(id: id, params: params)
        default:
            return .textResponse(id: id, code: -32601, message: "Method not found")
        }
    }

    private func validID(_ id: MCPJSON?) -> Bool {
        guard let id else { return true }
        switch id {
        case .string, .number, .null: return true
        default: return false
        }
    }

    private func initializeVersion(_ params: MCPJSON?) -> String? {
        guard let params else { return nil }
        guard params.hasExactFields(
            allowed: ["protocolVersion", "capabilities", "clientInfo"],
            required: ["protocolVersion"]
        ), let version = params.field("protocolVersion")?.string,
            ["2024-11-05", "2025-03-26", "2025-06-18"].contains(version)
        else { return nil }
        if let capabilities = params.field("capabilities"), capabilities.object == nil { return nil }
        if let clientInfo = params.field("clientInfo") {
            guard clientInfo.hasExactFields(
                allowed: ["name", "version"],
                required: ["name", "version"]
            ), clientInfo.field("name")?.string != nil,
                clientInfo.field("version")?.string != nil
            else { return nil }
        }
        return version
    }

    private func httpToolDefinition() -> MCPJSON {
        .object([
            ("name", .string("http_request")),
            ("description", .string("Execute an approved read request with registered placeholders")),
            ("inputSchema", .object([
                ("type", .string("object")),
                ("properties", .object([
                    ("service", .object([("type", .string("string"))])),
                    ("method", .object([("type", .string("string")), ("enum", .array([.string("GET")]))])),
                    ("path", .object([("type", .string("string"))])),
                    ("headers", .object([
                        ("type", .string("object")),
                        ("additionalProperties", .object([("type", .string("string"))])),
                    ])),
                    ("body", .object([("type", .string("string"))])),
                ])),
                ("required", .array([.string("service"), .string("method"), .string("path")])),
                ("additionalProperties", .bool(false)),
            ])),
        ])
    }

    private func searchToolDefinition() -> MCPJSON {
        .object([
            ("name", .string("vault_search")),
            ("description", .string("Find record metadata without returning credentials")),
            ("inputSchema", .object([
                ("type", .string("object")),
                ("properties", .object([
                    ("project", .object([
                        ("type", .string("string")),
                        ("minLength", .number("1")),
                        ("maxLength", .number("256")),
                    ])),
                    ("query", .object([
                        ("type", .string("string")),
                        ("minLength", .number("1")),
                        ("maxLength", .number("128")),
                    ])),
                ])),
                ("required", .array([.string("project"), .string("query")])),
                ("additionalProperties", .bool(false)),
            ])),
        ])
    }

    private func callTool(id: MCPJSON, params: MCPJSON?) -> MCPJSON {
        guard let params,
              params.hasExactFields(allowed: ["name", "arguments"], required: ["name", "arguments"]),
              let name = params.field("name")?.string,
              let arguments = params.field("arguments")
        else { return .textResponse(id: id, code: -32602, message: "Invalid params") }
        switch name {
        case "http_request": return callHTTP(id: id, arguments: arguments)
        case "vault_search": return callSearch(id: id, arguments: arguments)
        default: return .textResponse(id: id, code: -32602, message: "Invalid params")
        }
    }

    private func callHTTP(id: MCPJSON, arguments: MCPJSON) -> MCPJSON {
        guard arguments.hasExactFields(
            allowed: ["service", "method", "path", "headers", "body"],
            required: ["service", "method", "path"]
        ), let service = arguments.field("service")?.string,
            let method = arguments.field("method")?.string,
            let path = arguments.field("path")?.string
        else { return .textResponse(id: id, code: -32602, message: "Invalid params") }
        var headers: [String: String] = [:]
        if let pairs = arguments.field("headers") {
            guard let fields = pairs.object, fields.count <= 16 else {
                return .textResponse(id: id, code: -32602, message: "Invalid params")
            }
            for (name, value) in fields {
                guard let value = value.string, !name.isEmpty,
                      name.utf8.count <= 64, value.utf8.count <= 1_024
                else {
                    return .textResponse(id: id, code: -32602, message: "Invalid params")
                }
                headers[name] = value
            }
        }
        let body = arguments.field("body")?.string
        if arguments.field("body") != nil && body == nil {
            return .textResponse(id: id, code: -32602, message: "Invalid params")
        }
        guard method == "GET",
              validText(service, maximum: 64),
              !path.isEmpty,
              path.hasPrefix("/"),
              path.utf8.count <= 8 * 1_024,
              (body?.utf8.count ?? 0) <= 65_536
        else { return .textResponse(id: id, code: -32602, message: "Invalid params") }
        let reply = client.agent(
            service: service,
            method: method,
            path: path,
            headers: headers,
            body: body
        )
        guard reply.validationFailure() == nil else {
            return .textResponse(id: id, code: -32603, message: "Request failed")
        }
        if reply.status == .notFound, let missing = reply.missingSecret {
            return missingSecretResponse(id: id, missing: missing)
        }
        guard reply.status == .ok else {
            return .textResponse(id: id, code: -32603, message: "Request failed")
        }
        return .result(id: id, result: .object([
            ("content", .array([
                .object([
                    ("type", .string("text")),
                    ("text", .string(reply.body)),
                ]),
            ])),
            ("structuredContent", .object([
                ("status", .number(String(reply.httpStatus))),
                ("body", .string(reply.body)),
            ])),
            ("isError", .bool(false)),
        ]))
    }

    private func callSearch(id: MCPJSON, arguments: MCPJSON) -> MCPJSON {
        guard arguments.hasExactFields(allowed: ["project", "query"], required: ["project", "query"]),
              let project = arguments.field("project")?.string,
              let query = arguments.field("query")?.string,
              !project.isEmpty,
              project.utf8.count <= VaultWireLimits.searchProjectUTF8Bytes,
              !query.isEmpty,
              query.utf8.count <= VaultWireLimits.searchQueryUTF8Bytes
        else { return .textResponse(id: id, code: -32602, message: "Invalid params") }
        let reply = client.search(project: project, query: query)
        guard reply.status == .ok, reply.validationFailure() == nil else {
            return .textResponse(id: id, code: -32603, message: "Search failed")
        }
        let records = reply.records.map { record in
            MCPJSON.object([
                ("project", .string(record.project)),
                ("name", .string(record.name)),
                ("kind", .string(searchKind(record.kind))),
            ])
        }
        return .result(id: id, result: .object([
            ("structuredContent", .object([
                ("records", .array(records)),
                ("truncated", .bool(reply.truncated)),
            ])),
            ("isError", .bool(false)),
        ]))
    }

    private func missingSecretResponse(id: MCPJSON, missing: VaultMissingSecret) -> MCPJSON {
        var nextActions: [MCPJSON] = []
        for action in missing.nextActions {
            nextActions.append(.string(action))
        }
        return .result(id: id, result: .object([
            ("structuredContent", .object([
                ("project", .string(missing.project)),
                ("recordName", .string(missing.recordName)),
                ("kind", .string(searchKind(missing.kind))),
                ("missing", .bool(missing.missing)),
                ("nextActions", .array(nextActions)),
            ])),
            ("isError", .bool(true)),
        ]))
    }

    private func searchKind(_ kind: VaultWireSecretKind?) -> String {
        switch kind {
        case .env: "env"
        case .apiKey: "apiKey"
        case .login: "login"
        case .note: "note"
        case nil: "invalid"
        }
    }

    private func validText(_ value: String, maximum: Int) -> Bool {
        !value.isEmpty && value.utf8.count <= maximum && value.utf8.allSatisfy {
            $0 < 0x80 && ($0 == 0x2d || $0 == 0x2e || $0 == 0x3a || $0 == 0x5f ||
                (0x30...0x39).contains($0) || (0x41...0x5a).contains($0) ||
                (0x61...0x7a).contains($0))
        }
    }
}

private enum MCPLineOutcome {
    case frame(Data)
    case invalid
}

private final class MCPLineDecoder {
    private let maximumBytes: Int
    private var pending: [UInt8] = []
    private var discarding = false

    init(maximumBytes: Int) {
        self.maximumBytes = maximumBytes
        pending.reserveCapacity(maximumBytes)
    }

    func push(_ input: Data) -> [MCPLineOutcome] {
        var outcomes: [MCPLineOutcome] = []
        for byte in input {
            if byte == 0x0a {
                outcomes.append(discarding ? .invalid : .frame(Data(pending)))
                pending.removeAll(keepingCapacity: true)
                discarding = false
                continue
            }
            if discarding { continue }
            if pending.count == maximumBytes {
                discarding = true
                pending.removeAll(keepingCapacity: true)
            } else {
                pending.append(byte)
            }
        }
        return outcomes
    }

    func finish() -> Bool {
        let invalid = discarding || !pending.isEmpty
        pending.removeAll()
        discarding = false
        return invalid
    }
}
