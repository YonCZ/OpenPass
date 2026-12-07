import Foundation

struct MCPJSONField {
    let name: String
    let value: MCPJSON
}

indirect enum MCPJSON: @unchecked Sendable {
    case fields([MCPJSONField])
    case array([MCPJSON])
    case string(String)
    case number(String)
    case bool(Bool)
    case null

    static func object(_ fields: [(String, MCPJSON)]) -> MCPJSON {
        .fields(fields.map { MCPJSONField(name: $0.0, value: $0.1) })
    }

    static func == (left: MCPJSON, right: MCPJSON) -> Bool {
        switch (left, right) {
        case (.fields(let left), .fields(let right)):
            return left.count == right.count && zip(left, right).allSatisfy {
                $0.name == $1.name && $0.value == $1.value
            }
        case (.array(let left), .array(let right)):
            return left.count == right.count && zip(left, right).allSatisfy {
                $0 == $1
            }
        case (.string(let left), .string(let right)):
            return left == right
        case (.number(let left), .number(let right)):
            return left == right
        case (.bool(let left), .bool(let right)):
            return left == right
        case (.null, .null):
            return true
        default:
            return false
        }
    }

    var object: [(String, MCPJSON)]? {
        guard case .fields(let fields) = self else { return nil }
        return fields.map { ($0.name, $0.value) }
    }

    var string: String? {
        guard case .string(let value) = self else { return nil }
        return value
    }

    func field(_ name: String) -> MCPJSON? {
        object?.first { $0.0 == name }?.1
    }

    func hasExactFields(allowed: Set<String>, required: Set<String> = []) -> Bool {
        guard let fields = object else { return false }
        let names = Set(fields.map(\.0))
        return names.isSubset(of: allowed) && required.isSubset(of: names) && names.count == fields.count
    }

    var isEmptyObject: Bool {
        object?.isEmpty == true
    }

    static func textResponse(id: MCPJSON?, code: Int, message: String) -> MCPJSON {
        .object([
            ("jsonrpc", .string("2.0")),
            ("id", id ?? .null),
            ("error", .object([
                ("code", .number(String(code))),
                ("message", .string(message)),
            ])),
        ])
    }

    static func result(id: MCPJSON, result: MCPJSON) -> MCPJSON {
        .object([
            ("jsonrpc", .string("2.0")),
            ("id", id),
            ("result", result),
        ])
    }

    func encodedLine() -> Data {
        var output = Data()
        appendJSON(self, to: &output)
        output.append(0x0a)
        return output
    }

    private func appendJSON(_ value: MCPJSON, to output: inout Data) {
        switch value {
        case .fields(let fields):
            output.append(0x7b)
            for (index, field) in fields.enumerated() {
                if index != 0 { output.append(0x2c) }
                appendString(field.name, to: &output)
                output.append(0x3a)
                appendJSON(field.value, to: &output)
            }
            output.append(0x7d)
        case .array(let items):
            output.append(0x5b)
            for (index, item) in items.enumerated() {
                if index != 0 { output.append(0x2c) }
                appendJSON(item, to: &output)
            }
            output.append(0x5d)
        case .string(let value):
            appendString(value, to: &output)
        case .number(let value):
            output.append(contentsOf: value.utf8)
        case .bool(let value):
            output.append(contentsOf: (value ? "true" : "false").utf8)
        case .null:
            output.append(contentsOf: "null".utf8)
        }
    }

    private func appendString(_ value: String, to output: inout Data) {
        output.append(0x22)
        for scalar in value.unicodeScalars {
            switch scalar {
            case "\"": output.append(contentsOf: "\\\"".utf8)
            case "\\": output.append(contentsOf: "\\\\".utf8)
            case Unicode.Scalar(0x08)!: output.append(contentsOf: "\\b".utf8)
            case Unicode.Scalar(0x0c)!: output.append(contentsOf: "\\f".utf8)
            case "\n": output.append(contentsOf: "\\n".utf8)
            case "\r": output.append(contentsOf: "\\r".utf8)
            case "\t": output.append(contentsOf: "\\t".utf8)
            default:
                if scalar.value < 0x20 {
                    let encoded = String(format: "\\u%04X", scalar.value)
                    output.append(contentsOf: encoded.utf8)
                } else {
                    output.append(contentsOf: String(scalar).utf8)
                }
            }
        }
        output.append(0x22)
    }
}

extension MCPJSON: Equatable {}

struct MCPJSONParseFailure: Error {}

struct MCPJSONParser {
    private let bytes: [UInt8]
    private var index = 0

    init(_ data: Data) {
        bytes = Array(data)
    }

    mutating func parse() throws -> MCPJSON {
        skipWhitespace()
        let value = try parseValue(depth: 0)
        skipWhitespace()
        guard index == bytes.count else { throw MCPJSONParseFailure() }
        return value
    }

    private mutating func parseValue(depth: Int) throws -> MCPJSON {
        guard depth <= 40, let byte = current else { throw MCPJSONParseFailure() }
        switch byte {
        case 0x7b: return try parseObject(depth: depth + 1)
        case 0x5b: return try parseArray(depth: depth + 1)
        case 0x22: return .string(try parseString())
        case 0x74:
            try literal("true")
            return .bool(true)
        case 0x66:
            try literal("false")
            return .bool(false)
        case 0x6e:
            try literal("null")
            return .null
        case 0x2d, 0x30...0x39:
            return .number(try parseNumber())
        default:
            throw MCPJSONParseFailure()
        }
    }

    private mutating func parseObject(depth: Int) throws -> MCPJSON {
        index += 1
        skipWhitespace()
        var fields: [(String, MCPJSON)] = []
        var names = Set<String>()
        if consume(0x7d) { return .object(fields) }
        while true {
            guard current == 0x22 else { throw MCPJSONParseFailure() }
            let name = try parseString()
            guard names.insert(name).inserted else { throw MCPJSONParseFailure() }
            skipWhitespace()
            try require(0x3a)
            skipWhitespace()
            fields.append((name, try parseValue(depth: depth)))
            skipWhitespace()
            if consume(0x7d) { return .object(fields) }
            try require(0x2c)
            skipWhitespace()
        }
    }

    private mutating func parseArray(depth: Int) throws -> MCPJSON {
        index += 1
        skipWhitespace()
        var values: [MCPJSON] = []
        if consume(0x5d) { return .array(values) }
        while true {
            values.append(try parseValue(depth: depth))
            skipWhitespace()
            if consume(0x5d) { return .array(values) }
            try require(0x2c)
            skipWhitespace()
        }
    }

    private mutating func parseString() throws -> String {
        try require(0x22)
        var output: [UInt8] = []
        while let byte = current {
            index += 1
            switch byte {
            case 0x22:
                guard let value = String(bytes: output, encoding: .utf8) else {
                    throw MCPJSONParseFailure()
                }
                return value
            case 0x5c:
                try parseEscape(into: &output)
            case 0x00...0x1f:
                throw MCPJSONParseFailure()
            default:
                output.append(byte)
            }
        }
        throw MCPJSONParseFailure()
    }

    private mutating func parseEscape(into output: inout [UInt8]) throws {
        guard let escaped = current else { throw MCPJSONParseFailure() }
        index += 1
        switch escaped {
        case 0x22, 0x5c, 0x2f: output.append(escaped)
        case 0x62: output.append(0x08)
        case 0x66: output.append(0x0c)
        case 0x6e: output.append(0x0a)
        case 0x72: output.append(0x0d)
        case 0x74: output.append(0x09)
        case 0x75:
            let first = try parseHex()
            let scalar: UInt32
            if (0xd800...0xdbff).contains(first) {
                try require(0x5c)
                try require(0x75)
                let second = try parseHex()
                guard (0xdc00...0xdfff).contains(second) else { throw MCPJSONParseFailure() }
                scalar = 0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00)
            } else {
                guard !(0xdc00...0xdfff).contains(first) else { throw MCPJSONParseFailure() }
                scalar = first
            }
            guard let value = Unicode.Scalar(scalar) else { throw MCPJSONParseFailure() }
            output.append(contentsOf: String(value).utf8)
        default:
            throw MCPJSONParseFailure()
        }
    }

    private mutating func parseHex() throws -> UInt32 {
        var result: UInt32 = 0
        for _ in 0..<4 {
            guard let byte = current else { throw MCPJSONParseFailure() }
            index += 1
            let value: UInt32
            switch byte {
            case 0x30...0x39: value = UInt32(byte - 0x30)
            case 0x41...0x46: value = UInt32(byte - 0x41) + 10
            case 0x61...0x66: value = UInt32(byte - 0x61) + 10
            default: throw MCPJSONParseFailure()
            }
            result = result << 4 | value
        }
        return result
    }

    private mutating func parseNumber() throws -> String {
        let start = index
        _ = consume(0x2d)
        if consume(0x30) {
            if let byte = current, (0x30...0x39).contains(byte) { throw MCPJSONParseFailure() }
        } else {
            try digits(required: true)
        }
        if consume(0x2e) {
            try digits(required: true)
        }
        if current == 0x65 || current == 0x45 {
            index += 1
            if current == 0x2b || current == 0x2d { index += 1 }
            try digits(required: true)
        }
        guard let value = String(bytes: bytes[start..<index], encoding: .utf8) else {
            throw MCPJSONParseFailure()
        }
        return value
    }

    private mutating func digits(required: Bool) throws {
        let start = index
        while let byte = current, (0x30...0x39).contains(byte) {
            index += 1
        }
        if required && start == index { throw MCPJSONParseFailure() }
    }

    private mutating func literal(_ text: String) throws {
        for byte in text.utf8 {
            try require(byte)
        }
    }

    private mutating func skipWhitespace() {
        while let byte = current, [0x20, 0x09, 0x0a, 0x0d].contains(byte) {
            index += 1
        }
    }

    private var current: UInt8? {
        index < bytes.count ? bytes[index] : nil
    }

    private mutating func consume(_ expected: UInt8) -> Bool {
        guard current == expected else { return false }
        index += 1
        return true
    }

    @discardableResult
    private mutating func require(_ expected: UInt8) throws -> UInt8 {
        guard consume(expected) else { throw MCPJSONParseFailure() }
        return expected
    }
}
