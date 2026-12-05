import Darwin
import Foundation
import VaultProtocol

enum NativeFrameOutcome: Equatable {
    case frame(Data)
    case invalid
    case tooLarge
    case truncated
}

final class NativeFrameDecoder {
    static let maximumBytes = 256 * 1_024

    private enum State {
        case header
        case body(Int)
        case discard(UInt64)
    }

    private var state = State.header
    private var bytes: [UInt8] = []

    func push(_ input: Data) -> [NativeFrameOutcome] {
        var outcomes: [NativeFrameOutcome] = []
        for byte in input {
            switch state {
            case .header:
                bytes.append(byte)
                if bytes.count == 4 {
                    let length = UInt32(bytes[0]) |
                        UInt32(bytes[1]) << 8 |
                        UInt32(bytes[2]) << 16 |
                        UInt32(bytes[3]) << 24
                    bytes.removeAll(keepingCapacity: false)
                    if length == 0 {
                        outcomes.append(.invalid)
                    } else if length > Self.maximumBytes {
                        outcomes.append(.tooLarge)
                        state = .discard(UInt64(length))
                    } else {
                        bytes.reserveCapacity(Int(length))
                        state = .body(Int(length))
                    }
                }
            case .body(let length):
                bytes.append(byte)
                if bytes.count == length {
                    outcomes.append(.frame(Data(bytes)))
                    bytes.removeAll(keepingCapacity: false)
                    state = .header
                }
            case .discard(let remaining):
                if remaining == 1 {
                    state = .header
                } else {
                    state = .discard(remaining - 1)
                }
            }
        }
        return outcomes
    }

    func finish() -> NativeFrameOutcome? {
        defer {
            bytes.removeAll(keepingCapacity: false)
            state = .header
        }
        switch state {
        case .header where bytes.isEmpty: return nil
        default: return .truncated
        }
    }
}

func writeAll(
    _ data: Data,
    operation: (UnsafeRawPointer, Int) -> Int
) -> Bool {
    data.withUnsafeBytes { bytes in
        var written = 0
        while written < bytes.count {
            let remaining = bytes.count - written
            let result = operation(bytes.baseAddress!.advanced(by: written), remaining)
            if result > 0, result <= remaining {
                written += result
            } else if result == -EINTR {
                continue
            } else {
                return false
            }
        }
        return true
    }
}

func writeAll(_ fileDescriptor: Int32, _ data: Data) -> Bool {
    writeAll(data) { buffer, count in
        let result = Darwin.write(fileDescriptor, buffer, count)
        return result >= 0 ? result : Int(-errno)
    }
}

struct NativeHostProcessor {
    static let maximumFrameBytes = 1_048_576
    static let maximumPayloadBytes = maximumFrameBytes - 4
    private static let limitExceededError = Data(#"{"error":"limit_exceeded","ok":false}"#.utf8)
    private static let unavailableError = Data(#"{"error":"unavailable","ok":false}"#.utf8)

    private let client: any VaultNativeRemote

    init(client: any VaultNativeRemote) {
        self.client = client
    }

    func process(_ frame: Data) -> Data {
        guard String(data: frame, encoding: .utf8) != nil,
              let value = try? JSONSerialization.jsonObject(with: frame),
              let request = value as? [String: Any],
              let method = request["method"] as? String else {
            return Self.error("invalid_request")
        }
        switch method {
        case "candidates":
            guard Set(request.keys) == Set(["method", "origin"]),
                  let origin = request["origin"] as? String,
                  !origin.isEmpty, origin.utf8.count <= VaultWireLimits.browserOriginUTF8Bytes else {
                return Self.error("invalid_request")
            }
            let reply = client.candidates(origin: origin)
            guard reply.validationFailure() == nil else { return Self.error("unavailable") }
            guard reply.status == .ok else { return Self.error(Self.errorName(reply.status)) }
            let candidates = reply.candidates.map {
                [
                    "ticket": $0.ticket.uuidString,
                    "id": $0.id.uuidString,
                    "name": $0.name,
                    "username": $0.username
                ]
            }
            return Self.encode(["ok": true, "candidates": candidates])
        case "fetch":
            guard Set(request.keys) == Set(["method", "ticket", "id"]),
                  let ticketText = request["ticket"] as? String,
                  let idText = request["id"] as? String,
                  let ticket = UUID(uuidString: ticketText),
                  let id = UUID(uuidString: idText) else {
                return Self.error("invalid_request")
            }
            let reply = client.selectedLogin(ticket: ticket, id: id)
            guard reply.validationFailure() == nil else { return Self.error("unavailable") }
            guard reply.status == .ok, let password = reply.password,
                  let password = String(data: password, encoding: .utf8) else {
                return Self.error(Self.errorName(reply.status))
            }
            return Self.encode(["ok": true, "password": password])
        default:
            return Self.error("invalid_request")
        }
    }

    static func error(_ name: String) -> Data {
        encode(["ok": false, "error": name])
    }

    static func frame(_ payload: Data) -> Data {
        let boundedPayload = payload.count <= maximumPayloadBytes ? payload : limitExceededError
        var output = Data(capacity: 4 + boundedPayload.count)
        var length = UInt32(boundedPayload.count).littleEndian
        withUnsafeBytes(of: &length) { output.append(contentsOf: $0) }
        output.append(boundedPayload)
        return output
    }

    private static func errorName(_ status: VaultWireStatus?) -> String {
        switch status {
        case .locked: "locked"
        case .denied, .grantExpired: "denied"
        case .notFound: "not_found"
        case .invalidRequest, .limitExceeded: "invalid_request"
        default: "unavailable"
        }
    }

    private static func encode(_ object: [String: Any]) -> Data {
        guard JSONSerialization.isValidJSONObject(object),
              let data = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]) else {
            return unavailableError
        }
        return data.count <= maximumPayloadBytes ? data : limitExceededError
    }
}
