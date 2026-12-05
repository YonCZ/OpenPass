import Foundation
import VaultProtocol

protocol CLIOutput: AnyObject {
    func writeOutput(_ data: Data)
    func writeError(_ text: String)
}

final class VaultCLIApplication {
    private let client: any VaultRemote
    private let secrets: any SecretReading
    private let output: any CLIOutput
    private let stdinIsTerminal: () -> Bool
    private let standardInputFileDescriptor: Int32

    init(
        client: any VaultRemote,
        secrets: any SecretReading,
        output: any CLIOutput,
        stdinIsTerminal: @escaping () -> Bool = { isatty(STDIN_FILENO) == 1 },
        standardInputFileDescriptor: Int32 = STDIN_FILENO
    ) {
        self.client = client
        self.secrets = secrets
        self.output = output
        self.stdinIsTerminal = stdinIsTerminal
        self.standardInputFileDescriptor = standardInputFileDescriptor
    }

    func run(arguments: [String], environment: [String: String]) -> Int32 {
        guard let command = Self.parse(arguments) else {
            fail("usage: vault init|status|lock|set <project> <key>|get <project> <key>|list <project>|remove <project> <key>")
            return 2
        }
        if case .initialize = command {
            fail("init unavailable: no production key provider is configured")
            return 1
        }
        if case .set = command, Self.rejectsSecretEnvironment(environment) {
            fail("secret environment variables are not supported")
            return 2
        }
        switch command {
        case .initialize:
            return 1
        case .status:
            return report(client.status(), successText: "vault ready")
        case .lock:
            return report(client.lock())
        case let .set(project, key):
            do {
                let data = try stdinIsTerminal()
                    ? secrets.readTerminal()
                    : secrets.readPiped(fileDescriptor: standardInputFileDescriptor)
                guard String(data: data, encoding: .utf8) != nil else {
                    fail("secret input must be valid UTF-8")
                    return 2
                }
                return report(client.set(project: project, key: key, value: data))
            } catch SecretInputError.limit {
                fail("secret input exceeds the size limit")
                return 2
            } catch {
                fail("could not read secret input")
                return 2
            }
        case let .get(project, key):
            let reply = client.get(project: project, key: key)
            guard let result = successfulOutput(reply, successText: nil) else { return 1 }
            if let secret = result.secret {
                output.writeOutput(secret)
            }
            return 0
        case let .list(project):
            let reply = client.list(project: project)
            guard let result = successfulOutput(reply, successText: nil) else { return 1 }
            for item in result.metadata {
                guard let kind = item.kind else {
                    fail("vault unavailable")
                    return 1
                }
                write("\(item.id.uuidString)\t\(item.key)\t\(kind.rawValue)\t\(item.revision)\n")
            }
            return 0
        case let .remove(project, key):
            return report(client.remove(project: project, key: key))
        }
    }

    static func rejectsSecretEnvironment(_ environment: [String: String]) -> Bool {
        environment.keys.contains { name in
            let name = name.uppercased()
            guard name.hasPrefix("VAULT") || name.hasPrefix("OPENPASS") else { return false }
            return ["SECRET", "VALUE", "TOKEN", "PASSWORD", "PASSPHRASE"].contains { name.contains($0) }
        }
    }

    private static func parse(_ arguments: [String]) -> Command? {
        guard let name = arguments.dropFirst().first else { return nil }
        let rest = arguments.dropFirst(2)
        switch name {
        case "init" where rest.isEmpty: return .initialize
        case "status" where rest.isEmpty: return .status
        case "lock" where rest.isEmpty: return .lock
        case "init", "status", "lock": return nil
        case "set" where rest.count == 2:
            let values = Array(rest)
            guard Self.validArguments(values) else { return nil }
            return .set(values[0], values[1])
        case "get" where rest.count == 2:
            let values = Array(rest)
            guard Self.validArguments(values) else { return nil }
            return .get(values[0], values[1])
        case "remove" where rest.count == 2:
            let values = Array(rest)
            guard Self.validArguments(values) else { return nil }
            return .remove(values[0], values[1])
        case "list" where rest.count == 1:
            let project = rest.first!
            guard !project.isEmpty, !rejectsValueOption(project) else { return nil }
            return .list(project)
        default: return nil
        }
    }

    private static func validArguments(_ values: [String]) -> Bool {
        values.allSatisfy { !$0.isEmpty && !rejectsValueOption($0) }
    }

    private static func rejectsValueOption(_ value: String) -> Bool {
        value == "--value" || value.hasPrefix("--value=")
    }

    private func report(_ reply: VaultReply, successText: String = "ok") -> Int32 {
        guard let result = successfulOutput(reply, successText: successText) else { return 1 }
        _ = result
        return 0
    }

    private func successfulOutput(_ reply: VaultReply, successText: String?) -> VaultReply? {
        guard reply.validationFailure() == nil, let status = reply.status else {
            fail("vault unavailable")
            return nil
        }
        if status == .ok {
            if let successText { write("\(successText)\n") }
            return reply
        }
        fail(Self.message(for: status))
        return nil
    }

    private func write(_ text: String) {
        output.writeOutput(Data(text.utf8))
    }

    private func fail(_ text: String) {
        output.writeError("\(text)\n")
    }

    private static func message(for status: VaultWireStatus) -> String {
        switch status {
        case .ok: "ok"
        case .locked: "vault is locked"
        case .reloadRequired: "vault requires reload"
        case .denied: "access denied"
        case .grantExpired: "grant expired"
        case .notFound: "record not found"
        case .invalidRequest: "invalid request"
        case .limitExceeded: "input too large"
        case .uiUnavailable: "UI unavailable"
        case .unavailable: "vault unavailable"
        case .conflict: "record conflict"
        }
    }

    private enum Command {
        case initialize
        case status
        case lock
        case set(String, String)
        case get(String, String)
        case list(String)
        case remove(String, String)
    }
}

final class StandardCLIOutput: CLIOutput, @unchecked Sendable {
    func writeOutput(_ data: Data) {
        try? FileHandle.standardOutput.write(contentsOf: data)
    }

    func writeError(_ text: String) {
        try? FileHandle.standardError.write(contentsOf: Data(text.utf8))
    }
}
