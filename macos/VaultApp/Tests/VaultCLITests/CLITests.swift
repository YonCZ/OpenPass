import Darwin
import Foundation
import Testing
import VaultProtocol
@testable import VaultCLI

private final class MockRemote: VaultRemote {
    var setReply = VaultReply(status: .ok)
    var getReply = VaultReply(status: .notFound)
    var listReply = VaultReply(status: .ok)
    var calls: [String] = []
    var receivedSecret: Data?

    func status() -> VaultReply {
        calls.append("status")
        return VaultReply(status: .ok)
    }

    func lock() -> VaultReply {
        calls.append("lock")
        return VaultReply(status: .ok)
    }

    func set(project: String, key: String, value: Data) -> VaultReply {
        calls.append("set")
        receivedSecret = value
        return setReply
    }

    func get(project: String, key: String) -> VaultReply {
        calls.append("get")
        return getReply
    }

    func list(project: String) -> VaultReply {
        calls.append("list")
        return listReply
    }

    func remove(project: String, key: String) -> VaultReply {
        calls.append("remove")
        return VaultReply(status: .ok)
    }

    func agent(
        service: String,
        operation: String,
        arguments: [String: String],
        body: String?
    ) -> VaultAgentReply {
        VaultAgentReply(status: .unavailable)
    }
}

private final class MockSecrets: SecretReading {
    var pipedCalls = 0
    var terminalCalls = 0
    var data = Data()

    func readPiped(fileDescriptor: Int32) throws -> Data {
        pipedCalls += 1
        return data
    }

    func readTerminal() throws -> Data {
        terminalCalls += 1
        return data
    }
}

private final class CapturedOutput: CLIOutput {
    var output = Data()
    var errors = ""

    func writeOutput(_ data: Data) {
        output.append(data)
    }

    func writeError(_ text: String) {
        errors += text
    }
}

@Test
func valueArgumentsExtraValuesAndSecretEnvironmentAreRejectedBeforeReading() {
    let remote = MockRemote()
    let secrets = MockSecrets()
    let output = CapturedOutput()
    let app = VaultCLIApplication(client: remote, secrets: secrets, output: output)
    #expect(app.run(
        arguments: ["vault", "set", "acme", "TOKEN", "--value", "forbidden"],
        environment: [:]
    ) == 2)
    #expect(app.run(arguments: ["vault", "set", "--value", "TOKEN"], environment: [:]) == 2)
    #expect(app.run(arguments: ["vault", "set", "acme", "TOKEN", "extra"], environment: [:]) == 2)
    #expect(app.run(
        arguments: ["vault", "set", "acme", "TOKEN"],
        environment: ["VAULT_VALUE": "forbidden"]
    ) == 2)
    #expect(secrets.pipedCalls == 0)
    #expect(secrets.terminalCalls == 0)
    #expect(remote.calls.isEmpty)
    #expect(!output.errors.contains("forbidden"))
}

@Test
func pipedSetKeepsCanaryOutOfArgumentsEnvironmentAndDiagnostics() throws {
    let canary = "OPENPASS-CLI-CANARY-08f891b3"
    let remote = MockRemote()
    let output = CapturedOutput()
    var descriptors: [Int32] = [0, 0]
    #expect(pipe(&descriptors) == 0)
    let readFD = descriptors[0]
    let writeFD = descriptors[1]
    let input = Data(canary.utf8)
    input.withUnsafeBytes { bytes in
        #expect(Darwin.write(writeFD, bytes.baseAddress, bytes.count) == bytes.count)
    }
    close(writeFD)
    let app = VaultCLIApplication(
        client: remote,
        secrets: FDSecretReader(),
        output: output,
        stdinIsTerminal: { false },
        standardInputFileDescriptor: readFD
    )
    let arguments = ["vault", "set", "acme", "TOKEN"]
    let environment = ["PATH": "/usr/bin"]
    let result = app.run(arguments: arguments, environment: environment)
    close(readFD)
    #expect(result == 0)
    #expect(remote.receivedSecret == input)
    #expect(!arguments.joined(separator: " ").contains(canary))
    #expect(!String(describing: environment).contains(canary))
    #expect(!String(decoding: output.output, as: UTF8.self).contains(canary))
    #expect(!output.errors.contains(canary))
}

@Test
func noEchoTTYInputIsBoundedAndRestoresTerminalFlags() throws {
    var master: Int32 = -1
    var slave: Int32 = -1
    #expect(openpty(&master, &slave, nil, nil, nil) == 0)
    defer {
        close(master)
        close(slave)
    }
    var original = termios()
    #expect(tcgetattr(slave, &original) == 0)
    original.c_lflag |= tcflag_t(ECHO)
    #expect(tcsetattr(slave, TCSANOW, &original) == 0)

    let canary = "OPENPASS-TTY-CANARY-f4d12e10"
    let terminal = slave
    let result = TTYResult()
    DispatchQueue.global().async {
        do {
            result.data = try FDSecretReader().readNoEcho(fileDescriptor: terminal)
        } catch {
            result.failure = error
        }
        result.done.signal()
    }
    usleep(50_000)
    var hidden = termios()
    #expect(tcgetattr(slave, &hidden) == 0)
    #expect(hidden.c_lflag & tcflag_t(ECHO) == 0)
    let input = Data("\(canary)\n".utf8)
    input.withUnsafeBytes { bytes in
        #expect(Darwin.write(master, bytes.baseAddress, bytes.count) == bytes.count)
    }
    #expect(result.done.wait(timeout: .now() + 2) == .success)
    #expect(result.data == Data(canary.utf8))
    var restored = termios()
    #expect(tcgetattr(slave, &restored) == 0)
    #expect(restored.c_lflag & tcflag_t(ECHO) != 0)

    let failed = TTYResult()
    DispatchQueue.global().async {
        do {
            failed.data = try FDSecretReader().readNoEcho(fileDescriptor: terminal, limit: 4)
        } catch {
            failed.failure = error
        }
        failed.done.signal()
    }
    usleep(50_000)
    let oversized = Data("abcde\n".utf8)
    oversized.withUnsafeBytes { bytes in
        #expect(Darwin.write(master, bytes.baseAddress, bytes.count) == bytes.count)
    }
    #expect(failed.done.wait(timeout: .now() + 2) == .success)
    #expect(failed.failure is SecretInputError)
    #expect(tcgetattr(slave, &restored) == 0)
    #expect(restored.c_lflag & tcflag_t(ECHO) != 0)
}

@Test
func boundedPipeReaderRejectsOversizedSecrets() throws {
    var descriptors: [Int32] = [0, 0]
    #expect(pipe(&descriptors) == 0)
    let readFD = descriptors[0]
    let writeFD = descriptors[1]
    defer { close(readFD) }
    let writer = PipeWriter()
    DispatchQueue.global().async {
        writer.write(fileDescriptor: writeFD)
    }
    #expect(throws: SecretInputError.limit) {
        _ = try FDSecretReader().readPiped(fileDescriptor: readFD)
    }
    writer.done.wait()
}

@Test
func initAndDeniedRepliesExposeOnlyFixedMessages() {
    let canary = "OPENPASS-DENIED-CANARY-25b7d63a"
    let remote = MockRemote()
    remote.setReply = VaultReply(status: .denied)
    let secrets = MockSecrets()
    secrets.data = Data(canary.utf8)
    let output = CapturedOutput()
    let app = VaultCLIApplication(
        client: remote,
        secrets: secrets,
        output: output,
        stdinIsTerminal: { false }
    )
    #expect(app.run(arguments: ["vault", "init"], environment: [:]) == 1)
    #expect(output.errors.contains("no production key provider"))
    output.errors = ""
    #expect(app.run(arguments: ["vault", "set", "acme", "TOKEN"], environment: [:]) == 1)
    #expect(output.errors == "access denied\n")
    #expect(!output.errors.contains(canary))
    #expect(!String(decoding: output.output, as: UTF8.self).contains(canary))
}

@Test
func getReturnsOnlyScopedSecretBytesAndListReturnsMetadata() {
    let canary = "requested-secret-output"
    let remote = MockRemote()
    remote.getReply = VaultReply(status: .ok, secret: Data(canary.utf8))
    remote.listReply = VaultReply(status: .ok, metadata: [VaultMetadata(
        id: UUID(),
        project: "acme",
        key: "TOKEN",
        kind: .apiKey,
        url: nil,
        username: nil,
        modified: 100,
        revision: 1
    )])
    let output = CapturedOutput()
    let app = VaultCLIApplication(client: remote, secrets: MockSecrets(), output: output)
    #expect(app.run(arguments: ["vault", "get", "acme", "TOKEN"], environment: [:]) == 0)
    #expect(output.output == Data(canary.utf8))
    output.output = Data()
    #expect(app.run(arguments: ["vault", "list", "acme"], environment: [:]) == 0)
    let listed = String(decoding: output.output, as: UTF8.self)
    #expect(listed.contains("TOKEN"))
    #expect(!listed.contains(canary))
}

private final class PipeWriter: @unchecked Sendable {
    let done = DispatchSemaphore(value: 0)

    func write(fileDescriptor: Int32) {
        let block = Data(repeating: 65, count: 16 * 1_024)
        for _ in 0...256 {
            let result = block.withUnsafeBytes { bytes in
                Darwin.write(fileDescriptor, bytes.baseAddress, bytes.count)
            }
            if result < 0 { break }
        }
        close(fileDescriptor)
        done.signal()
    }
}

private final class TTYResult: @unchecked Sendable {
    let done = DispatchSemaphore(value: 0)
    var data: Data?
    var failure: (any Error)?
}
