import Darwin
import Foundation
import VaultProtocol

var coreLimit = rlimit(rlim_cur: 0, rlim_max: 0)
setrlimit(RLIMIT_CORE, &coreLimit)

let client = XPCVaultClient(role: .mcp)
let server = MCPServer(client: client)

func writeAll(_ fileDescriptor: Int32, _ data: Data) -> Bool {
    data.withUnsafeBytes { bytes in
        var written = 0
        while written < bytes.count {
            let result = Darwin.write(
                fileDescriptor,
                bytes.baseAddress!.advanced(by: written),
                bytes.count - written
            )
            if result > 0 {
                written += result
            } else if result < 0 && errno == EINTR {
                continue
            } else {
                return false
            }
        }
        return true
    }
}

func fail() -> Never {
    _ = writeAll(STDERR_FILENO, Data("stdio failure\n".utf8))
    client.close()
    exit(1)
}

while true {
    let buffer = UnsafeMutablePointer<UInt8>.allocate(capacity: 8_192)
    let count = Darwin.read(STDIN_FILENO, buffer, 8_192)
    if count < 0 && errno == EINTR {
        buffer.deallocate()
        continue
    }
    guard count >= 0 else {
        buffer.deallocate()
        fail()
    }
    let input = Data(bytes: buffer, count: count)
    buffer.deallocate()
    for response in server.process(input) where !writeAll(STDOUT_FILENO, response) {
        fail()
    }
    if count == 0 { break }
}
for response in server.finish() where !writeAll(STDOUT_FILENO, response) {
    fail()
}
client.close()
exit(0)
