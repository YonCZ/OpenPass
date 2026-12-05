import Darwin
import Foundation
import VaultProtocol

var coreLimit = rlimit(rlim_cur: 0, rlim_max: 0)
setrlimit(RLIMIT_CORE, &coreLimit)

let client = XPCVaultClient(role: .native)
let processor = NativeHostProcessor(client: client)
let decoder = NativeFrameDecoder()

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
    for outcome in decoder.push(input) {
        let response: Data
        switch outcome {
        case .frame(let frame): response = processor.process(frame)
        case .invalid, .tooLarge, .truncated: response = NativeHostProcessor.error("invalid_request")
        }
        if !writeAll(STDOUT_FILENO, NativeHostProcessor.frame(response)) {
            fail()
        }
    }
    if count == 0 { break }
}

if decoder.finish() != nil,
   !writeAll(STDOUT_FILENO, NativeHostProcessor.frame(NativeHostProcessor.error("invalid_request"))) {
    fail()
}
client.close()
exit(0)
