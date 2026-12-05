import Foundation
import VaultProtocol

let client = XPCVaultClient(role: .native)
let processor = NativeHostProcessor(client: client)
let decoder = NativeFrameDecoder()
let input = FileHandle.standardInput
let output = FileHandle.standardOutput

while true {
    let data = input.availableData
    if data.isEmpty { break }
    for outcome in decoder.push(data) {
        let response: Data
        switch outcome {
        case .frame(let frame): response = processor.process(frame)
        case .invalid, .tooLarge, .truncated: response = NativeHostProcessor.error("invalid_request")
        }
        try? output.write(contentsOf: NativeHostProcessor.frame(response))
    }
}

if decoder.finish() != nil {
    try? output.write(contentsOf: NativeHostProcessor.frame(NativeHostProcessor.error("invalid_request")))
}
client.close()
