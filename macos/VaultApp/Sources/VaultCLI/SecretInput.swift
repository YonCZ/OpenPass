@preconcurrency import Darwin
@preconcurrency import Foundation
import VaultProtocol

protocol SecretReading {
    func readPiped(fileDescriptor: Int32) throws -> Data
    func readTerminal() throws -> Data
}

enum SecretInputError: Error {
    case io
    case limit
}

final class FDSecretReader: SecretReading {
    func readPiped(fileDescriptor: Int32) throws -> Data {
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 16 * 1_024)
        while true {
            let count = buffer.withUnsafeMutableBytes { bytes in
                Darwin.read(fileDescriptor, bytes.baseAddress, bytes.count)
            }
            if count == 0 { return data }
            if count < 0 {
                if errno == EINTR { continue }
                throw SecretInputError.io
            }
            data.append(contentsOf: buffer.prefix(count))
            if data.count > VaultWireLimits.secretBytes { throw SecretInputError.limit }
        }
    }

    func readTerminal() throws -> Data {
        let descriptor = open("/dev/tty", O_RDONLY)
        guard descriptor >= 0 else { throw SecretInputError.io }
        defer { close(descriptor) }
        return try readNoEcho(fileDescriptor: descriptor)
    }

    func readNoEcho(
        fileDescriptor: Int32,
        limit: Int = VaultWireLimits.secretBytes
    ) throws -> Data {
        var original = termios()
        guard tcgetattr(fileDescriptor, &original) == 0 else { throw SecretInputError.io }
        var hidden = original
        hidden.c_lflag &= ~tcflag_t(ECHO)
        hidden.c_lflag &= ~tcflag_t(ECHONL)
        guard tcsetattr(fileDescriptor, TCSAFLUSH, &hidden) == 0 else { throw SecretInputError.io }
        var restored = false
        defer {
            if !restored { tcsetattr(fileDescriptor, TCSANOW, &original) }
        }
        var data = Data()
        while true {
            var byte: UInt8 = 0
            let count = Darwin.read(fileDescriptor, &byte, 1)
            if count < 0 {
                if errno == EINTR { continue }
                throw SecretInputError.io
            }
            if count == 0 || byte == UInt8(ascii: "\n") { break }
            data.append(byte)
            if data.count > limit { throw SecretInputError.limit }
        }
        guard tcsetattr(fileDescriptor, TCSANOW, &original) == 0 else { throw SecretInputError.io }
        restored = true
        return data
    }
}
