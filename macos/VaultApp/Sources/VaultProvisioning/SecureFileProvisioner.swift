import Darwin
import Foundation
import VaultProtocol

public struct SecureFileMutation: Equatable, Sendable {
    public let id: UUID
    public let revision: UInt64

    public init(id: UUID, revision: UInt64) {
        self.id = id
        self.revision = revision
    }
}

public enum SecureFileSaveAndUseResult: Equatable, Sendable {
    case full(mutation: SecureFileMutation, httpStatus: UInt16, body: String)
    case partial(mutation: SecureFileMutation, wireFailure: VaultWireStatus)
}

public struct SecureFileUseOnceResult: Equatable, Sendable {
    public let httpStatus: UInt16
    public let body: String

    public init(httpStatus: UInt16, body: String) {
        self.httpStatus = httpStatus
        self.body = body
    }
}

public protocol VitalAgentInjected: AnyObject {
    func prepareUseOnce(project: String, record: String) -> VaultWireStatus

    func injectedUseOnce(
        project: String,
        record: String,
        secretBytes: NSMutableData
    ) -> VaultAgentReply
}

public enum SecureFileProvisionError: Error, Equatable, Sendable {
    case invalidRequest
    case sourceUnavailable
    case unsafeSource
    case sourceTooLarge
    case invalidSecret
    case sourceReadFailed
    case cleanupFailed
    case vault(VaultWireStatus)
}

private enum SecureSourceFailure: Error {
    case unavailable
    case unsafe
    case tooLarge
    case readFailed
}

public final class SecureFileProvisioner {
    private let remote: any VaultRemote
    private let currentUserID: () -> uid_t
    private let unlinkFile: (String) -> Int32
    private let synchronizeParent: (String) -> Bool

    public convenience init(remote: any VaultRemote) {
        self.init(
            remote: remote,
            currentUserID: { getuid() },
            unlinkFile: { path in
                Darwin.unlink(path) == 0 ? 0 : errno
            },
            synchronizeParent: Self.synchronizeParentDirectory
        )
    }

    init(
        remote: any VaultRemote,
        currentUserID: @escaping () -> uid_t,
        unlinkFile: @escaping (String) -> Int32,
        synchronizeParent: @escaping (String) -> Bool
    ) {
        self.remote = remote
        self.currentUserID = currentUserID
        self.unlinkFile = unlinkFile
        self.synchronizeParent = synchronizeParent
    }

    public func provision(
        path: String,
        project: String,
        key: String
    ) -> Result<SecureFileMutation, SecureFileProvisionError> {
        withDeferredCleanup(path: path) {
            performProvision(path: path, project: project, key: key)
        }
    }

    public func saveAndUse(
        path: String,
        project: String,
        key: String,
        request: VaultAgentRequest
    ) -> Result<SecureFileSaveAndUseResult, SecureFileProvisionError> {
        if let failure = request.validationFailure() {
            return withDeferredCleanup(path: path) { .failure(.vault(failure)) }
        }
        switch provision(path: path, project: project, key: key) {
        case .failure(let error):
            return .failure(error)
        case .success(let mutation):
            return performSavedAgent(mutation: mutation, request: request)
        }
    }

    public func useOnce(
        path: String,
        project: String,
        key: String,
        injected: any VitalAgentInjected
    ) -> Result<SecureFileUseOnceResult, SecureFileProvisionError> {
        withDeferredCleanup(path: path) {
            performUseOnce(path: path, project: project, key: key, injected: injected)
        }
    }

    private func withDeferredCleanup<T>(
        path: String,
        operation: () -> Result<T, SecureFileProvisionError>
    ) -> Result<T, SecureFileProvisionError> {
        var outcome = Result<T, SecureFileProvisionError>.failure(.sourceReadFailed)
        do {
            defer {
                if !removeSource(at: path) { outcome = .failure(.cleanupFailed) }
            }
            outcome = operation()
        }
        return outcome
    }

    private func performSavedAgent(
        mutation: SecureFileMutation,
        request: VaultAgentRequest
    ) -> Result<SecureFileSaveAndUseResult, SecureFileProvisionError> {
        let reply = remote.agent(request)
        guard reply.validationFailure() == nil, let status = reply.status else {
            return .success(.partial(mutation: mutation, wireFailure: .invalidRequest))
        }
        guard status == .ok else {
            return .success(.partial(mutation: mutation, wireFailure: status))
        }
        return .success(.full(
            mutation: mutation,
            httpStatus: reply.httpStatus,
            body: reply.body
        ))
    }

    private func performUseOnce(
        path: String,
        project: String,
        key: String,
        injected: any VitalAgentInjected
    ) -> Result<SecureFileUseOnceResult, SecureFileProvisionError> {
        guard VaultKeyRequest(project: project, key: key).validationFailure() == nil else {
            return .failure(.invalidRequest)
        }
        let prepared = injected.prepareUseOnce(project: project, record: key)
        guard prepared == .ok else { return .failure(.vault(prepared)) }
        do {
            let buffer = try readSource(at: path)
            defer { erase(buffer) }
            guard NSString(
                bytes: buffer.bytes,
                length: buffer.length,
                encoding: String.Encoding.utf8.rawValue
            ) != nil else {
                return .failure(.invalidSecret)
            }
            let reply = injected.injectedUseOnce(
                project: project,
                record: key,
                secretBytes: buffer
            )
            defer { erase(buffer) }
            guard reply.validationFailure() == nil, let status = reply.status else {
                return .failure(.vault(.invalidRequest))
            }
            guard status == .ok else { return .failure(.vault(status)) }
            return .success(SecureFileUseOnceResult(
                httpStatus: reply.httpStatus,
                body: reply.body
            ))
        } catch SecureSourceFailure.unavailable {
            return .failure(.sourceUnavailable)
        } catch SecureSourceFailure.unsafe {
            return .failure(.unsafeSource)
        } catch SecureSourceFailure.tooLarge {
            return .failure(.sourceTooLarge)
        } catch {
            return .failure(.sourceReadFailed)
        }
    }

    private func performProvision(
        path: String,
        project: String,
        key: String
    ) -> Result<SecureFileMutation, SecureFileProvisionError> {
        guard VaultKeyRequest(project: project, key: key).validationFailure() == nil else {
            return .failure(.invalidRequest)
        }
        do {
            let buffer = try readSource(at: path)
            defer { erase(buffer) }
            guard NSString(
                bytes: buffer.bytes,
                length: buffer.length,
                encoding: String.Encoding.utf8.rawValue
            ) != nil else {
                return .failure(.invalidSecret)
            }
            let reply = remote.set(project: project, key: key, value: buffer as Data)
            guard reply.validationFailure() == nil, let status = reply.status else {
                return .failure(.vault(.invalidRequest))
            }
            guard status == .ok else { return .failure(.vault(status)) }
            guard let mutation = reply.mutation, reply.metadata.isEmpty else {
                return .failure(.vault(.invalidRequest))
            }
            return .success(SecureFileMutation(id: mutation.id, revision: mutation.revision))
        } catch SecureSourceFailure.unavailable {
            return .failure(.sourceUnavailable)
        } catch SecureSourceFailure.unsafe {
            return .failure(.unsafeSource)
        } catch SecureSourceFailure.tooLarge {
            return .failure(.sourceTooLarge)
        } catch {
            return .failure(.sourceReadFailed)
        }
    }

    private func readSource(at path: String) throws -> NSMutableData {
        guard !path.isEmpty, !path.utf8.contains(0) else { throw SecureSourceFailure.unavailable }
        var pathInfo = Darwin.stat()
        guard lstat(path, &pathInfo) == 0 else {
            if errno == ENOENT || errno == ENOTDIR { throw SecureSourceFailure.unavailable }
            throw SecureSourceFailure.unsafe
        }
        try validate(pathInfo)
        let descriptor = Darwin.open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard descriptor >= 0 else {
            if errno == ENOENT || errno == ENOTDIR { throw SecureSourceFailure.unavailable }
            throw SecureSourceFailure.unsafe
        }
        defer { _ = Darwin.close(descriptor) }
        var descriptorInfo = Darwin.stat()
        guard fstat(descriptor, &descriptorInfo) == 0 else { throw SecureSourceFailure.readFailed }
        guard sameFile(pathInfo, descriptorInfo) else { throw SecureSourceFailure.unsafe }
        try validate(descriptorInfo)
        let length = Int(descriptorInfo.st_size)
        guard let buffer = NSMutableData(length: length) else { throw SecureSourceFailure.readFailed }
        do {
            var offset = 0
            while offset < length {
                let count = Darwin.read(
                    descriptor,
                    buffer.mutableBytes.advanced(by: offset),
                    length - offset
                )
                if count < 0 {
                    if errno == EINTR { continue }
                    throw SecureSourceFailure.readFailed
                }
                guard count > 0 else { throw SecureSourceFailure.readFailed }
                offset += count
            }
            var extra: UInt8 = 0
            while true {
                let count = Darwin.read(descriptor, &extra, 1)
                if count < 0, errno == EINTR { continue }
                guard count >= 0 else { throw SecureSourceFailure.readFailed }
                guard count == 0 else { throw SecureSourceFailure.tooLarge }
                break
            }
            extra = 0
            var finalInfo = Darwin.stat()
            guard fstat(descriptor, &finalInfo) == 0 else { throw SecureSourceFailure.readFailed }
            guard sameFile(descriptorInfo, finalInfo), finalInfo.st_size == descriptorInfo.st_size else {
                throw SecureSourceFailure.unsafe
            }
            try validate(finalInfo)
            return buffer
        } catch {
            erase(buffer)
            throw error
        }
    }

    private func validate(_ info: Darwin.stat) throws {
        let type = info.st_mode & mode_t(S_IFMT)
        let permissions = info.st_mode & 0o777
        let special = info.st_mode & 0o7000
        guard type == mode_t(S_IFREG), info.st_uid == currentUserID(), info.st_nlink == 1 else {
            throw SecureSourceFailure.unsafe
        }
        guard special == 0, permissions == 0o400 || permissions == 0o600 else {
            throw SecureSourceFailure.unsafe
        }
        guard info.st_size >= 0 else { throw SecureSourceFailure.unsafe }
        guard info.st_size <= off_t(VaultWireLimits.secretBytes) else {
            throw SecureSourceFailure.tooLarge
        }
    }

    private func sameFile(_ first: Darwin.stat, _ second: Darwin.stat) -> Bool {
        first.st_dev == second.st_dev && first.st_ino == second.st_ino
    }

    private func erase(_ buffer: NSMutableData) {
        buffer.resetBytes(in: NSRange(location: 0, length: buffer.length))
        buffer.length = 0
    }

    private func removeSource(at path: String) -> Bool {
        guard !path.utf8.contains(0) else { return false }
        let result = unlinkFile(path)
        guard result == 0 || result == ENOENT else { return false }
        guard result == 0 else { return true }
        return synchronizeParent(path)
    }

    private static func synchronizeParentDirectory(of path: String) -> Bool {
        let parent = (path as NSString).deletingLastPathComponent
        let directory = parent.isEmpty ? "." : parent
        let descriptor = Darwin.open(directory, O_RDONLY | O_CLOEXEC)
        guard descriptor >= 0 else { return false }
        defer { _ = Darwin.close(descriptor) }
        var info = Darwin.stat()
        guard fstat(descriptor, &info) == 0,
              (info.st_mode & mode_t(S_IFMT)) == mode_t(S_IFDIR),
              fsync(descriptor) == 0
        else { return false }
        return true
    }
}
