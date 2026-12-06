import Darwin
import Foundation
import Testing
import VaultProtocol
@testable import VaultProvisioning

private let fixtureBytes = Data("OPENPASS-PROVISIONING-FIXTURE-8e70ab42".utf8)
private let fixtureMutation = VaultMutation(
    id: UUID(uuidString: "5A18ECA5-C89F-40B1-91AA-82BB333309F4")!,
    revision: 37
)

private final class ProvisioningRemote: VaultRemote {
    var reply = VaultReply(status: .ok, mutation: fixtureMutation)
    var setCalls = 0
    var unexpectedCalls = 0
    var receivedProjects: [String] = []
    var receivedKeys: [String] = []
    var receivedValues: [Data] = []

    func status() -> VaultReply {
        unexpectedCalls += 1
        return VaultReply(status: .unavailable)
    }

    func lock() -> VaultReply {
        unexpectedCalls += 1
        return VaultReply(status: .unavailable)
    }

    func set(project: String, key: String, value: Data) -> VaultReply {
        setCalls += 1
        receivedProjects.append(project)
        receivedKeys.append(key)
        receivedValues.append(value)
        return reply
    }

    func remove(project: String, key: String) -> VaultReply {
        unexpectedCalls += 1
        return VaultReply(status: .denied)
    }

    func search(project: String, query: String) -> VaultSearchReply {
        unexpectedCalls += 1
        return VaultSearchReply(status: .denied)
    }

    func agent(
        service: String,
        method: String,
        path: String,
        headers: [String: String],
        body: String?
    ) -> VaultAgentReply {
        unexpectedCalls += 1
        return VaultAgentReply(status: .denied)
    }
}

private final class RemovalRecorder {
    var paths: [String] = []

    func unlink(_ path: String) -> Int32 {
        paths.append(path)
        return Darwin.unlink(path) == 0 ? 0 : errno
    }
}

private final class Fixture {
    let directory: URL
    let url: URL

    init() throws {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("OpenPass provisioning tests", isDirectory: true)
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(
            at: directory,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        url = directory.appendingPathComponent("owner only fixture")
    }

    deinit {
        try? FileManager.default.removeItem(at: directory)
    }

    var path: String { url.path }

    func write(_ data: Data = fixtureBytes, mode: Int = 0o600) throws -> String {
        try data.write(to: url)
        try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: path)
        return path
    }

    func exists(_ path: String) -> Bool {
        var info = Darwin.stat()
        return lstat(path, &info) == 0
    }

    func entries() throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: directory.path)
    }
}

private func adapter(
    _ remote: ProvisioningRemote,
    _ removals: RemovalRecorder,
    currentUserID: @escaping () -> uid_t = { getuid() },
    unlink: ((String) -> Int32)? = nil
) -> SecureFileProvisioner {
    SecureFileProvisioner(
        remote: remote,
        currentUserID: currentUserID,
        unlinkFile: unlink ?? removals.unlink,
        synchronizeParent: { _ in true }
    )
}

private func fixedText<T, E: Error>(_ result: Result<T, E>) -> String {
    String(describing: result) + String(reflecting: result)
}

@Test(arguments: [0o400, 0o600])
func ownerOnlyFilesProvisionOnceAndAlwaysDeleteSource(mode: Int) throws {
    let fixture = try Fixture()
    let path = try fixture.write(mode: mode)
    let remote = ProvisioningRemote()
    let removals = RemovalRecorder()
    let result = adapter(remote, removals).provision(path: path, project: "acme", key: "API_TOKEN")
    let mutation = try result.get()
    #expect(mutation.id == fixtureMutation.id)
    #expect(mutation.revision == fixtureMutation.revision)
    #expect(remote.setCalls == 1)
    #expect(remote.receivedProjects == ["acme"])
    #expect(remote.receivedKeys == ["API_TOKEN"])
    #expect(remote.receivedValues == [fixtureBytes])
    #expect(remote.unexpectedCalls == 0)
    #expect(removals.paths == [path])
    #expect(!fixture.exists(path))
    #expect(try fixture.entries().isEmpty)
    #expect(!fixedText(result).contains(String(decoding: fixtureBytes, as: UTF8.self)))
    #expect(!fixedText(result).contains(path))
}

@Test(arguments: [0o000, 0o040, 0o004, 0o440, 0o444, 0o604, 0o640, 0o700, 0o4_600])
func groupOtherExecutableAndSpecialPermissionBitsAreRejected(mode: Int) throws {
    let fixture = try Fixture()
    let path = try fixture.write(mode: mode)
    let remote = ProvisioningRemote()
    let removals = RemovalRecorder()
    let result = adapter(remote, removals).provision(path: path, project: "acme", key: "API_TOKEN")
    #expect(result == .failure(.unsafeSource))
    #expect(remote.setCalls == 0)
    #expect(remote.unexpectedCalls == 0)
    #expect(removals.paths == [path])
    #expect(!fixture.exists(path))
    #expect(!fixedText(result).contains(path))
}

@Test
func productionCleanupUnlinksAndSynchronizesParentDirectory() throws {
    let fixture = try Fixture()
    let path = try fixture.write()
    let remote = ProvisioningRemote()
    let result = SecureFileProvisioner(remote: remote)
        .provision(path: path, project: "acme", key: "API_TOKEN")
    #expect(try result.get().revision == fixtureMutation.revision)
    #expect(remote.setCalls == 1)
    #expect(!fixture.exists(path))
    #expect(try fixture.entries().isEmpty)
}

@Test
func ownerMismatchIsRejectedWithoutChangingFixtureOwnership() throws {
    let fixture = try Fixture()
    let path = try fixture.write()
    let remote = ProvisioningRemote()
    let removals = RemovalRecorder()
    let result = adapter(remote, removals, currentUserID: { getuid() + 1 })
        .provision(path: path, project: "acme", key: "API_TOKEN")
    #expect(result == .failure(.unsafeSource))
    #expect(remote.setCalls == 0)
    #expect(removals.paths == [path])
    #expect(!fixture.exists(path))
}

@Test
func missingSymlinkDirectoryAndFIFOInputsNeverReachRemote() throws {
    do {
        let fixture = try Fixture()
        let missing = fixture.path
        let remote = ProvisioningRemote()
        let removals = RemovalRecorder()
        let result = adapter(remote, removals).provision(path: missing, project: "acme", key: "API_TOKEN")
        #expect(result == .failure(.sourceUnavailable))
        #expect(remote.setCalls == 0)
        #expect(removals.paths == [missing])
    }
    do {
        let fixture = try Fixture()
        let target = try fixture.write()
        let link = fixture.directory.appendingPathComponent("link").path
        try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: target)
        let remote = ProvisioningRemote()
        let removals = RemovalRecorder()
        let result = adapter(remote, removals).provision(path: link, project: "acme", key: "API_TOKEN")
        #expect(result == .failure(.unsafeSource))
        #expect(remote.setCalls == 0)
        #expect(removals.paths == [link])
        #expect(!fixture.exists(link))
        #expect(fixture.exists(target))
    }
    do {
        let fixture = try Fixture()
        let directory = fixture.directory.appendingPathComponent("directory").path
        try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: false)
        let remote = ProvisioningRemote()
        let removals = RemovalRecorder()
        let result = adapter(remote, removals).provision(path: directory, project: "acme", key: "API_TOKEN")
        #expect(result == .failure(.cleanupFailed))
        #expect(remote.setCalls == 0)
        #expect(removals.paths == [directory])
        #expect(fixture.exists(directory))
    }
    do {
        let fixture = try Fixture()
        let fifo = fixture.path
        #expect(mkfifo(fifo, 0o600) == 0)
        let remote = ProvisioningRemote()
        let removals = RemovalRecorder()
        let result = adapter(remote, removals).provision(path: fifo, project: "acme", key: "API_TOKEN")
        #expect(result == .failure(.unsafeSource))
        #expect(remote.setCalls == 0)
        #expect(removals.paths == [fifo])
        #expect(!fixture.exists(fifo))
    }
}

@Test
func multiplyLinkedInputIsRejectedAndOnlyRequestedPathIsRemoved() throws {
    let fixture = try Fixture()
    let retained = try fixture.write()
    let supplied = fixture.directory.appendingPathComponent("second link").path
    #expect(Darwin.link(retained, supplied) == 0)
    let remote = ProvisioningRemote()
    let removals = RemovalRecorder()
    let result = adapter(remote, removals).provision(path: supplied, project: "acme", key: "API_TOKEN")
    #expect(result == .failure(.unsafeSource))
    #expect(remote.setCalls == 0)
    #expect(removals.paths == [supplied])
    #expect(!fixture.exists(supplied))
    #expect(fixture.exists(retained))
}

@Test
func emptyPathIsUnavailableAfterAnUnlinkAttempt() {
    let remote = ProvisioningRemote()
    let removals = RemovalRecorder()
    let result = adapter(remote, removals).provision(path: "", project: "acme", key: "API_TOKEN")
    #expect(result == .failure(.sourceUnavailable))
    #expect(remote.setCalls == 0)
    #expect(removals.paths == [""])
}

@Test
func oversizedAndInvalidUTF8InputsHaveFixedFailuresAndNoRemoteSet() throws {
    do {
        let fixture = try Fixture()
        let path = try fixture.write(Data(repeating: 0x41, count: VaultWireLimits.secretBytes + 1))
        let remote = ProvisioningRemote()
        let removals = RemovalRecorder()
        let result = adapter(remote, removals).provision(path: path, project: "acme", key: "API_TOKEN")
        #expect(result == .failure(.sourceTooLarge))
        #expect(remote.setCalls == 0)
        #expect(removals.paths == [path])
        #expect(!fixture.exists(path))
    }
    do {
        let fixture = try Fixture()
        let path = try fixture.write(Data([0xC3, 0x28]))
        let remote = ProvisioningRemote()
        let removals = RemovalRecorder()
        let result = adapter(remote, removals).provision(path: path, project: "acme", key: "API_TOKEN")
        #expect(result == .failure(.invalidSecret))
        #expect(remote.setCalls == 0)
        #expect(removals.paths == [path])
        #expect(!fixture.exists(path))
        #expect(!fixedText(result).contains(path))
    }
}

@Test(arguments: ["", String(repeating: "p", count: VaultWireLimits.identifierUTF8Bytes + 1)])
func invalidTrustedProjectScopeStillDeletesSource(project: String) throws {
    let fixture = try Fixture()
    let path = try fixture.write()
    let remote = ProvisioningRemote()
    let removals = RemovalRecorder()
    let result = adapter(remote, removals).provision(path: path, project: project, key: "API_TOKEN")
    #expect(result == .failure(.invalidRequest))
    #expect(remote.setCalls == 0)
    #expect(removals.paths == [path])
    #expect(!fixture.exists(path))
    #expect(!fixedText(result).contains(project))
}

@Test
func invalidTrustedRecordScopeStillDeletesSource() throws {
    let fixture = try Fixture()
    let path = try fixture.write()
    let remote = ProvisioningRemote()
    let removals = RemovalRecorder()
    let result = adapter(remote, removals).provision(path: path, project: "acme", key: "")
    #expect(result == .failure(.invalidRequest))
    #expect(remote.setCalls == 0)
    #expect(removals.paths == [path])
    #expect(!fixture.exists(path))
}

@Test(arguments: [
    VaultWireStatus.locked,
    .denied,
    .grantExpired,
    .notFound,
    .invalidRequest,
    .limitExceeded,
    .uiUnavailable,
    .unavailable,
    .conflict,
])
func remoteSetFailureReturnsOnlyFixedStatusAndDeletesSource(status: VaultWireStatus) throws {
    let fixture = try Fixture()
    let path = try fixture.write()
    let remote = ProvisioningRemote()
    remote.reply = VaultReply(status: status)
    let removals = RemovalRecorder()
    let result = adapter(remote, removals).provision(path: path, project: "acme", key: "API_TOKEN")
    #expect(result == .failure(.vault(status)))
    #expect(remote.setCalls == 1)
    #expect(remote.unexpectedCalls == 0)
    #expect(removals.paths == [path])
    #expect(!fixture.exists(path))
    #expect(!fixedText(result).contains(String(decoding: fixtureBytes, as: UTF8.self)))
}

@Test
func malformedSuccessfulRemoteReplyDoesNotInventMutation() throws {
    let fixture = try Fixture()
    let path = try fixture.write()
    let remote = ProvisioningRemote()
    remote.reply = VaultReply(status: .ok)
    let removals = RemovalRecorder()
    let result = adapter(remote, removals).provision(path: path, project: "acme", key: "API_TOKEN")
    #expect(result == .failure(.vault(.invalidRequest)))
    #expect(remote.setCalls == 1)
    #expect(removals.paths == [path])
    #expect(!fixture.exists(path))
}

@Test
func failedDeletionOverridesStoredMutationAndLeavesVisibleFailure() throws {
    let fixture = try Fixture()
    let path = try fixture.write()
    let remote = ProvisioningRemote()
    var attemptedPaths: [String] = []
    let result = adapter(remote, RemovalRecorder(), unlink: { attempted in
        attemptedPaths.append(attempted)
        return EIO
    }).provision(path: path, project: "acme", key: "API_TOKEN")
    #expect(result == .failure(.cleanupFailed))
    #expect(remote.setCalls == 1)
    #expect(attemptedPaths == [path])
    #expect(fixture.exists(path))
    #expect(!fixedText(result).contains(String(decoding: fixtureBytes, as: UTF8.self)))
    #expect(!fixedText(result).contains(path))
}

@Test
func reopeningAfterProvisioningCannotProducePlaintextOrDotEnvArtifacts() throws {
    let fixture = try Fixture()
    let path = try fixture.write()
    let remote = ProvisioningRemote()
    let removals = RemovalRecorder()
    let result = adapter(remote, removals).provision(path: path, project: "acme", key: "API_TOKEN")
    #expect(throws: Never.self) { try result.get() }
    #expect(remote.setCalls == 1)
    #expect(!fixture.exists(path))
    #expect(try fixture.entries().isEmpty)
    #expect(remote.receivedValues.count == 1)
    remote.receivedValues.removeAll()
    #expect(remote.receivedValues.isEmpty)
    #expect(!fixedText(result).contains(String(decoding: fixtureBytes, as: UTF8.self)))
}
