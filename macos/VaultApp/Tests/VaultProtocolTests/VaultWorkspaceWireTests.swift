import Foundation
import Testing
@testable import VaultProtocol

@objc(OpenPassWorkspaceUnknownTestValue)
private final class WorkspaceUnknown: NSObject, NSSecureCoding {
    static var supportsSecureCoding: Bool { true }
    override init() { super.init() }
    required init?(coder: NSCoder) { super.init() }
    func encode(with coder: NSCoder) {}
}

private func archiveWorkspace(_ value: Any) throws -> Data {
    try NSKeyedArchiver.archivedData(withRootObject: value, requiringSecureCoding: true)
}

@Test
func workspaceAttestationSecureCodingRejectsUnknownClassesAndMalformedValues() throws {
    let value = VaultWorkspaceLaunchAttestation(canonicalPath: "/project", device: 2, inode: 3)
    let data = try archiveWorkspace(value)
    let decoded = try #require(try? NSKeyedUnarchiver.unarchivedObject(
        ofClass: VaultWorkspaceLaunchAttestation.self,
        from: data
    ))
    #expect(decoded.canonicalPath == "/project")
    #expect(decoded.device == 2)
    #expect(decoded.inode == 3)
    #expect(decoded.description == "VaultWorkspaceLaunchAttestation")
    #expect(!decoded.description.contains("/project"))
    let unknown = try archiveWorkspace(WorkspaceUnknown())
    let rejected = try? NSKeyedUnarchiver.unarchivedObject(
        ofClass: VaultWorkspaceLaunchAttestation.self,
        from: unknown
    )
    #expect(rejected == nil)
    for invalid in [
        VaultWorkspaceLaunchAttestation(canonicalPath: "", device: 2, inode: 3),
        VaultWorkspaceLaunchAttestation(canonicalPath: "/", device: 2, inode: 3),
        VaultWorkspaceLaunchAttestation(canonicalPath: "relative", device: 2, inode: 3),
        VaultWorkspaceLaunchAttestation(canonicalPath: "/project", device: 0, inode: 3),
        VaultWorkspaceLaunchAttestation(canonicalPath: "/project", device: 2, inode: 0),
        VaultWorkspaceLaunchAttestation(
            canonicalPath: "/" + String(repeating: "a", count: VaultWorkspaceLimits.pathUTF8Bytes),
            device: 2,
            inode: 3
        ),
    ] {
        let encoded = try archiveWorkspace(invalid)
        let rejected = try? NSKeyedUnarchiver.unarchivedObject(
            ofClass: VaultWorkspaceLaunchAttestation.self,
            from: encoded
        )
        #expect(rejected == nil)
    }
}

@Test
func launchBindingComesFromCanonicalCurrentDirectoryAndRejectsChangedEvidence() throws {
    let current = try VaultWorkspaceLaunch.captureCurrentDirectory()
    #expect(current.canonicalPath.hasPrefix("/"))
    #expect(current.canonicalPath != "/")
    #expect(current.canonicalPath.utf8.count <= VaultWorkspaceLimits.pathUTF8Bytes)
    #expect(VaultWorkspaceLaunch.isCurrent(current))
    let wrongDevice = VaultWorkspaceLaunchAttestation(
        canonicalPath: current.canonicalPath,
        device: current.device == UInt64.max ? current.device - 1 : current.device + 1,
        inode: current.inode
    )
    let wrongInode = VaultWorkspaceLaunchAttestation(
        canonicalPath: current.canonicalPath,
        device: current.device,
        inode: current.inode == UInt64.max ? current.inode - 1 : current.inode + 1
    )
    #expect(!VaultWorkspaceLaunch.isCurrent(wrongDevice))
    #expect(!VaultWorkspaceLaunch.isCurrent(wrongInode))
    #expect(!VaultWorkspaceLaunch.isCurrent(VaultWorkspaceLaunchAttestation(
        canonicalPath: current.canonicalPath + "/missing-child",
        device: current.device,
        inode: current.inode
    )))
}
