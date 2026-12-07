import CryptoKit
import Foundation
import VaultCoreFFI
import VaultProtocol

public enum VaultWorkspaceProfileState: String, Sendable {
    case active
    case paused
    case revoked
}

public struct VaultWorkspaceProfilePlan: Sendable {
    public let workspace: VaultWorkspaceLaunchAttestation
    public let identity: VaultAdmittedIdentity
    public let operations: [VaultAgentRequestPlan]

    public init(
        workspace: VaultWorkspaceLaunchAttestation,
        identity: VaultAdmittedIdentity,
        operations: [VaultAgentRequestPlan]
    ) {
        self.workspace = workspace
        self.identity = identity
        self.operations = operations
    }

    var keyAccount: String? {
        guard workspace.validationFailure() == nil,
              let encoded = try? WorkspaceProfileKeyEncoder.encode(self)
        else { return nil }
        return SHA256.hash(data: encoded).map { String(format: "%02x", $0) }.joined()
    }

    var account: String? {
        validateOperations(operations) ? keyAccount : nil
    }

    var projects: Set<String> {
        Set(operations.flatMap { $0.records.map(\.project) })
    }
}

public struct VaultWorkspaceProfileStatus: Equatable, Sendable {
    public let projects: [String]
    public let services: [String]
    public let state: VaultWorkspaceProfileState
}

public struct VaultWorkspaceConfiguredPlan: Sendable {
    let requested: VaultWorkspaceProfilePlan

    public init(
        workspace: VaultWorkspaceLaunchAttestation,
        identity: VaultAdmittedIdentity,
        operations: [VaultAgentRequestPlan]
    ) {
        requested = VaultWorkspaceProfilePlan(
            workspace: workspace,
            identity: identity,
            operations: operations
        )
    }
}

struct StoredWorkspaceProfile {
    let plan: VaultWorkspaceProfilePlan
    var state: VaultWorkspaceProfileState
}

enum WorkspaceProfileCodec {
    private struct Payload: Codable {
        struct Identity: Codable {
            let teamID: String
            let bundleID: String
            let role: String
            let cdHashes: [String]
        }
        struct Workspace: Codable {
            let canonicalPath: String
            let device: UInt64
            let inode: UInt64
        }
        struct Record: Codable {
            let project: String
            let record: String
        }
        struct Operation: Codable {
            let service: String
            let operation: String
            let origin: String
            let target: String
            let method: String
            let records: [Record]
            let headersDigest: String
            let bodyDigest: String
            let requestDigest: String
        }
        let version: Int
        let state: String
        let identity: Identity
        let workspace: Workspace
        let projects: [String]
        let operations: [Operation]
    }

    static func encode(_ profile: StoredWorkspaceProfile) throws -> Data {
        guard let account = profile.plan.account, !account.isEmpty else { throw VaultPeerAdmissionError.invalidIdentity }
        let payload = Payload(
            version: 1,
            state: profile.state.rawValue,
            identity: .init(
                teamID: profile.plan.identity.teamID,
                bundleID: profile.plan.identity.bundleID,
                role: profile.plan.identity.role.rawValue,
                cdHashes: profile.plan.identity.cdHashes.map(hex)
            ),
            workspace: .init(
                canonicalPath: profile.plan.workspace.canonicalPath,
                device: profile.plan.workspace.device,
                inode: profile.plan.workspace.inode
            ),
            projects: profile.plan.projects.sorted(),
            operations: profile.plan.operations.sorted(by: operationLess).map { plan in
                .init(
                    service: plan.service,
                    operation: plan.operation,
                    origin: plan.origin,
                    target: plan.target,
                    method: plan.method,
                    records: plan.records.sorted(by: recordLess).map {
                        .init(project: $0.project, record: $0.record)
                    },
                    headersDigest: hex(plan.headersDigest),
                    bodyDigest: hex(plan.bodyDigest),
                    requestDigest: hex(plan.requestDigest)
                )
            }
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let data = try encoder.encode(payload)
        guard data.count <= KeychainWorkspaceProfileStore.maximumValueBytes else {
            throw WorkspaceProfileStoreError.malformedProfile
        }
        return data
    }

    static func decode(_ data: Data, account expectedAccount: String) -> StoredWorkspaceProfile? {
        guard !data.isEmpty, data.count <= KeychainWorkspaceProfileStore.maximumValueBytes,
              let object = try? JSONSerialization.jsonObject(with: data),
              let root = object as? [String: Any],
              Set(root.keys) == ["version", "state", "identity", "workspace", "projects", "operations"],
              root["version"] as? Int == 1,
              hasExactNestedShape(root),
              let payload = try? JSONDecoder().decode(Payload.self, from: data),
              let state = VaultWorkspaceProfileState(rawValue: payload.state),
              let role = VaultConnectionRole(rawValue: payload.identity.role),
              let workspace = decodeWorkspace(payload.workspace),
              let identity = try? VaultAdmittedIdentity(
                  teamID: payload.identity.teamID,
                  bundleID: payload.identity.bundleID,
                  role: role,
                  cdHashes: payload.identity.cdHashes.compactMap(data(hex:))
              ),
              identity.cdHashes.count == payload.identity.cdHashes.count,
              payload.projects == payload.projects.sorted(),
              Set(payload.projects).count == payload.projects.count
        else { return nil }
        var operations: [VaultAgentRequestPlan] = []
        for value in payload.operations {
            guard let headersDigest = Self.data(hex: value.headersDigest),
                  let bodyDigest = Self.data(hex: value.bodyDigest),
                  let requestDigest = Self.data(hex: value.requestDigest)
            else { return nil }
            let records = value.records.map {
                VaultAgentRecordBinding(project: $0.project, record: $0.record)
            }
            let plan = VaultAgentRequestPlan(
                service: value.service,
                operation: value.operation,
                origin: value.origin,
                target: value.target,
                method: value.method,
                records: records,
                headersDigest: headersDigest,
                bodyDigest: bodyDigest,
                requestDigest: requestDigest
            )
            operations.append(plan)
        }
        let configured = VaultWorkspaceProfilePlan(
            workspace: workspace,
            identity: identity,
            operations: operations
        )
        guard configured.account == expectedAccount,
              configured.projects == Set(payload.projects),
              encodedOperationsAreCanonical(payload.operations)
        else { return nil }
        return StoredWorkspaceProfile(plan: configured, state: state)
    }

    private static func hasExactNestedShape(_ root: [String: Any]) -> Bool {
        guard let identity = exactObject(root["identity"], keys: ["teamID", "bundleID", "role", "cdHashes"]),
              identity["cdHashes"] is [String],
              let workspace = exactObject(root["workspace"], keys: ["canonicalPath", "device", "inode"]),
              workspace["canonicalPath"] is String,
              root["projects"] is [String],
              let operations = root["operations"] as? [[String: Any]],
              operations.count <= 64
        else { return false }
        for operation in operations {
            guard exactObject(
                operation,
                keys: [
                    "service", "operation", "origin", "target", "method", "records",
                    "headersDigest", "bodyDigest", "requestDigest",
                ]
            ) != nil,
                let records = operation["records"] as? [[String: Any]]
            else { return false }
            for record in records where exactObject(record, keys: ["project", "record"]) == nil {
                return false
            }
        }
        return true
    }

    private static func exactObject(_ value: Any?, keys: Set<String>) -> [String: Any]? {
        guard let object = value as? [String: Any], Set(object.keys) == keys else { return nil }
        return object
    }

    private static func exactObject(_ value: [String: Any], keys: Set<String>) -> [String: Any]? {
        exactObject(value as Any?, keys: keys)
    }

    private static func decodeWorkspace(_ value: Payload.Workspace) -> VaultWorkspaceLaunchAttestation? {
        let workspace = VaultWorkspaceLaunchAttestation(
            canonicalPath: value.canonicalPath,
            device: value.device,
            inode: value.inode
        )
        return workspace.validationFailure() == nil ? workspace : nil
    }

    private static func encodedOperationsAreCanonical(_ operations: [Payload.Operation]) -> Bool {
        let recordsAreSorted = operations.allSatisfy { operation in
            operation.records.sorted(by: recordLess).map { [$0.project, $0.record] } ==
                operation.records.map { [$0.project, $0.record] }
        }
        guard recordsAreSorted,
              Set(operations.map { $0.requestDigest }).count == operations.count
        else { return false }
        return operations.map(operationKey) == operations.sorted(by: operationLess).map(operationKey)
    }

    static func comparisonKey(_ value: VaultAgentRequestPlan) -> String {
        let records = value.records.sorted(by: recordLess)
            .map { "\($0.project)\u{0}\($0.record)" }.joined(separator: "\u{1}")
        return [
            value.service, value.operation, value.origin, value.target, value.method, records,
            hex(value.headersDigest), hex(value.bodyDigest), hex(value.requestDigest),
        ].joined(separator: "\u{0}")
    }

    private static func operationLess(_ lhs: VaultAgentRequestPlan, _ rhs: VaultAgentRequestPlan) -> Bool {
        operationKey(lhs) < operationKey(rhs)
    }

    private static func operationLess(_ lhs: Payload.Operation, _ rhs: Payload.Operation) -> Bool {
        operationKey(lhs) < operationKey(rhs)
    }

    private static func operationKey(_ value: VaultAgentRequestPlan) -> String {
        "\(value.service)\u{0}\(value.operation)\u{0}\(value.target)\u{0}\(hex(value.requestDigest))"
    }

    private static func operationKey(_ value: Payload.Operation) -> String {
        "\(value.service)\u{0}\(value.operation)\u{0}\(value.target)\u{0}\(value.requestDigest)"
    }

    private static func recordLess(_ lhs: VaultAgentRecordBinding, _ rhs: VaultAgentRecordBinding) -> Bool {
        lhs.project == rhs.project ? lhs.record < rhs.record : lhs.project < rhs.project
    }

    private static func recordLess(_ lhs: Payload.Record, _ rhs: Payload.Record) -> Bool {
        lhs.project == rhs.project ? lhs.record < rhs.record : lhs.project < rhs.project
    }

    private static func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    private static func data(hex: String) -> Data? {
        guard hex.utf8.count == 40 || hex.utf8.count == 64,
              hex.utf8.allSatisfy({ (0x30...0x39).contains($0) || (0x61...0x66).contains($0) })
        else { return nil }
        return decodeHex(hex)
    }

    private static func decodeHex(_ value: String) -> Data {
        var result = Data()
        result.reserveCapacity(value.utf8.count / 2)
        let bytes = Array(value.utf8)
        for offset in stride(from: 0, to: bytes.count, by: 2) {
            result.append(nibble(bytes[offset]) << 4 | nibble(bytes[offset + 1]))
        }
        return result
    }

    private static func nibble(_ value: UInt8) -> UInt8 {
        value <= 0x39 ? value - 0x30 : value - 0x61 + 10
    }
}

private func validateOperations(_ operations: [VaultAgentRequestPlan]) -> Bool {
    guard (1...64).contains(operations.count),
          Set(operations.map { $0.requestDigest }).count == operations.count
    else { return false }
    return operations.allSatisfy { plan in
        !plan.service.isEmpty && !plan.operation.isEmpty && !plan.origin.isEmpty && !plan.target.isEmpty &&
            plan.method == "GET" && !plan.records.isEmpty &&
            plan.records.allSatisfy { !$0.project.isEmpty && !$0.record.isEmpty } &&
            Set(plan.records).count == plan.records.count &&
            plan.headersDigest.count == 32 && plan.bodyDigest.count == 32 && plan.requestDigest.count == 32
    }
}

private enum WorkspaceProfileKeyEncoder {
    static func encode(_ plan: VaultWorkspaceProfilePlan) throws -> Data {
        var data = Data("openpass-workspace-profile-v1\u{0}".utf8)
        func append(_ value: String) {
            let bytes = Data(value.utf8)
            var length = UInt64(bytes.count).bigEndian
            withUnsafeBytes(of: &length) { data.append(contentsOf: $0) }
            data.append(bytes)
        }
        append(plan.workspace.canonicalPath)
        var device = plan.workspace.device.bigEndian
        var inode = plan.workspace.inode.bigEndian
        withUnsafeBytes(of: &device) { data.append(contentsOf: $0) }
        withUnsafeBytes(of: &inode) { data.append(contentsOf: $0) }
        append(plan.identity.teamID)
        append(plan.identity.bundleID)
        append(plan.identity.role.rawValue)
        data.append(UInt8(plan.identity.cdHashes.count))
        for hash in plan.identity.cdHashes { data.append(hash) }
        return data
    }
}

final class WorkspaceProfileAuthorizationStore: @unchecked Sendable {
    private let lock = NSLock()
    private let storage: (any WorkspaceProfileDataStoring)?
    private let revokeEphemeralAuthorizations: () -> Void
    private var suspended = true

    init(
        storage: (any WorkspaceProfileDataStoring)? = nil,
        revokeEphemeralAuthorizations: @escaping () -> Void = {}
    ) {
        self.storage = storage
        self.revokeEphemeralAuthorizations = revokeEphemeralAuthorizations
    }

    func suspend() {
        lock.lock()
        suspended = true
        lock.unlock()
    }

    func resume() {
        lock.lock()
        suspended = false
        lock.unlock()
    }

    func hostApprove(_ configured: VaultWorkspaceConfiguredPlan) -> VaultWireStatus {
        mutate(configured, state: .active, requireExisting: false)
    }

    func hostPause(_ configured: VaultWorkspaceConfiguredPlan) -> VaultWireStatus {
        mutate(configured, state: .paused, requireExisting: true)
    }

    func hostResume(_ configured: VaultWorkspaceConfiguredPlan) -> VaultWireStatus {
        mutate(configured, state: .active, requireExisting: true)
    }

    func hostRevoke(_ configured: VaultWorkspaceConfiguredPlan) -> VaultWireStatus {
        mutate(configured, state: .revoked, requireExisting: true)
    }

    func hostStatus() -> [VaultWorkspaceProfileStatus] {
        lock.lock()
        defer { lock.unlock() }
        guard let storage, let accounts = try? storage.profileAccounts() else { return [] }
        var statuses: [VaultWorkspaceProfileStatus] = []
        for account in accounts {
            guard let data = try? storage.loadProfile(account: account),
                  let profile = WorkspaceProfileCodec.decode(data, account: account)
            else { continue }
            statuses.append(VaultWorkspaceProfileStatus(
                projects: Array(profile.plan.projects).sorted(),
                services: Array(Set(profile.plan.operations.map(\.service))).sorted(),
                state: profile.state
            ))
        }
        return statuses
    }

    func authorize(
        session: ConnectionSession,
        plan: VaultAgentRequestPlan
    ) -> OperationGrantStore.ApprovedOperation? {
        lock.lock()
        defer { lock.unlock() }
        guard !suspended, let storage,
              let scope = session.workspaceScope,
              session.isActive,
              session.revalidatePersistentAuthorization()
        else { return nil }
        guard let account = VaultWorkspaceProfilePlan(
            workspace: scope.workspace,
            identity: scope.identity,
            operations: []
        ).keyAccount,
              let data = try? storage.loadProfile(account: account),
              let profile = WorkspaceProfileCodec.decode(data, account: account),
              profile.state == .active,
              profile.plan.operations.contains(plan)
        else { return nil }
        return OperationGrantStore.ApprovedOperation(plan: plan, records: Set(plan.records))
    }

    private func mutate(
        _ configured: VaultWorkspaceConfiguredPlan,
        state: VaultWorkspaceProfileState,
        requireExisting: Bool
    ) -> VaultWireStatus {
        lock.lock()
        defer { lock.unlock() }
        guard let storage, let account = configured.requested.account else { return .unavailable }
        do {
            if let existing = try storage.loadProfile(account: account) {
                guard var profile = WorkspaceProfileCodec.decode(existing, account: account),
                      profile.plan.workspace.sameLaunch(as: configured.requested.workspace),
                      profile.plan.identity == configured.requested.identity,
                      profile.plan.operations.map(WorkspaceProfileCodec.comparisonKey).sorted() ==
                          configured.requested.operations.map(WorkspaceProfileCodec.comparisonKey).sorted(),
                      !(requireExisting && state == .revoked && profile.state == .revoked)
                else { return .denied }
                profile.state = state
                try storage.saveProfile(account: account, value: WorkspaceProfileCodec.encode(profile))
            } else {
                guard !requireExisting else { return .notFound }
                try storage.saveProfile(
                    account: account,
                    value: WorkspaceProfileCodec.encode(
                        StoredWorkspaceProfile(plan: configured.requested, state: state)
                    )
                )
            }
            if state == .revoked { revokeEphemeralAuthorizations() }
            return .ok
        } catch {
            return .unavailable
        }
    }

}

private extension VaultWorkspaceLaunchAttestation {
    func sameLaunch(as other: VaultWorkspaceLaunchAttestation) -> Bool {
        canonicalPath == other.canonicalPath && device == other.device && inode == other.inode
    }
}

public final class VaultWorkspaceProfileAuthority: @unchecked Sendable {
    private let store: WorkspaceProfileAuthorizationStore
    private let authenticator: FreshAuthenticator

    init(store: WorkspaceProfileAuthorizationStore, authenticator: FreshAuthenticator) {
        self.store = store
        self.authenticator = authenticator
    }

    public var status: [VaultWorkspaceProfileStatus] { store.hostStatus() }

    public func grant(
        _ configured: VaultWorkspaceConfiguredPlan,
        completion: @escaping @Sendable (VaultWireStatus) -> Void
    ) {
        authenticate(.grant, configured, completion)
    }

    public func pause(
        _ configured: VaultWorkspaceConfiguredPlan,
        completion: @escaping @Sendable (VaultWireStatus) -> Void
    ) {
        authenticate(.pause, configured, completion)
    }

    public func resume(
        _ configured: VaultWorkspaceConfiguredPlan,
        completion: @escaping @Sendable (VaultWireStatus) -> Void
    ) {
        authenticate(.resume, configured, completion)
    }

    public func revoke(
        _ configured: VaultWorkspaceConfiguredPlan,
        completion: @escaping @Sendable (VaultWireStatus) -> Void
    ) {
        authenticate(.revoke, configured, completion)
    }

    private enum Action {
        case grant, pause, resume, revoke
    }

    private func authenticate(
        _ action: Action,
        _ configured: VaultWorkspaceConfiguredPlan,
        _ completion: @escaping @Sendable (VaultWireStatus) -> Void
    ) {
        authenticator.authenticateMetadata(reason: "Confirm OpenPass workspace profile change") { [store] success in
            guard success else {
                completion(.denied)
                return
            }
            let status = switch action {
            case .grant: store.hostApprove(configured)
            case .pause: store.hostPause(configured)
            case .resume: store.hostResume(configured)
            case .revoke: store.hostRevoke(configured)
            }
            completion(status)
        }
    }
}
