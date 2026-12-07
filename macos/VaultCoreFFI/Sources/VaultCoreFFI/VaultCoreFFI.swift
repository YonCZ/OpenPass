import CVaultCore
import Foundation

public struct HybridEncapsulation: Equatable, Sendable {
    public let mlkemCiphertext: Data
    public let mlkemPublicKey: Data
    public let p256Ciphertext: Data
    public let p256PublicKey: Data
    public let mlkemSharedSecret: Data
    public let p256SharedSecret: Data

    public init(
        mlkemCiphertext: Data,
        mlkemPublicKey: Data,
        p256Ciphertext: Data,
        p256PublicKey: Data,
        mlkemSharedSecret: Data,
        p256SharedSecret: Data
    ) {
        self.mlkemCiphertext = mlkemCiphertext
        self.mlkemPublicKey = mlkemPublicKey
        self.p256Ciphertext = p256Ciphertext
        self.p256PublicKey = p256PublicKey
        self.mlkemSharedSecret = mlkemSharedSecret
        self.p256SharedSecret = p256SharedSecret
    }
}

public struct HybridCiphertext: Equatable, Sendable {
    public let mlkemCiphertext: Data
    public let mlkemPublicKey: Data
    public let p256Ciphertext: Data
    public let p256PublicKey: Data

    public init(
        mlkemCiphertext: Data,
        mlkemPublicKey: Data,
        p256Ciphertext: Data,
        p256PublicKey: Data
    ) {
        self.mlkemCiphertext = mlkemCiphertext
        self.mlkemPublicKey = mlkemPublicKey
        self.p256Ciphertext = p256Ciphertext
        self.p256PublicKey = p256PublicKey
    }
}

public struct HybridSharedSecrets: Equatable, Sendable {
    public let mlkem: Data
    public let p256: Data

    public init(mlkem: Data, p256: Data) {
        self.mlkem = mlkem
        self.p256 = p256
    }
}

public protocol HybridCryptography {
    func encapsulate(vaultID: UUID, recipientID: UUID) throws -> HybridEncapsulation
    func decapsulate(
        vaultID: UUID,
        recipientID: UUID,
        ciphertext: HybridCiphertext
    ) throws -> HybridSharedSecrets
}

public enum HybridCryptographyRegistryError: Error, Equatable {
    case duplicateRecipient(UUID)
    case unknownRecipient(UUID)
    case emptyRegistry
}

public final class HybridCryptographyRegistry: HybridCryptography {
    private let providers: [UUID: any HybridCryptography]

    public init(providers: [UUID: any HybridCryptography]) throws {
        guard !providers.isEmpty else { throw HybridCryptographyRegistryError.emptyRegistry }
        self.providers = providers
    }

    public init(providers: [(UUID, any HybridCryptography)]) throws {
        var registry: [UUID: any HybridCryptography] = [:]
        for (recipientID, provider) in providers {
            guard registry[recipientID] == nil else {
                throw HybridCryptographyRegistryError.duplicateRecipient(recipientID)
            }
            registry[recipientID] = provider
        }
        guard !registry.isEmpty else { throw HybridCryptographyRegistryError.emptyRegistry }
        self.providers = registry
    }

    public func encapsulate(vaultID: UUID, recipientID: UUID) throws -> HybridEncapsulation {
        try provider(for: recipientID).encapsulate(vaultID: vaultID, recipientID: recipientID)
    }

    public func decapsulate(
        vaultID: UUID,
        recipientID: UUID,
        ciphertext: HybridCiphertext
    ) throws -> HybridSharedSecrets {
        try provider(for: recipientID).decapsulate(
            vaultID: vaultID,
            recipientID: recipientID,
            ciphertext: ciphertext
        )
    }

    private func provider(for recipientID: UUID) throws -> any HybridCryptography {
        guard let provider = providers[recipientID] else {
            throw HybridCryptographyRegistryError.unknownRecipient(recipientID)
        }
        return provider
    }
}

public protocol WriterTrustStore {
    func publicKey(for writerDeviceID: UUID) throws -> Data?
}

public enum VaultAuthorizationDecision {
    case allowed
    case grantExpired
    case projectDenied
    case recordDenied
}

public protocol VaultAuthorization {
    func authorize(project: String, name: String, now: UInt64) throws -> VaultAuthorizationDecision
}

public protocol VaultClock {
    func now() throws -> UInt64
}

public protocol VaultWriterSigner {
    func sign(writerDeviceID: UUID, message: UnsafeRawBufferPointer) throws -> Data
}

public enum VaultSecretKind: UInt32, Sendable {
    case env = 0
    case apiKey = 1
    case login = 2
    case note = 3
}

public enum VaultConflictReason: UInt32 {
    case concurrentEdit = 0
    case nameCollision = 1
}

public enum VaultConflictResolution: UInt32 {
    case keepCurrent = 0
    case useCompeting = 1
}

public struct VaultRecordMutation: Equatable {
    public let id: UUID
    public let revision: UInt64
}

public struct VaultRecordMetadata: Equatable {
    public let id: UUID
    public let project: String
    public let name: String
    public let kind: VaultSecretKind
    public let url: String?
    public let username: String?
    public let modified: UInt64
    public let revision: UInt64
}

public struct VaultAgentResponse: Equatable, Sendable {
    public let status: UInt16
    public let body: String

    public init(status: UInt16, body: String) {
        self.status = status
        self.body = body
    }
}

public struct VaultAgentRecordBinding: Equatable, Hashable, Sendable {
    public let project: String
    public let record: String

    public init(project: String, record: String) {
        self.project = project
        self.record = record
    }
}

public struct VaultAgentRequestPlan: Equatable, Sendable {
    public let service: String
    public let operation: String
    public let origin: String
    public let target: String
    public let method: String
    public let records: [VaultAgentRecordBinding]
    public let headersDigest: Data
    public let bodyDigest: Data
    public let requestDigest: Data

    public init(
        service: String,
        operation: String,
        origin: String,
        target: String,
        method: String,
        records: [VaultAgentRecordBinding],
        headersDigest: Data,
        bodyDigest: Data,
        requestDigest: Data
    ) {
        self.service = service
        self.operation = operation
        self.origin = origin
        self.target = target
        self.method = method
        self.records = records
        self.headersDigest = headersDigest
        self.bodyDigest = bodyDigest
        self.requestDigest = requestDigest
    }

    public var project: String {
        Set(records.map(\.project)).sorted().joined(separator: ", ")
    }

    public var recordNames: [String] {
        records.map(\.record)
    }
}

public struct VaultAgentMissingSecret: Equatable, Sendable {
    public let project: String
    public let record: String
    public let kind: VaultSecretKind

    public init(project: String, record: String, kind: VaultSecretKind) {
        self.project = project
        self.record = record
        self.kind = kind
    }
}

public enum VaultCoreError: Error, Equatable {
    case invalidBuffer
    case operation(code: Int32, message: String)
    case agentMissingSecret(VaultAgentMissingSecret)
}

private struct InjectedAgentExecution {
    let plan: VaultAgentRequestPlan
    let project: String
    let record: String
    let secretBytes: NSMutableData
}

public final class VaultCore {
    private var handle: OpaquePointer?
    private let bridge: CallbackBridge

    public init(
        deviceID: UUID,
        hybrid: any HybridCryptography,
        writers: any WriterTrustStore,
        authorization: any VaultAuthorization,
        clock: any VaultClock,
        signer: any VaultWriterSigner,
        revisions: any VaultRevisionStore
    ) throws {
        let bridge = CallbackBridge(
            hybrid: hybrid,
            writers: writers,
            authorization: authorization,
            clock: clock,
            signer: signer,
            revisions: revisions
        )
        var callbacks = OpCallbacks()
        callbacks.context = Unmanaged.passUnretained(bridge).toOpaque()
        callbacks.encapsulate = vaultEncapsulate
        callbacks.decapsulate = vaultDecapsulate
        callbacks.trusted_writer = vaultTrustedWriter
        callbacks.authorize = vaultAuthorize
        callbacks.clock = vaultClock
        callbacks.sign = vaultSign
        callbacks.preflight_revision = vaultPreflightRevision
        callbacks.commit_revision = vaultCommitRevision
        callbacks.preflight_merge = vaultPreflightMerge
        callbacks.commit_merge = vaultCommitMerge
        var handle: OpaquePointer?
        try withUUIDBytes(deviceID) { deviceID in
            try Self.check(op_core_create(deviceID, callbacks, &handle))
        }
        self.handle = handle
        self.bridge = bridge
    }

    public func createVault(id: UUID) throws {
        let handle = try currentHandle()
        try withUUIDBytes(id) { vaultID in
            try Self.check(op_core_create_vault(handle, vaultID))
        }
    }

    public func seal(recipientID: UUID) throws -> Data {
        let handle = try currentHandle()
        var output = OpBuffer(data: nil, length: 0)
        defer { op_buffer_free(&output) }
        try withUUIDBytes(recipientID) { recipient in
            try Self.check(op_core_seal(handle, recipient, &output))
        }
        guard let data = output.data, output.length > 0 else {
            throw VaultCoreError.invalidBuffer
        }
        return Data(bytes: data, count: output.length)
    }

    public func seal(recipientIDs: [UUID]) throws -> Data {
        let handle = try currentHandle()
        var output = OpBuffer(data: nil, length: 0)
        defer { op_buffer_free(&output) }
        let recipients = recipientBytes(recipientIDs)
        try recipients.withUnsafeBytes { bytes in
            try Self.check(
                op_core_seal_recipients(
                    handle,
                    bytes.bindMemory(to: UInt8.self).baseAddress,
                    recipientIDs.isEmpty ? 0 : Set(recipientIDs).count,
                    &output
                )
            )
        }
        return try outputEnvelope(output)
    }

    public func commitPending() throws {
        try Self.check(op_core_commit_pending(try currentHandle()))
    }

    public func discardPending() throws {
        try Self.check(op_core_discard_pending(try currentHandle()))
    }

    public func open(_ envelope: Data, expectedVaultID: UUID, recipientID: UUID) throws {
        let handle = try currentHandle()
        try withUUIDBytes(expectedVaultID) { vaultID in
            try withUUIDBytes(recipientID) { recipient in
                try envelope.withUnsafeBytes { bytes in
                    let pointer = bytes.bindMemory(to: UInt8.self).baseAddress
                    try Self.check(
                        op_core_open(handle, pointer, bytes.count, vaultID, recipient)
                    )
                }
            }
        }
    }

    public func open(_ envelope: Data, expectedVaultID: UUID, recipientIDs: [UUID]) throws {
        let handle = try currentHandle()
        let recipients = recipientBytes(recipientIDs)
        try withUUIDBytes(expectedVaultID) { vaultID in
            try envelope.withUnsafeBytes { bytes in
                try recipients.withUnsafeBytes { recipientBytes in
                    try Self.check(
                        op_core_open_recipients(
                            handle,
                            bytes.bindMemory(to: UInt8.self).baseAddress,
                            bytes.count,
                            vaultID,
                            recipientBytes.bindMemory(to: UInt8.self).baseAddress,
                            recipientIDs.isEmpty ? 0 : Set(recipientIDs).count
                        )
                    )
                }
            }
        }
    }

    public func merge(
        _ envelope: Data,
        expectedVaultID: UUID,
        openingRecipientID: UUID,
        retainedRecipientIDs: [UUID]
    ) throws -> Data {
        let handle = try currentHandle()
        var output = OpBuffer(data: nil, length: 0)
        defer { op_buffer_free(&output) }
        let recipients = recipientBytes(retainedRecipientIDs)
        try withUUIDBytes(expectedVaultID) { vaultID in
            try withUUIDBytes(openingRecipientID) { openingRecipient in
                try envelope.withUnsafeBytes { bytes in
                    try recipients.withUnsafeBytes { recipientBytes in
                        try Self.check(
                            op_core_merge(
                                handle,
                                bytes.bindMemory(to: UInt8.self).baseAddress,
                                bytes.count,
                                vaultID,
                                openingRecipient,
                                recipientBytes.bindMemory(to: UInt8.self).baseAddress,
                                retainedRecipientIDs.isEmpty ? 0 : Set(retainedRecipientIDs).count,
                                &output
                            )
                        )
                    }
                }
            }
        }
        return try outputEnvelope(output)
    }

    @discardableResult
    public func createRecord(
        project: String,
        name: String,
        kind: VaultSecretKind,
        value: String
    ) throws -> VaultRecordMutation {
        try createRecord(
            project: project,
            name: name,
            kind: kind,
            value: value,
            input: nil
        )
    }

    @discardableResult
    public func createRecord(
        project: String,
        name: String,
        kind: VaultSecretKind,
        value: String,
        url: String?,
        username: String?,
        notes: String?
    ) throws -> VaultRecordMutation {
        try withRecordInput(url: url, username: username, notes: notes) { input in
            try createRecord(
                project: project,
                name: name,
                kind: kind,
                value: value,
                input: input
            )
        }
    }

    private func createRecord(
        project: String,
        name: String,
        kind: VaultSecretKind,
        value: String,
        input: UnsafePointer<OpRecordInput>?
    ) throws -> VaultRecordMutation {
        let handle = try currentHandle()
        var output = OpRecordMutation()
        return try withStringBytes(project) { projectPointer, projectLength in
            try withStringBytes(name) { namePointer, nameLength in
                try withStringBytes(value) { valuePointer, valueLength in
                    try Self.check(
                        op_core_record_create(
                            handle,
                            projectPointer,
                            projectLength,
                            namePointer,
                            nameLength,
                            kind.rawValue,
                            valuePointer,
                            valueLength,
                            input,
                            &output
                        )
                    )
                    return try mutation(from: output)
                }
            }
        }
    }

    @discardableResult
    public func updateRecord(
        id: UUID,
        baseRevision: UInt64,
        value: String
    ) throws -> VaultRecordMutation {
        try updateRecord(id: id, baseRevision: baseRevision, value: value, input: nil)
    }

    @discardableResult
    public func updateRecord(
        id: UUID,
        baseRevision: UInt64,
        value: String,
        url: String?,
        username: String?,
        notes: String?
    ) throws -> VaultRecordMutation {
        try withRecordInput(url: url, username: username, notes: notes) { input in
            try updateRecord(
                id: id,
                baseRevision: baseRevision,
                value: value,
                input: input
            )
        }
    }

    private func updateRecord(
        id: UUID,
        baseRevision: UInt64,
        value: String,
        input: UnsafePointer<OpRecordInput>?
    ) throws -> VaultRecordMutation {
        let handle = try currentHandle()
        var output = OpRecordMutation()
        return try withUUIDBytes(id) { idPointer in
            try withStringBytes(value) { valuePointer, valueLength in
                try Self.check(
                    op_core_record_update(
                        handle,
                        idPointer,
                        baseRevision,
                        valuePointer,
                        valueLength,
                        input,
                        &output
                    )
                )
                return try mutation(from: output)
            }
        }
    }

    @discardableResult
    public func deleteRecord(id: UUID, baseRevision: UInt64) throws -> VaultRecordMutation {
        let handle = try currentHandle()
        var output = OpRecordMutation()
        return try withUUIDBytes(id) { idPointer in
            try Self.check(op_core_record_delete(handle, idPointer, baseRevision, &output))
            return try mutation(from: output)
        }
    }

    @discardableResult
    public func resolveConflict(
        recordID: UUID,
        reason: VaultConflictReason,
        competingRecordID: UUID,
        resolution: VaultConflictResolution
    ) throws -> VaultRecordMutation {
        let handle = try currentHandle()
        var output = OpRecordMutation()
        return try withUUIDBytes(recordID) { idPointer in
            try withUUIDBytes(competingRecordID) { competingPointer in
                try Self.check(
                    op_core_record_resolve(
                        handle,
                        idPointer,
                        reason.rawValue,
                        competingPointer,
                        resolution.rawValue,
                        &output
                    )
                )
                return try mutation(from: output)
            }
        }
    }

    public func recordMetadata(id: UUID) throws -> VaultRecordMetadata {
        let handle = try currentHandle()
        var output = OpRecordMetadata()
        defer { op_record_metadata_free(&output) }
        return try withUUIDBytes(id) { idPointer in
            try Self.check(op_core_record_get(handle, idPointer, &output))
            return try metadata(from: output)
        }
    }

    public func listRecords(project: String) throws -> [VaultRecordMetadata] {
        let handle = try currentHandle()
        var output = OpRecordList()
        defer { op_record_list_free(&output) }
        return try withStringBytes(project) { projectPointer, projectLength in
            try Self.check(
                op_core_record_list(handle, projectPointer, projectLength, &output)
            )
            if output.length == 0 { return [] }
            guard let items = output.items else { throw VaultCoreError.invalidBuffer }
            return try (0..<output.length).map { try metadata(from: items[$0]) }
        }
    }

    public func paletteMetadata() throws -> [VaultRecordMetadata] {
        let handle = try currentHandle()
        var output = OpRecordList()
        defer { op_record_list_free(&output) }
        try Self.check(op_core_palette_metadata(handle, &output))
        if output.length == 0 { return [] }
        guard let items = output.items else { throw VaultCoreError.invalidBuffer }
        return try (0..<output.length).map { try metadata(from: items[$0]) }
    }

    public func configureAgentAudit(url: URL) throws {
        guard url.isFileURL else {
            throw VaultCoreError.operation(code: OP_STATUS_INVALID_ARGUMENT, message: "invalid argument")
        }
        let handle = try currentHandle()
        try withStringBytes(url.path) { pathPointer, pathLength in
            try Self.check(op_core_configure_agent_audit(handle, pathPointer, pathLength))
        }
    }

    public func configureGitHub(project: String, record: String) throws {
        let handle = try currentHandle()
        try withStringBytes(project) { projectPointer, projectLength in
            try withStringBytes(record) { recordPointer, recordLength in
                try Self.check(
                    op_core_register_github(
                        handle,
                        projectPointer,
                        projectLength,
                        recordPointer,
                        recordLength
                    )
                )
            }
        }
    }

    public func configureRest(alias: String, origin: String, project: String) throws {
        let handle = try currentHandle()
        try withStringBytes(alias) { aliasPointer, aliasLength in
            try withStringBytes(origin) { originPointer, originLength in
                try withStringBytes(project) { projectPointer, projectLength in
                    try Self.check(
                        op_core_register_rest(
                            handle,
                            aliasPointer,
                            aliasLength,
                            originPointer,
                            originLength,
                            projectPointer,
                            projectLength
                        )
                    )
                }
            }
        }
    }

    public func agentPlan(
        service: String,
        method: String,
        path: String,
        headers: [String: String],
        body: String?
    ) throws -> VaultAgentRequestPlan {
        let handle = try currentHandle()
        let encoded = headers.map {
            (name: Array($0.key.utf8), value: Array($0.value.utf8))
        }
        var pairs = [OpAgentHeader](
            repeating: OpAgentHeader(name: nil, name_length: 0, value: nil, value_length: 0),
            count: encoded.count
        )
        return try withStringBytes(service) { servicePointer, serviceLength in
            try withStringBytes(method) { methodPointer, methodLength in
                try withStringBytes(path) { pathPointer, pathLength in
                    func invoke(index: Int) throws -> VaultAgentRequestPlan {
                        if index == encoded.count {
                            return try pairs.withUnsafeBufferPointer { pairBuffer in
                                try invokeAgentPlan(
                                    handle: handle,
                                    service: servicePointer,
                                    serviceLength: serviceLength,
                                    method: methodPointer,
                                    methodLength: methodLength,
                                    path: pathPointer,
                                    pathLength: pathLength,
                                    pairs: pairBuffer,
                                    body: body
                                )
                            }
                        }
                        return try encoded[index].name.withUnsafeBytes { nameBytes in
                            try encoded[index].value.withUnsafeBytes { valueBytes in
                                pairs[index] = OpAgentHeader(
                                    name: nameBytes.bindMemory(to: UInt8.self).baseAddress,
                                    name_length: nameBytes.count,
                                    value: valueBytes.bindMemory(to: UInt8.self).baseAddress,
                                    value_length: valueBytes.count
                                )
                                return try invoke(index: index + 1)
                            }
                        }
                    }
                    return try invoke(index: 0)
                }
            }
        }
    }

    public func agentRequest(
        service: String,
        method: String,
        path: String,
        headers: [String: String],
        body: String?
    ) throws -> VaultAgentResponse {
        try performAgent(
            service: service,
            method: method,
            path: path,
            headers: headers,
            body: body,
            injected: nil
        )
    }

    public func agentInjectedUseOnce(
        plan: VaultAgentRequestPlan,
        service: String,
        method: String,
        path: String,
        headers: [String: String],
        body: String?,
        project: String,
        record: String,
        secretBytes: NSMutableData
    ) throws -> VaultAgentResponse {
        defer {
            secretBytes.resetBytes(in: NSRange(location: 0, length: secretBytes.length))
            secretBytes.length = 0
        }
        return try performAgent(
            service: service,
            method: method,
            path: path,
            headers: headers,
            body: body,
            injected: InjectedAgentExecution(
                plan: plan,
                project: project,
                record: record,
                secretBytes: secretBytes
            )
        )
    }

    private func performAgent(
        service: String,
        method: String,
        path: String,
        headers: [String: String],
        body: String?,
        injected: InjectedAgentExecution?
    ) throws -> VaultAgentResponse {
        let handle = try currentHandle()
        let encoded = headers.map {
            (name: Array($0.key.utf8), value: Array($0.value.utf8))
        }
        var pairs = [OpAgentHeader](
            repeating: OpAgentHeader(name: nil, name_length: 0, value: nil, value_length: 0),
            count: encoded.count
        )
        return try withStringBytes(service) { servicePointer, serviceLength in
            try withStringBytes(method) { methodPointer, methodLength in
                try withStringBytes(path) { pathPointer, pathLength in
                    func invoke(index: Int) throws -> VaultAgentResponse {
                        if index == encoded.count {
                            return try pairs.withUnsafeBufferPointer { pairBuffer in
                                try invokeAgent(
                                    handle: handle,
                                    service: servicePointer,
                                    serviceLength: serviceLength,
                                    method: methodPointer,
                                    methodLength: methodLength,
                                    path: pathPointer,
                                    pathLength: pathLength,
                                    pairs: pairBuffer,
                                    body: body,
                                    injected: injected
                                )
                            }
                        }
                        return try encoded[index].name.withUnsafeBytes { nameBytes in
                            try encoded[index].value.withUnsafeBytes { valueBytes in
                                pairs[index] = OpAgentHeader(
                                    name: nameBytes.bindMemory(to: UInt8.self).baseAddress,
                                    name_length: nameBytes.count,
                                    value: valueBytes.bindMemory(to: UInt8.self).baseAddress,
                                    value_length: valueBytes.count
                                )
                                return try invoke(index: index + 1)
                            }
                        }
                    }
                    return try invoke(index: 0)
                }
            }
        }
    }

    public func close() throws {
        guard let handle else { return }
        try Self.check(op_core_destroy(handle))
        self.handle = nil
    }

    deinit {
        if let handle {
            _ = op_core_destroy(handle)
        }
    }

    private func outputEnvelope(_ output: OpBuffer) throws -> Data {
        guard let data = output.data, output.length > 0 else {
            throw VaultCoreError.invalidBuffer
        }
        return Data(bytes: data, count: output.length)
    }

    private func currentHandle() throws -> OpaquePointer {
        guard let handle else { throw VaultCoreError.invalidBuffer }
        return handle
    }

    static func check(_ status: OpStatus) throws {
        guard status == OP_STATUS_OK else {
            let message = op_status_message(status).map { String(cString: $0) } ?? "unknown status"
            throw VaultCoreError.operation(code: status, message: message)
        }
    }
}

private func invokeAgentPlan(
    handle: OpaquePointer,
    service: UnsafePointer<UInt8>?,
    serviceLength: Int,
    method: UnsafePointer<UInt8>?,
    methodLength: Int,
    path: UnsafePointer<UInt8>?,
    pathLength: Int,
    pairs: UnsafeBufferPointer<OpAgentHeader>,
    body: String?
) throws -> VaultAgentRequestPlan {
    func plan(bodyPointer: UnsafePointer<UInt8>?, bodyLength: Int) throws -> VaultAgentRequestPlan {
        var output = OpAgentRequestPlan(
            service: OpBuffer(data: nil, length: 0),
            operation: OpBuffer(data: nil, length: 0),
            origin: OpBuffer(data: nil, length: 0),
            target: OpBuffer(data: nil, length: 0),
            method: OpBuffer(data: nil, length: 0),
            records: nil,
            record_count: 0,
            headers_digest: (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            body_digest: (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            request_digest: (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        )
        defer { op_agent_request_plan_free(&output) }
        try VaultCore.check(
            op_core_agent_plan(
                handle,
                service,
                serviceLength,
                method,
                methodLength,
                path,
                pathLength,
                pairs.baseAddress,
                pairs.count,
                bodyPointer,
                bodyLength,
                &output
            )
        )
        guard output.record_count == 0 || output.records != nil else {
            throw VaultCoreError.invalidBuffer
        }
        let rawRecords = try UnsafeBufferPointer(
            start: output.records,
            count: output.record_count
        ).map {
            VaultAgentRecordBinding(
                project: try requiredString(from: $0.project),
                record: try requiredString(from: $0.record)
            )
        }
        return VaultAgentRequestPlan(
            service: try requiredString(from: output.service),
            operation: try requiredString(from: output.operation),
            origin: try requiredString(from: output.origin),
            target: try requiredString(from: output.target),
            method: try requiredString(from: output.method),
            records: rawRecords,
            headersDigest: fixedData(output.headers_digest),
            bodyDigest: fixedData(output.body_digest),
            requestDigest: fixedData(output.request_digest)
        )
    }
    guard let body else { return try plan(bodyPointer: nil, bodyLength: 0) }
    return try Array(body.utf8).withUnsafeBytes { bytes in
        try plan(
            bodyPointer: bytes.bindMemory(to: UInt8.self).baseAddress,
            bodyLength: bytes.count
        )
    }
}

private func fixedData<T>(_ value: T) -> Data {
    withUnsafeBytes(of: value) { Data($0) }
}

private func emptyAgentResponse() -> OpAgentResponse {
    OpAgentResponse(
        status: 0,
        body: OpBuffer(data: nil, length: 0),
        missing_project: OpBuffer(data: nil, length: 0),
        missing_record: OpBuffer(data: nil, length: 0),
        missing_kind: UInt32.max
    )
}

private func decodeAgentResponse(
    status: OpStatus,
    output: OpAgentResponse
) throws -> VaultAgentResponse {
    if status == OP_STATUS_AGENT_RECORD_MISSING {
        guard output.status == 0,
              output.body.length == 0,
              let kind = VaultSecretKind(rawValue: output.missing_kind)
        else { throw VaultCoreError.invalidBuffer }
        throw VaultCoreError.agentMissingSecret(VaultAgentMissingSecret(
            project: try requiredString(from: output.missing_project),
            record: try requiredString(from: output.missing_record),
            kind: kind
        ))
    }
    try VaultCore.check(status)
    guard output.missing_project.length == 0,
          output.missing_record.length == 0,
          output.missing_kind == UInt32.max
    else { throw VaultCoreError.invalidBuffer }
    return VaultAgentResponse(status: output.status, body: try requiredString(from: output.body))
}

private func invokeAgent(
    handle: OpaquePointer,
    service: UnsafePointer<UInt8>?,
    serviceLength: Int,
    method: UnsafePointer<UInt8>?,
    methodLength: Int,
    path: UnsafePointer<UInt8>?,
    pathLength: Int,
    pairs: UnsafeBufferPointer<OpAgentHeader>,
    body: String?,
    injected: InjectedAgentExecution?
) throws -> VaultAgentResponse {
    func execute(bodyPointer: UnsafePointer<UInt8>?, bodyLength: Int) throws -> VaultAgentResponse {
        var output = emptyAgentResponse()
        defer { op_agent_response_free(&output) }
        guard let injected else {
            let status = op_core_agent_execute(
                handle,
                service,
                serviceLength,
                method,
                methodLength,
                path,
                pathLength,
                pairs.baseAddress,
                pairs.count,
                bodyPointer,
                bodyLength,
                &output
            )
            return try decodeAgentResponse(status: status, output: output)
        }
        return try Array(injected.plan.requestDigest).withUnsafeBytes { digestBytes in
            try withStringBytes(injected.project) { projectPointer, projectLength in
                try withStringBytes(injected.record) { recordPointer, recordLength in
                    let digestPointer = digestBytes.bindMemory(to: UInt8.self).baseAddress
                    let secretPointer = injected.secretBytes.bytes.assumingMemoryBound(to: UInt8.self)
                    let status = op_core_agent_injected_use_once(
                        handle,
                        service,
                        serviceLength,
                        method,
                        methodLength,
                        path,
                        pathLength,
                        pairs.baseAddress,
                        pairs.count,
                        bodyPointer,
                        bodyLength,
                        digestPointer,
                        projectPointer,
                        projectLength,
                        recordPointer,
                        recordLength,
                        secretPointer,
                        injected.secretBytes.length,
                        &output
                    )
                    return try decodeAgentResponse(status: status, output: output)
                }
            }
        }
    }
    guard let body else { return try execute(bodyPointer: nil, bodyLength: 0) }
    return try Array(body.utf8).withUnsafeBytes { bytes in
        try execute(
            bodyPointer: bytes.bindMemory(to: UInt8.self).baseAddress,
            bodyLength: bytes.count
        )
    }
}

private final class CallbackBridge {
    let hybrid: any HybridCryptography
    let writers: any WriterTrustStore
    let authorization: any VaultAuthorization
    let clock: any VaultClock
    let signer: any VaultWriterSigner
    let revisions: any VaultRevisionStore

    init(
        hybrid: any HybridCryptography,
        writers: any WriterTrustStore,
        authorization: any VaultAuthorization,
        clock: any VaultClock,
        signer: any VaultWriterSigner,
        revisions: any VaultRevisionStore
    ) {
        self.hybrid = hybrid
        self.writers = writers
        self.authorization = authorization
        self.clock = clock
        self.signer = signer
        self.revisions = revisions
    }
}

private func bridge(_ context: UnsafeMutableRawPointer?) -> CallbackBridge? {
    context.map { Unmanaged<CallbackBridge>.fromOpaque($0).takeUnretainedValue() }
}

private func uuid(from pointer: UnsafePointer<UInt8>?) -> UUID? {
    guard let pointer else { return nil }
    let bytes = UnsafeBufferPointer(start: pointer, count: Int(OP_UUID_BYTES))
    return UUID(uuid: (
        bytes[0], bytes[1], bytes[2], bytes[3],
        bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11],
        bytes[12], bytes[13], bytes[14], bytes[15]
    ))
}

private func uuid<T>(fromFixedBytes bytes: T) throws -> UUID {
    try withUnsafeBytes(of: bytes) { rawBytes in
        guard rawBytes.count == Int(OP_UUID_BYTES),
              let id = uuid(from: rawBytes.bindMemory(to: UInt8.self).baseAddress)
        else { throw VaultCoreError.invalidBuffer }
        return id
    }
}

private func withUUIDBytes<Result>(
    _ id: UUID,
    _ body: (UnsafePointer<UInt8>) throws -> Result
) rethrows -> Result {
    var value = id.uuid
    return try withUnsafeBytes(of: &value) { bytes in
        try body(bytes.bindMemory(to: UInt8.self).baseAddress!)
    }
}

private func recipientBytes(_ recipientIDs: [UUID]) -> [UInt8] {
    Set(recipientIDs)
        .sorted { $0.uuidString < $1.uuidString }
        .flatMap { recipientID in
            withUnsafeBytes(of: recipientID.uuid) { Array($0) }
        }
}

private func withStringBytes<Result>(
    _ value: String,
    _ body: (UnsafePointer<UInt8>?, Int) throws -> Result
) rethrows -> Result {
    try Array(value.utf8).withUnsafeBytes { bytes in
        try body(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
    }
}

private func withOptionalStringBytes<Result>(
    _ value: String?,
    _ body: (UnsafePointer<UInt8>?, Int) throws -> Result
) rethrows -> Result {
    guard let value else { return try body(nil, 0) }
    let bytes = Array(value.utf8)
    let storage = bytes.isEmpty ? [UInt8.zero] : bytes
    return try storage.withUnsafeBytes { rawBytes in
        try body(rawBytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
    }
}

private func withRecordInput<Result>(
    url: String?,
    username: String?,
    notes: String?,
    _ body: (UnsafePointer<OpRecordInput>?) throws -> Result
) rethrows -> Result {
    try withOptionalStringBytes(url) { urlPointer, urlLength in
        try withOptionalStringBytes(username) { usernamePointer, usernameLength in
            try withOptionalStringBytes(notes) { notesPointer, notesLength in
                var input = OpRecordInput(
                    url: urlPointer,
                    url_length: urlLength,
                    username: usernamePointer,
                    username_length: usernameLength,
                    notes: notesPointer,
                    notes_length: notesLength
                )
                return try withUnsafePointer(to: &input) { pointer in
                    try body(pointer)
                }
            }
        }
    }
}

private func string(from pointer: UnsafePointer<UInt8>?, length: Int) -> String? {
    guard let pointer else { return length == 0 ? "" : nil }
    return String(decoding: UnsafeBufferPointer(start: pointer, count: length), as: UTF8.self)
}

private func requiredString(from buffer: OpBuffer) throws -> String {
    guard let value = string(from: buffer.data, length: buffer.length) else {
        throw VaultCoreError.invalidBuffer
    }
    return value
}

private func optionalString(from buffer: OpBuffer) throws -> String? {
    guard buffer.data != nil else {
        guard buffer.length == 0 else { throw VaultCoreError.invalidBuffer }
        return nil
    }
    return try requiredString(from: buffer)
}

private func mutation(from output: OpRecordMutation) throws -> VaultRecordMutation {
    VaultRecordMutation(id: try uuid(fromFixedBytes: output.id), revision: output.revision)
}

private func metadata(from output: OpRecordMetadata) throws -> VaultRecordMetadata {
    guard let kind = VaultSecretKind(rawValue: output.kind) else {
        throw VaultCoreError.invalidBuffer
    }
    return VaultRecordMetadata(
        id: try uuid(fromFixedBytes: output.id),
        project: try requiredString(from: output.project),
        name: try requiredString(from: output.name),
        kind: kind,
        url: try optionalString(from: output.url),
        username: try optionalString(from: output.username),
        modified: output.modified,
        revision: output.revision
    )
}

private func data(from pointer: UnsafePointer<UInt8>?, length: Int) -> Data? {
    pointer.map { Data(bytes: $0, count: length) }
}

private func copy(_ source: Data, to pointer: UnsafeMutablePointer<UInt8>?, length: Int) -> Bool {
    guard source.count == length else { return false }
    if length == 0 { return true }
    guard let pointer else { return false }
    source.withUnsafeBytes { bytes in
        guard let source = bytes.bindMemory(to: UInt8.self).baseAddress else { return }
        pointer.update(from: source, count: length)
    }
    return true
}

private func vaultEncapsulate(
    context: UnsafeMutableRawPointer?,
    vaultID: UnsafePointer<UInt8>?,
    recipientID: UnsafePointer<UInt8>?,
    publicMaterial: OpHybridPublicMaterial,
    secrets: OpHybridSecrets
) -> OpStatus {
    guard let bridge = bridge(context),
          let vaultID = uuid(from: vaultID),
          let recipientID = uuid(from: recipientID)
    else { return OP_STATUS_CALLBACK_FAILED }
    do {
        let material = try bridge.hybrid.encapsulate(vaultID: vaultID, recipientID: recipientID)
        guard copy(material.mlkemCiphertext, to: publicMaterial.mlkem_ciphertext, length: publicMaterial.mlkem_ciphertext_length),
              copy(material.mlkemPublicKey, to: publicMaterial.mlkem_public_key, length: publicMaterial.mlkem_public_key_length),
              copy(material.p256Ciphertext, to: publicMaterial.p256_ciphertext, length: publicMaterial.p256_ciphertext_length),
              copy(material.p256PublicKey, to: publicMaterial.p256_public_key, length: publicMaterial.p256_public_key_length),
              copy(material.mlkemSharedSecret, to: secrets.mlkem_shared_secret, length: secrets.mlkem_shared_secret_length),
              copy(material.p256SharedSecret, to: secrets.p256_shared_secret, length: secrets.p256_shared_secret_length)
        else { return OP_STATUS_CALLBACK_FAILED }
        return OP_STATUS_OK
    } catch {
        return OP_STATUS_CALLBACK_FAILED
    }
}

private func vaultDecapsulate(
    context: UnsafeMutableRawPointer?,
    vaultID: UnsafePointer<UInt8>?,
    recipientID: UnsafePointer<UInt8>?,
    input: OpHybridInput,
    secrets: OpHybridSecrets
) -> OpStatus {
    guard let bridge = bridge(context),
          let vaultID = uuid(from: vaultID),
          let recipientID = uuid(from: recipientID),
          let mlkemCiphertext = data(from: input.mlkem_ciphertext, length: input.mlkem_ciphertext_length),
          let mlkemPublicKey = data(from: input.mlkem_public_key, length: input.mlkem_public_key_length),
          let p256Ciphertext = data(from: input.p256_ciphertext, length: input.p256_ciphertext_length),
          let p256PublicKey = data(from: input.p256_public_key, length: input.p256_public_key_length)
    else { return OP_STATUS_CALLBACK_FAILED }
    let ciphertext = HybridCiphertext(
        mlkemCiphertext: mlkemCiphertext,
        mlkemPublicKey: mlkemPublicKey,
        p256Ciphertext: p256Ciphertext,
        p256PublicKey: p256PublicKey
    )
    do {
        let shared = try bridge.hybrid.decapsulate(
            vaultID: vaultID,
            recipientID: recipientID,
            ciphertext: ciphertext
        )
        guard copy(shared.mlkem, to: secrets.mlkem_shared_secret, length: secrets.mlkem_shared_secret_length),
              copy(shared.p256, to: secrets.p256_shared_secret, length: secrets.p256_shared_secret_length)
        else { return OP_STATUS_CALLBACK_FAILED }
        return OP_STATUS_OK
    } catch {
        return OP_STATUS_CALLBACK_FAILED
    }
}

private func vaultTrustedWriter(
    context: UnsafeMutableRawPointer?,
    writerDeviceID: UnsafePointer<UInt8>?,
    publicKey: UnsafeMutablePointer<UInt8>?,
    publicKeyLength: Int
) -> OpStatus {
    guard let bridge = bridge(context), let writerDeviceID = uuid(from: writerDeviceID) else {
        return OP_STATUS_UNTRUSTED_WRITER
    }
    do {
        guard let key = try bridge.writers.publicKey(for: writerDeviceID),
              copy(key, to: publicKey, length: publicKeyLength)
        else { return OP_STATUS_UNTRUSTED_WRITER }
        return OP_STATUS_OK
    } catch {
        return OP_STATUS_UNTRUSTED_WRITER
    }
}

private func vaultAuthorize(
    context: UnsafeMutableRawPointer?,
    project: UnsafePointer<UInt8>?,
    projectLength: Int,
    name: UnsafePointer<UInt8>?,
    nameLength: Int,
    now: UInt64
) -> OpStatus {
    guard let bridge = bridge(context),
          let project = string(from: project, length: projectLength),
          let name = string(from: name, length: nameLength)
    else { return OP_STATUS_CALLBACK_FAILED }
    do {
        switch try bridge.authorization.authorize(project: project, name: name, now: now) {
        case .allowed: return OP_STATUS_OK
        case .grantExpired: return OP_STATUS_GRANT_EXPIRED
        case .projectDenied: return OP_STATUS_PROJECT_DENIED
        case .recordDenied: return OP_STATUS_RECORD_DENIED
        }
    } catch {
        return OP_STATUS_CALLBACK_FAILED
    }
}

private func vaultClock(context: UnsafeMutableRawPointer?, now: UnsafeMutablePointer<UInt64>?) -> OpStatus {
    guard let bridge = bridge(context), let now else { return OP_STATUS_CALLBACK_FAILED }
    do {
        now.pointee = try bridge.clock.now()
        return OP_STATUS_OK
    } catch {
        return OP_STATUS_CALLBACK_FAILED
    }
}

private func vaultSign(
    context: UnsafeMutableRawPointer?,
    writerDeviceID: UnsafePointer<UInt8>?,
    message: UnsafePointer<UInt8>?,
    messageLength: Int,
    signature: UnsafeMutablePointer<UInt8>?,
    signatureLength: Int
) -> OpStatus {
    guard let bridge = bridge(context),
          let writerDeviceID = uuid(from: writerDeviceID),
          let message
    else { return OP_STATUS_CALLBACK_FAILED }
    do {
        let signatureBytes = try bridge.signer.sign(
            writerDeviceID: writerDeviceID,
            message: UnsafeRawBufferPointer(start: message, count: messageLength)
        )
        guard copy(signatureBytes, to: signature, length: signatureLength) else {
            return OP_STATUS_CALLBACK_FAILED
        }
        return OP_STATUS_OK
    } catch {
        return OP_STATUS_CALLBACK_FAILED
    }
}

private func revisionStatus(_ operation: () throws -> Void) -> OpStatus {
    do {
        try operation()
        return OP_STATUS_OK
    } catch KeychainStoreError.revisionRegression(_, _) {
        return OP_STATUS_REVISION_ROLLBACK
    } catch KeychainStoreError.writerLimitExceeded {
        return OP_STATUS_LIMIT_EXCEEDED
    } catch {
        return OP_STATUS_CALLBACK_FAILED
    }
}

private func localRevisionStatus(
    context: UnsafeMutableRawPointer?,
    vaultID: UnsafePointer<UInt8>?,
    writerDeviceID: UnsafePointer<UInt8>?,
    revision: UInt64,
    commit: Bool
) -> OpStatus {
    guard let bridge = bridge(context),
          let vaultID = uuid(from: vaultID),
          let writerDeviceID = uuid(from: writerDeviceID)
    else { return OP_STATUS_CALLBACK_FAILED }
    return revisionStatus {
        if commit {
            try bridge.revisions.commit(
                vaultID: vaultID,
                writerDeviceID: writerDeviceID,
                to: revision
            )
        } else {
            try bridge.revisions.preflight(
                vaultID: vaultID,
                writerDeviceID: writerDeviceID,
                to: revision
            )
        }
    }
}

private func vaultPreflightRevision(
    context: UnsafeMutableRawPointer?,
    vaultID: UnsafePointer<UInt8>?,
    writerDeviceID: UnsafePointer<UInt8>?,
    revision: UInt64
) -> OpStatus {
    localRevisionStatus(
        context: context,
        vaultID: vaultID,
        writerDeviceID: writerDeviceID,
        revision: revision,
        commit: false
    )
}

private func vaultCommitRevision(
    context: UnsafeMutableRawPointer?,
    vaultID: UnsafePointer<UInt8>?,
    writerDeviceID: UnsafePointer<UInt8>?,
    revision: UInt64
) -> OpStatus {
    localRevisionStatus(
        context: context,
        vaultID: vaultID,
        writerDeviceID: writerDeviceID,
        revision: revision,
        commit: true
    )
}

private func mergeRevisionStatus(
    context: UnsafeMutableRawPointer?,
    vaultID: UnsafePointer<UInt8>?,
    remoteWriterDeviceID: UnsafePointer<UInt8>?,
    remoteRevision: UInt64,
    mergedRevision: UInt64,
    commit: Bool
) -> OpStatus {
    guard let bridge = bridge(context),
          let vaultID = uuid(from: vaultID),
          let remoteWriterDeviceID = uuid(from: remoteWriterDeviceID)
    else { return OP_STATUS_CALLBACK_FAILED }
    return revisionStatus {
        if commit {
            try bridge.revisions.commit(
                vaultID: vaultID,
                remoteWriterDeviceID: remoteWriterDeviceID,
                remoteRevision: remoteRevision,
                mergedRevision: mergedRevision
            )
        } else {
            try bridge.revisions.preflight(
                vaultID: vaultID,
                remoteWriterDeviceID: remoteWriterDeviceID,
                remoteRevision: remoteRevision,
                mergedRevision: mergedRevision
            )
        }
    }
}

private func vaultPreflightMerge(
    context: UnsafeMutableRawPointer?,
    vaultID: UnsafePointer<UInt8>?,
    remoteWriterDeviceID: UnsafePointer<UInt8>?,
    remoteRevision: UInt64,
    mergedRevision: UInt64
) -> OpStatus {
    mergeRevisionStatus(
        context: context,
        vaultID: vaultID,
        remoteWriterDeviceID: remoteWriterDeviceID,
        remoteRevision: remoteRevision,
        mergedRevision: mergedRevision,
        commit: false
    )
}

private func vaultCommitMerge(
    context: UnsafeMutableRawPointer?,
    vaultID: UnsafePointer<UInt8>?,
    remoteWriterDeviceID: UnsafePointer<UInt8>?,
    remoteRevision: UInt64,
    mergedRevision: UInt64
) -> OpStatus {
    mergeRevisionStatus(
        context: context,
        vaultID: vaultID,
        remoteWriterDeviceID: remoteWriterDeviceID,
        remoteRevision: remoteRevision,
        mergedRevision: mergedRevision,
        commit: true
    )
}
