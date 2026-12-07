@preconcurrency import Foundation

public protocol VaultRemote: AnyObject {
    func status() -> VaultReply
    func lock() -> VaultReply
    func set(project: String, key: String, value: Data) -> VaultReply
    func remove(project: String, key: String) -> VaultReply
    func search(project: String, query: String) -> VaultSearchReply
    func agent(
        service: String,
        method: String,
        path: String,
        headers: [String: String],
        body: String?
    ) -> VaultAgentReply
    func agent(_ request: VaultAgentRequest) -> VaultAgentReply
}

public extension VaultRemote {
    func agent(_ request: VaultAgentRequest) -> VaultAgentReply {
        agent(
            service: request.service,
            method: request.method,
            path: request.path,
            headers: request.headers,
            body: request.body.map { String(decoding: $0, as: UTF8.self) }
        )
    }
}

protocol VaultClientConnection: AnyObject {
    var remoteObjectInterface: NSXPCInterface? { get set }
    func activate()
    func invalidate()
    func synchronousRemoteObjectProxyWithErrorHandler(
        _ errorHandler: @escaping (any Error) -> Void
    ) -> Any
}

extension NSXPCConnection: VaultClientConnection {}

public final class XPCVaultClient: VaultRemote, @unchecked Sendable {
    static let defaultMachServiceName = VaultConnectionRole.cli.machServiceName

    private let role: VaultConnectionRole
    private let machServiceName: String
    private let makeConnection: (String) -> any VaultClientConnection
    private let connectionLock = NSLock()
    private var connection: (any VaultClientConnection)?
    private var closed = false

    public convenience init(role: VaultConnectionRole = .cli) {
        self.init(role: role, machServiceName: role.machServiceName) {
            NSXPCConnection(machServiceName: $0, options: [])
        }
    }

    init(
        role: VaultConnectionRole = .cli,
        machServiceName: String,
        makeConnection: @escaping (String) -> any VaultClientConnection
    ) {
        self.role = role
        self.machServiceName = machServiceName
        self.makeConnection = makeConnection
    }

    deinit {
        connection?.invalidate()
    }

    public func close() {
        connectionLock.lock()
        closed = true
        connection?.invalidate()
        connection = nil
        connectionLock.unlock()
    }

    public func status() -> VaultReply {
        perform { proxy, complete in
            if let proxy = proxy as? any VaultCLIServiceProtocol {
                proxy.status(reply: complete)
            } else if let proxy = proxy as? any VaultMCPServiceProtocol {
                proxy.status(reply: complete)
            }
        } ?? VaultReply(status: .unavailable)
    }

    public func lock() -> VaultReply {
        perform { proxy, complete in
            if let proxy = proxy as? any VaultCLIServiceProtocol {
                proxy.lock(reply: complete)
            } else if let proxy = proxy as? any VaultMCPServiceProtocol {
                proxy.lock(reply: complete)
            }
        } ?? VaultReply(status: .unavailable)
    }

    public func bootstrapWorkspace(_ attestation: VaultWorkspaceLaunchAttestation) -> VaultReply {
        perform { proxy, complete in
            (proxy as? any VaultMCPServiceProtocol)?.bootstrapWorkspace(attestation, reply: complete)
        } ?? VaultReply(status: .unavailable)
    }

    public func set(project: String, key: String, value: Data) -> VaultReply {
        let grantRequest = VaultKeyRequest(project: project, key: key)
        let request = VaultSetRequest(project: project, key: key, kind: .apiKey, value: value)
        return performWithGrant(grantRequest) {
            perform { proxy, complete in
                (proxy as? any VaultCLIServiceProtocol)?.set(request, reply: complete)
            } ?? VaultReply(status: .unavailable)
        }
    }

    public func remove(project: String, key: String) -> VaultReply {
        let request = VaultKeyRequest(project: project, key: key)
        return performWithGrant(request) {
            perform { proxy, complete in
                (proxy as? any VaultCLIServiceProtocol)?.remove(request, reply: complete)
            } ?? VaultReply(status: .unavailable)
        }
    }

    public func search(project: String, query: String) -> VaultSearchReply {
        let request = VaultSearchRequest(project: project, query: query)
        let operation = {
            self.perform { proxy, complete in
                (proxy as? any VaultMCPServiceProtocol)?.search(request, reply: complete)
            } ?? VaultSearchReply(status: .unavailable)
        }
        let first = operation()
        guard role == .mcp, first.status == .denied || first.status == .grantExpired else { return first }
        let grant = perform { proxy, complete in
            (proxy as? any VaultMCPServiceProtocol)?.requestMetadataGrant(project, reply: complete)
        } ?? VaultReply(status: .unavailable)
        guard grant.status == .ok else { return VaultSearchReply(status: grant.status ?? .denied) }
        return operation()
    }

    public func agent(
        service: String,
        method: String,
        path: String,
        headers: [String: String],
        body: String?
    ) -> VaultAgentReply {
        agent(VaultAgentRequest(
            service: service,
            method: method,
            path: path,
            headers: headers,
            body: body.map { Data($0.utf8) }
        ))
    }

    public func agent(_ request: VaultAgentRequest) -> VaultAgentReply {
        func execute(approvalID: UUID? = nil) -> VaultAgentReply {
            self.perform { proxy, complete in
                (proxy as? any VaultMCPServiceProtocol)?.agent(
                    request,
                    approvalID: approvalID.map { $0 as NSUUID },
                    reply: complete
                )
            } ?? VaultAgentReply(status: .unavailable)
        }
        let first = execute()
        guard role == .mcp, first.status == .denied || first.status == .grantExpired else { return first }
        let grant = perform { proxy, complete in
            (proxy as? any VaultMCPServiceProtocol)?.requestAgentGrant(request, reply: complete)
        } ?? VaultAgentGrantReply(status: .unavailable)
        guard grant.status == .ok, let approvalID = grant.approvalID else {
            return VaultAgentReply(status: grant.status ?? .denied)
        }
        return execute(approvalID: approvalID)
    }

    private func performWithGrant(
        _ request: VaultKeyRequest,
        operation: () -> VaultReply
    ) -> VaultReply {
        let first = operation()
        guard role == .cli, first.status == .denied || first.status == .grantExpired else { return first }
        let grant = perform { proxy, complete in
            (proxy as? any VaultCLIServiceProtocol)?.requestGrant(request, reply: complete)
        } ?? VaultReply(status: .unavailable)
        guard grant.status == .ok else { return grant }
        return operation()
    }

    private func perform<T>(
        _ operation: (Any, @escaping (T) -> Void) -> Void,
        validate: (T) -> Bool
    ) -> T? {
        connectionLock.lock()
        defer { connectionLock.unlock() }
        guard !closed else { return nil }
        if connection == nil {
            let created = makeConnection(machServiceName)
            created.remoteObjectInterface = VaultWireInterface.make(role: role)
            created.activate()
            connection = created
        }
        guard let connection else { return nil }
        let box = VaultReplyBox<T>()
        let proxy = connection.synchronousRemoteObjectProxyWithErrorHandler({ _ in
            box.failed = true
        })
        operation(proxy) { reply in
            box.reply = reply
        }
        guard !box.failed, let reply = box.reply, validate(reply) else { return nil }
        return reply
    }

    private func perform(
        _ operation: (Any, @escaping (VaultReply) -> Void) -> Void
    ) -> VaultReply? {
        perform(operation) { $0.validationFailure() == nil }
    }

    private func perform(
        _ operation: (Any, @escaping (VaultAgentGrantReply) -> Void) -> Void
    ) -> VaultAgentGrantReply? {
        perform(operation) { $0.validationFailure() == nil }
    }

    private func perform(
        _ operation: (Any, @escaping (VaultAgentReply) -> Void) -> Void
    ) -> VaultAgentReply? {
        perform(operation) { $0.validationFailure() == nil }
    }

    private func perform(
        _ operation: (Any, @escaping (VaultSearchReply) -> Void) -> Void
    ) -> VaultSearchReply? {
        perform(operation) { $0.validationFailure() == nil }
    }

}

private final class VaultReplyBox<T>: @unchecked Sendable {
    var failed = false
    var reply: T?
}
