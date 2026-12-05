@preconcurrency import Foundation

public protocol VaultRemote: AnyObject {
    func status() -> VaultReply
    func lock() -> VaultReply
    func set(project: String, key: String, value: Data) -> VaultReply
    func get(project: String, key: String) -> VaultReply
    func list(project: String) -> VaultReply
    func remove(project: String, key: String) -> VaultReply
    func agent(
        service: String,
        operation: String,
        arguments: [String: String],
        body: String?
    ) -> VaultAgentReply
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
    static let defaultMachServiceName = "com.openpass.broker"

    private let machServiceName: String
    private let makeConnection: (String) -> any VaultClientConnection
    private let connectionLock = NSLock()
    private var connection: (any VaultClientConnection)?
    private var closed = false

    public convenience init() {
        self.init(machServiceName: Self.defaultMachServiceName) {
            NSXPCConnection(machServiceName: $0, options: [])
        }
    }

    init(
        machServiceName: String,
        makeConnection: @escaping (String) -> any VaultClientConnection
    ) {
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
        perform { proxy, complete in proxy.status(reply: complete) } ?? VaultReply(status: .unavailable)
    }

    public func lock() -> VaultReply {
        perform { proxy, complete in proxy.lock(reply: complete) } ?? VaultReply(status: .unavailable)
    }

    public func set(project: String, key: String, value: Data) -> VaultReply {
        let request = VaultSetRequest(project: project, key: key, kind: .apiKey, value: value)
        return perform { proxy, complete in proxy.set(request, reply: complete) } ?? VaultReply(status: .unavailable)
    }

    public func get(project: String, key: String) -> VaultReply {
        let request = VaultKeyRequest(project: project, key: key)
        return perform { proxy, complete in proxy.get(request, reply: complete) } ?? VaultReply(status: .unavailable)
    }

    public func list(project: String) -> VaultReply {
        let request = VaultProjectRequest(project: project)
        return perform { proxy, complete in proxy.list(request, reply: complete) } ?? VaultReply(status: .unavailable)
    }

    public func remove(project: String, key: String) -> VaultReply {
        let request = VaultKeyRequest(project: project, key: key)
        return perform { proxy, complete in proxy.remove(request, reply: complete) } ?? VaultReply(status: .unavailable)
    }

    public func agent(
        service: String,
        operation: String,
        arguments: [String: String],
        body: String?
    ) -> VaultAgentReply {
        let request = VaultAgentRequest(
            service: service,
            operation: operation,
            arguments: arguments,
            body: body.map { Data($0.utf8) }
        )
        return perform { proxy, complete in proxy.agent(request, reply: complete) }
            ?? VaultAgentReply(status: .unavailable)
    }

    private func perform<T>(
        _ operation: (any VaultServiceProtocol, @escaping (T) -> Void) -> Void,
        validate: (T) -> Bool
    ) -> T? {
        connectionLock.lock()
        defer { connectionLock.unlock() }
        guard !closed else { return nil }
        if connection == nil {
            let created = makeConnection(machServiceName)
            created.remoteObjectInterface = VaultWireInterface.make()
            created.activate()
            connection = created
        }
        guard let connection else { return nil }
        let box = VaultReplyBox<T>()
        guard let proxy = connection.synchronousRemoteObjectProxyWithErrorHandler({ _ in
            box.failed = true
        }) as? any VaultServiceProtocol else { return nil }
        operation(proxy) { reply in
            box.reply = reply
        }
        guard !box.failed, let reply = box.reply, validate(reply) else { return nil }
        return reply
    }

    private func perform(
        _ operation: (any VaultServiceProtocol, @escaping (VaultReply) -> Void) -> Void
    ) -> VaultReply? {
        perform(operation) { $0.validationFailure() == nil }
    }

    private func perform(
        _ operation: (any VaultServiceProtocol, @escaping (VaultAgentReply) -> Void) -> Void
    ) -> VaultAgentReply? {
        perform(operation) { $0.validationFailure() == nil }
    }
}

private final class VaultReplyBox<T>: @unchecked Sendable {
    var failed = false
    var reply: T?
}
