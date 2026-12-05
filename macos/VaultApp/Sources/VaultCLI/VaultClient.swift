@preconcurrency import Foundation
import VaultProtocol

protocol VaultRemote {
    func status() -> VaultReply
    func lock() -> VaultReply
    func set(project: String, key: String, value: Data) -> VaultReply
    func get(project: String, key: String) -> VaultReply
    func list(project: String) -> VaultReply
    func remove(project: String, key: String) -> VaultReply
}

final class XPCVaultClient: VaultRemote {
    static let machServiceName = "com.openpass.broker"

    func status() -> VaultReply {
        perform { proxy, complete in proxy.status(reply: complete) }
    }

    func lock() -> VaultReply {
        perform { proxy, complete in proxy.lock(reply: complete) }
    }

    func set(project: String, key: String, value: Data) -> VaultReply {
        let request = VaultSetRequest(project: project, key: key, kind: .apiKey, value: value)
        return perform { proxy, complete in proxy.set(request, reply: complete) }
    }

    func get(project: String, key: String) -> VaultReply {
        let request = VaultKeyRequest(project: project, key: key)
        return perform { proxy, complete in proxy.get(request, reply: complete) }
    }

    func list(project: String) -> VaultReply {
        let request = VaultProjectRequest(project: project)
        return perform { proxy, complete in proxy.list(request, reply: complete) }
    }

    func remove(project: String, key: String) -> VaultReply {
        let request = VaultKeyRequest(project: project, key: key)
        return perform { proxy, complete in proxy.remove(request, reply: complete) }
    }

    private func perform(
        _ operation: (any VaultServiceProtocol, @escaping (VaultReply) -> Void) -> Void
    ) -> VaultReply {
        let connection = NSXPCConnection(
            machServiceName: Self.machServiceName,
            options: []
        )
        connection.remoteObjectInterface = VaultWireInterface.make()
        let box = ReplyBox()
        connection.activate()
        defer { connection.invalidate() }
        guard let proxy = connection.synchronousRemoteObjectProxyWithErrorHandler({ _ in
            box.failed = true
        }) as? any VaultServiceProtocol else { return VaultReply(status: .unavailable) }
        operation(proxy) { reply in
            box.reply = reply
        }
        guard !box.failed, let reply = box.reply, reply.validationFailure() == nil else {
            return VaultReply(status: .unavailable)
        }
        return reply
    }
}

private final class ReplyBox: @unchecked Sendable {
    var failed = false
    var reply: VaultReply?
}
