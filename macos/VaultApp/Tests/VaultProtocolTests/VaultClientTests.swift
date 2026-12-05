import Foundation
import Testing
@testable import VaultProtocol

private final class PersistentProxy: NSObject, VaultServiceProtocol {
    var calls = 0

    func status(reply: @escaping (VaultReply) -> Void) {
        calls += 1
        reply(VaultReply(status: .ok))
    }

    func lock(reply: @escaping (VaultReply) -> Void) {
        reply(VaultReply(status: .ok))
    }

    func set(_ request: VaultSetRequest, reply: @escaping (VaultReply) -> Void) {
        reply(VaultReply(status: .ok))
    }

    func get(_ request: VaultKeyRequest, reply: @escaping (VaultReply) -> Void) {
        reply(VaultReply(status: .notFound))
    }

    func list(_ request: VaultProjectRequest, reply: @escaping (VaultReply) -> Void) {
        reply(VaultReply(status: .ok))
    }

    func remove(_ request: VaultKeyRequest, reply: @escaping (VaultReply) -> Void) {
        reply(VaultReply(status: .ok))
    }

    func agent(_ request: VaultAgentRequest, reply: @escaping (VaultAgentReply) -> Void) {
        calls += 1
        reply(VaultAgentReply(status: .ok, httpStatus: 200, body: "sanitized"))
    }
}

private final class PersistentConnection: VaultClientConnection {
    let proxy: any VaultServiceProtocol
    var activations = 0
    var invalidations = 0
    var remoteObjectInterface: NSXPCInterface?

    init(proxy: any VaultServiceProtocol) {
        self.proxy = proxy
    }

    func activate() {
        activations += 1
    }

    func invalidate() {
        invalidations += 1
    }

    func synchronousRemoteObjectProxyWithErrorHandler(
        _ errorHandler: @escaping (any Error) -> Void
    ) -> Any {
        proxy
    }
}

@Test
func clientOwnsOnePersistentConnectionAndCloseIsFinal() {
    let proxy = PersistentProxy()
    let connection = PersistentConnection(proxy: proxy)
    var created = 0
    let client = XPCVaultClient(machServiceName: "test.service") { name in
        #expect(name == "test.service")
        created += 1
        return connection
    }
    #expect(client.status().status == .ok)
    let agent = client.agent(
        service: "github",
        operation: "issues.list",
        arguments: ["owner": "acme", "repo": "vault"],
        body: nil
    )
    #expect(agent.status == .ok)
    #expect(agent.httpStatus == 200)
    #expect(created == 1)
    #expect(connection.activations == 1)
    #expect(connection.invalidations == 0)
    #expect(proxy.calls == 2)

    client.close()
    client.close()
    #expect(connection.invalidations == 1)
    #expect(client.status().status == .unavailable)
    #expect(created == 1)
}
