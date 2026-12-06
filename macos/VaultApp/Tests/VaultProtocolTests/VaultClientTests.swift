import Foundation
import Testing
@testable import VaultProtocol

private final class PersistentProxy: NSObject, VaultCLIServiceProtocol, VaultMCPServiceProtocol {
    var calls = 0

    func status(reply: @escaping (VaultReply) -> Void) {
        calls += 1
        reply(VaultReply(status: .ok))
    }

    func lock(reply: @escaping (VaultReply) -> Void) {
        reply(VaultReply(status: .ok))
    }

    func requestGrant(_ request: VaultKeyRequest, reply: @escaping (VaultReply) -> Void) {
        reply(VaultReply(status: .denied))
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
    let proxy: Any
    var activations = 0
    var invalidations = 0
    var remoteObjectInterface: NSXPCInterface?

    init(proxy: Any) {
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

private final class GrantingProxy: NSObject, VaultCLIServiceProtocol {
    var getCalls = 0
    var setCalls = 0
    var removeCalls = 0
    var grantCalls = 0
    var grantStatus = VaultWireStatus.ok
    var lastSetValue: Data?

    func status(reply: @escaping (VaultReply) -> Void) { reply(VaultReply(status: .ok)) }
    func lock(reply: @escaping (VaultReply) -> Void) { reply(VaultReply(status: .ok)) }

    func requestGrant(_ request: VaultKeyRequest, reply: @escaping (VaultReply) -> Void) {
        grantCalls += 1
        reply(VaultReply(status: grantStatus))
    }

    func set(_ request: VaultSetRequest, reply: @escaping (VaultReply) -> Void) {
        setCalls += 1
        if setCalls == 1 {
            reply(VaultReply(status: .denied))
        } else {
            lastSetValue = request.value
            reply(VaultReply(status: .ok))
        }
    }

    func get(_ request: VaultKeyRequest, reply: @escaping (VaultReply) -> Void) {
        getCalls += 1
        reply(VaultReply(status: getCalls == 1 ? .denied : .ok, secret: getCalls == 1 ? nil : Data("fixture".utf8)))
    }

    func list(_ request: VaultProjectRequest, reply: @escaping (VaultReply) -> Void) {
        reply(VaultReply(status: .ok))
    }

    func remove(_ request: VaultKeyRequest, reply: @escaping (VaultReply) -> Void) {
        removeCalls += 1
        reply(VaultReply(status: removeCalls == 1 ? .denied : .ok))
    }
}

@Test
func keyOperationsRequestOneGrantAndRetryWithoutLosingSetValue() {
    let proxy = GrantingProxy()
    let connection = PersistentConnection(proxy: proxy)
    let client = XPCVaultClient(machServiceName: "test.service") { _ in connection }
    let canary = Data("OPENPASS-CLIENT-SET-CANARY-f76af0b0".utf8)
    #expect(client.get(project: "acme", key: "TOKEN").secret == Data("fixture".utf8))
    #expect(client.set(project: "acme", key: "TOKEN", value: canary).status == .ok)
    #expect(client.remove(project: "acme", key: "TOKEN").status == .ok)
    #expect(proxy.getCalls == 2)
    #expect(proxy.setCalls == 2)
    #expect(proxy.removeCalls == 2)
    #expect(proxy.grantCalls == 3)
    #expect(proxy.lastSetValue == canary)
}

@Test
func deniedGrantDoesNotRetryOrLoop() {
    let proxy = GrantingProxy()
    proxy.grantStatus = .denied
    let connection = PersistentConnection(proxy: proxy)
    let client = XPCVaultClient(machServiceName: "test.service") { _ in connection }
    #expect(client.get(project: "acme", key: "TOKEN").status == .denied)
    #expect(proxy.getCalls == 1)
    #expect(proxy.grantCalls == 1)
}
