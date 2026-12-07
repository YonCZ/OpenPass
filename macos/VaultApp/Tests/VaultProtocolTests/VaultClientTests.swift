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

    func bootstrapWorkspace(
        _ attestation: VaultWorkspaceLaunchAttestation,
        reply: @escaping (VaultReply) -> Void
    ) {
        reply(VaultReply(status: .ok))
    }

    func requestGrant(_ request: VaultKeyRequest, reply: @escaping (VaultReply) -> Void) {
        reply(VaultReply(status: .denied))
    }

    func set(_ request: VaultSetRequest, reply: @escaping (VaultReply) -> Void) {
        reply(VaultReply(status: .ok))
    }

    func remove(_ request: VaultKeyRequest, reply: @escaping (VaultReply) -> Void) {
        reply(VaultReply(status: .ok))
    }

    func search(_ request: VaultSearchRequest, reply: @escaping (VaultSearchReply) -> Void) {
        reply(VaultSearchReply(status: .ok))
    }

    func requestMetadataGrant(_ project: String, reply: @escaping (VaultReply) -> Void) {
        reply(VaultReply(status: .denied))
    }

    func requestAgentGrant(
        _ request: VaultAgentRequest,
        reply: @escaping (VaultAgentGrantReply) -> Void
    ) {
        reply(VaultAgentGrantReply(status: .denied))
    }

    func agent(
        _ request: VaultAgentRequest,
        approvalID: NSUUID?,
        reply: @escaping (VaultAgentReply) -> Void
    ) {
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
        method: "GET",
        path: "/repos/acme/vault/issues",
        headers: ["authorization": "Bearer ${GITHUB_TOKEN}"],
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
    #expect(client.set(project: "acme", key: "TOKEN", value: canary).status == .ok)
    #expect(client.remove(project: "acme", key: "TOKEN").status == .ok)
    #expect(proxy.setCalls == 2)
    #expect(proxy.removeCalls == 2)
    #expect(proxy.grantCalls == 2)
    #expect(proxy.lastSetValue == canary)
}

private final class ApprovingMCPProxy: NSObject, VaultMCPServiceProtocol {
    var searchCalls = 0
    var agentCalls = 0
    var metadataGrantCalls = 0
    var agentGrantCalls = 0
    var grantedService: String?
    var grantedRequest: VaultAgentRequest?
    var approvalIDs: [UUID?] = []
    var agentRequests: [VaultAgentRequest] = []
    let approvalID = UUID()
    var grantedProject: String?
    var metadataGrantStatus = VaultWireStatus.ok
    var agentGrantStatus = VaultWireStatus.ok

    func status(reply: @escaping (VaultReply) -> Void) { reply(VaultReply(status: .ok)) }
    func lock(reply: @escaping (VaultReply) -> Void) { reply(VaultReply(status: .ok)) }

    func bootstrapWorkspace(
        _ attestation: VaultWorkspaceLaunchAttestation,
        reply: @escaping (VaultReply) -> Void
    ) {
        reply(VaultReply(status: .ok))
    }

    func search(_ request: VaultSearchRequest, reply: @escaping (VaultSearchReply) -> Void) {
        searchCalls += 1
        guard searchCalls > 1 else {
            reply(VaultSearchReply(status: .denied))
            return
        }
        reply(VaultSearchReply(status: .ok, records: [
            VaultSearchRecord(project: request.project, name: "SUPABASE_URL", kind: .env),
        ]))
    }

    func requestMetadataGrant(_ project: String, reply: @escaping (VaultReply) -> Void) {
        metadataGrantCalls += 1
        grantedProject = project
        reply(VaultReply(status: metadataGrantStatus))
    }

    func requestAgentGrant(
        _ request: VaultAgentRequest,
        reply: @escaping (VaultAgentGrantReply) -> Void
    ) {
        agentGrantCalls += 1
        grantedService = request.service
        grantedRequest = request
        reply(VaultAgentGrantReply(
            status: agentGrantStatus,
            approvalID: agentGrantStatus == .ok ? approvalID : nil
        ))
    }

    func agent(
        _ request: VaultAgentRequest,
        approvalID: NSUUID?,
        reply: @escaping (VaultAgentReply) -> Void
    ) {
        agentCalls += 1
        agentRequests.append(request)
        approvalIDs.append(approvalID.map { $0 as UUID })
        guard agentCalls > 1 else {
            reply(VaultAgentReply(status: .denied))
            return
        }
        reply(VaultAgentReply(status: .ok, httpStatus: 200, body: "sanitized"))
    }
}

@Test
func mcpOperationsRequestTheirOwnGrantsAndRetryOnce() throws {
    let proxy = ApprovingMCPProxy()
    let connection = PersistentConnection(proxy: proxy)
    let client = XPCVaultClient(role: .mcp, machServiceName: "test.service") { _ in connection }
    let search = client.search(project: "acme", query: "SUPABASE")
    #expect(search.status == .ok)
    #expect(search.records.map(\.name) == ["SUPABASE_URL"])
    #expect(proxy.searchCalls == 2)
    #expect(proxy.metadataGrantCalls == 1)
    #expect(proxy.grantedProject == "acme")
    #expect(proxy.agentGrantCalls == 0)

    let agent = client.agent(
        service: "github",
        method: "GET",
        path: "/repos/acme/vault/issues",
        headers: ["authorization": "Bearer ${GITHUB_TOKEN}"],
        body: nil
    )
    #expect(agent.status == .ok)
    #expect(proxy.agentCalls == 2)
    #expect(proxy.agentGrantCalls == 1)
    #expect(proxy.metadataGrantCalls == 1)
    #expect(proxy.grantedService == "github")
    #expect(proxy.approvalIDs.count == 2)
    #expect(proxy.approvalIDs[0] == nil)
    #expect(proxy.approvalIDs[1] == proxy.approvalID)
    #expect(proxy.grantedRequest?.service == "github")
    #expect(proxy.grantedRequest?.path == "/repos/acme/vault/issues")
    #expect(proxy.agentRequests.count == 2)
    #expect(proxy.agentRequests[0] === proxy.grantedRequest)
    #expect(proxy.agentRequests[1] === proxy.grantedRequest)
    #expect(proxy.agentRequests[0].headers == proxy.agentRequests[1].headers)
    #expect(proxy.agentRequests[0].body == proxy.agentRequests[1].body)
}

@Test
func deniedMCPApprovalDoesNotLoopOrChangeCapability() throws {
    let proxy = ApprovingMCPProxy()
    proxy.metadataGrantStatus = .denied
    let connection = PersistentConnection(proxy: proxy)
    let client = XPCVaultClient(role: .mcp, machServiceName: "test.service") { _ in connection }
    #expect(client.search(project: "acme", query: "TOKEN").status == .denied)
    #expect(proxy.searchCalls == 1)
    #expect(proxy.metadataGrantCalls == 1)
    #expect(proxy.agentGrantCalls == 0)
}

@Test
func deniedGrantDoesNotRetryOrLoop() {
    let proxy = GrantingProxy()
    proxy.grantStatus = .denied
    let connection = PersistentConnection(proxy: proxy)
    let client = XPCVaultClient(machServiceName: "test.service") { _ in connection }
    #expect(client.set(project: "acme", key: "TOKEN", value: Data()).status == .denied)
    #expect(proxy.setCalls == 1)
    #expect(proxy.grantCalls == 1)
}
