import Foundation
import Security
import Testing
import VaultProtocol
@testable import VaultBrokerCore

private struct ClosurePeerValidator: PeerValidating {
    let admission: (any XPCConnectionManaging, XPCClientIdentity) -> VaultAdmittedIdentity?
    var revalidation: (VaultAdmittedIdentity) -> Bool = { _ in false }

    func admit(
        _ connection: any XPCConnectionManaging,
        identity: XPCClientIdentity
    ) -> VaultAdmittedIdentity? {
        admission(connection, identity)
    }

    func revalidate(_ identity: VaultAdmittedIdentity) -> Bool {
        revalidation(identity)
    }
}

private class PeerConnection: NSObject, XPCConnectionManaging {
    var events: [String] = []
    var requirement: String?

    var exportedInterface: NSXPCInterface? {
        didSet { events.append("interface") }
    }
    var exportedObject: Any? {
        didSet { events.append("object") }
    }
    var interruptionHandler: (() -> Void)? {
        didSet { events.append("interruption") }
    }
    var invalidationHandler: (() -> Void)? {
        didSet { events.append("invalidation") }
    }

    func setCodeSigningRequirement(_ requirement: String) {
        self.requirement = requirement
        events.append("requirement")
    }

    func activate() {
        events.append("activate")
    }
}

private final class MalformedAuditConnection: PeerConnection {
    @objc var auditToken: NSValue {
        NSValue(range: NSRange(location: 0, length: 0))
    }
}

private func identity(
    teamID: String = "ABCDE12345",
    bundleID: String = "com.openpass.vault",
    role: VaultConnectionRole = .cli
) throws -> XPCClientIdentity {
    try XPCClientIdentity(teamID: teamID, bundleID: bundleID, role: role)
}

private func admitted(
    _ expected: XPCClientIdentity,
    hashes: [Data] = [Data(repeating: 0x42, count: 20)]
) throws -> VaultAdmittedIdentity {
    try VaultAdmittedIdentity(
        teamID: expected.teamID,
        bundleID: expected.bundleID,
        role: expected.role,
        cdHashes: hashes
    )
}

private func validToken() -> Data {
    Data(repeating: 0x42, count: MemoryLayout<audit_token_t>.size)
}

private func expectRejected(
    identity: XPCClientIdentity,
    validator: any PeerValidating,
    connection: PeerConnection = PeerConnection()
) {
    let broker = VaultBroker()
    let session = ConnectionAdmission(
        identity: identity,
        broker: broker,
        peerValidator: validator
    ).accept(connection)
    #expect(session == nil)
    #expect(connection.events.isEmpty)
    #expect(connection.requirement == nil)
    #expect(connection.exportedInterface == nil)
    #expect(connection.exportedObject == nil)
    #expect(connection.interruptionHandler == nil)
    #expect(connection.invalidationHandler == nil)
    #expect(broker.approvals.pendingRequest == nil)
}

@Test
func admissionPreservesValidatedIdentityBeforeSessionUseAndActivation() throws {
    let expectedIdentity = try identity()
    let admittedIdentity = try admitted(expectedIdentity)
    let connection = PeerConnection()
    let validator = ClosurePeerValidator { _, requirement in
        connection.events.append("validate")
        return requirement.requirement == expectedIdentity.requirement ? admittedIdentity : nil
    }
    let session = try #require(ConnectionAdmission(
        identity: expectedIdentity,
        broker: VaultBroker(),
        peerValidator: validator
    ).accept(connection))

    #expect(connection.events == [
        "validate", "requirement", "interface", "object", "interruption", "invalidation", "activate",
    ])
    #expect(connection.requirement == expectedIdentity.requirement)
    #expect(session.role == .cli)
    #expect(session.signingIdentity == admittedIdentity)
    #expect(session.signingIdentity?.cdHashes == admittedIdentity.cdHashes)
    #expect(session.isActive)
    connection.interruptionHandler?()
    #expect(!session.isActive)
}

@Test
func auditSelectorAndTokenFailuresPreventIdentityEvaluation() throws {
    var evaluatorCalled = false
    let evaluator: (Data, XPCClientIdentity) -> VaultAdmittedIdentity? = { _, _ in
        evaluatorCalled = true
        return nil
    }
    expectRejected(identity: try identity(), validator: SecurityPeerValidator(evaluator: evaluator))
    #expect(!evaluatorCalled)
    expectRejected(
        identity: try identity(),
        validator: SecurityPeerValidator(evaluator: evaluator),
        connection: MalformedAuditConnection()
    )
    #expect(!evaluatorCalled)
    expectRejected(
        identity: try identity(),
        validator: SecurityPeerValidator(auditTokenProvider: { _ in nil }, evaluator: evaluator)
    )
    #expect(!evaluatorCalled)
    expectRejected(
        identity: try identity(),
        validator: SecurityPeerValidator(
            auditTokenProvider: { _ in Data(repeating: 1, count: 8) },
            evaluator: evaluator
        )
    )
    #expect(!evaluatorCalled)
}

@Test
func wrongTeamBundleAndDynamicFailureRejectWithoutExport() throws {
    let trustedIdentity = try identity()
    for candidateIdentity in [
        try identity(teamID: "OTHER12345"),
        try identity(bundleID: "com.openpass.other"),
        trustedIdentity,
    ] {
        var evaluatedRequirement: String?
        let validator = SecurityPeerValidator(
            auditTokenProvider: { _ in validToken() },
            evaluator: { _, expected in
                evaluatedRequirement = expected.requirement
                return nil
            }
        )
        expectRejected(identity: candidateIdentity, validator: validator)
        #expect(evaluatedRequirement == candidateIdentity.requirement)
    }
}

@Test
func validAdmittedIdentityActivatesAndRevalidationRequiresSameBuild() throws {
    let expectedIdentity = try identity()
    let admittedIdentity = try admitted(expectedIdentity)
    var currentIdentity: VaultAdmittedIdentity? = admittedIdentity
    let validator = SecurityPeerValidator(
        auditTokenProvider: { _ in validToken() },
        evaluator: { _, _ in currentIdentity }
    )
    let connection = PeerConnection()
    let session = try #require(ConnectionAdmission(
        identity: expectedIdentity,
        broker: VaultBroker(),
        peerValidator: validator
    ).accept(connection))
    #expect(session.signingIdentity == admittedIdentity)
    #expect(validator.revalidate(admittedIdentity))
    currentIdentity = try admitted(expectedIdentity, hashes: [Data(repeating: 0x43, count: 20)])
    #expect(!validator.revalidate(admittedIdentity))
    currentIdentity = nil
    #expect(!validator.revalidate(admittedIdentity))
}

@Test
func allArchitectureHashesAreExactSortedBoundedAndUnique() throws {
    let expected = try identity()
    let first = Data(repeating: 0x02, count: 20)
    let second = Data(repeating: 0x01, count: 20)
    let value = try admitted(expected, hashes: [first, second])
    #expect(value.cdHashes == [second, first])
    #expect(throws: VaultPeerAdmissionError.invalidIdentity) {
        _ = try admitted(expected, hashes: [])
    }
    #expect(throws: VaultPeerAdmissionError.invalidIdentity) {
        _ = try admitted(expected, hashes: [first, first])
    }
    for length in [0, 19, 21, 32] {
        #expect(throws: VaultPeerAdmissionError.invalidIdentity) {
            _ = try admitted(expected, hashes: [Data(repeating: 1, count: length)])
        }
    }
    #expect(throws: VaultPeerAdmissionError.invalidIdentity) {
        _ = try admitted(expected, hashes: Array(repeating: first, count: 9).enumerated().map {
            Data(repeating: UInt8($0.offset + 1), count: 20)
        })
    }
}

@Test
func invalidRequirementAndGuestLookupFailClosed() throws {
    #expect(SecurityPeerValidator.validatedGuest(token: validToken(), requirement: "and (") == nil)
    let missingGuestToken = Data(repeating: 0, count: MemoryLayout<audit_token_t>.size)
    #expect(SecurityPeerValidator.evaluate(token: missingGuestToken, identity: try identity()) == nil)
}

@Test
func listenerReturnsFalseForRejectedPeer() throws {
    let delegate = VaultListenerDelegate(
        broker: VaultBroker(),
        identity: try identity(),
        peerValidator: ClosurePeerValidator { _, _ in nil }
    )
    let listener = NSXPCListener.anonymous()
    let connection = NSXPCConnection(listenerEndpoint: listener.endpoint)
    #expect(!delegate.listener(listener, shouldAcceptNewConnection: connection))
}
