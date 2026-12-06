import Foundation
import Security
import Testing
@testable import VaultBrokerCore

private struct ClosurePeerValidator: PeerValidating {
    let validation: (any XPCConnectionManaging, String) -> Bool

    func validate(_ connection: any XPCConnectionManaging, requirement: String) -> Bool {
        validation(connection, requirement)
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
    bundleID: String = "com.openpass.vault"
) throws -> XPCClientIdentity {
    try XPCClientIdentity(teamID: teamID, bundleID: bundleID, role: .cli)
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
func auditValidationPrecedesRequirementExportSessionUseAndActivation() throws {
    let expectedIdentity = try identity()
    let connection = PeerConnection()
    let validator = ClosurePeerValidator { _, requirement in
        connection.events.append("validate")
        return requirement == expectedIdentity.requirement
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
    #expect(session.isActive)
    connection.interruptionHandler?()
    #expect(!session.isActive)
}

@Test
func connectionWithoutAuditSelectorFailsBeforeDynamicEvaluationOrActivation() throws {
    var evaluatorCalled = false
    let validator = SecurityPeerValidator(evaluator: { _, _ in
        evaluatorCalled = true
        return true
    })
    expectRejected(identity: try identity(), validator: validator)
    #expect(!evaluatorCalled)
}

@Test
func malformedAuditValueFromSelectorFailsBeforeExtractionOrEvaluation() throws {
    var evaluatorCalled = false
    let validator = SecurityPeerValidator(evaluator: { _, _ in
        evaluatorCalled = true
        return true
    })
    expectRejected(
        identity: try identity(),
        validator: validator,
        connection: MalformedAuditConnection()
    )
    #expect(!evaluatorCalled)
}

@Test
func absentAuditTokenFailsClosed() throws {
    var evaluatorCalled = false
    let validator = SecurityPeerValidator(
        auditTokenProvider: { _ in nil },
        evaluator: { _, _ in
            evaluatorCalled = true
            return true
        }
    )
    expectRejected(identity: try identity(), validator: validator)
    #expect(!evaluatorCalled)
}

@Test
func malformedAuditTokenFailsBeforeDynamicEvaluation() throws {
    var evaluatorCalled = false
    let validator = SecurityPeerValidator(
        auditTokenProvider: { _ in Data(repeating: 1, count: 8) },
        evaluator: { _, _ in
            evaluatorCalled = true
            return true
        }
    )
    expectRejected(identity: try identity(), validator: validator)
    #expect(!evaluatorCalled)
}

@Test
func wrongTeamCannotSatisfyImmutableIdentityRequirement() throws {
    let trustedIdentity = try identity()
    let candidateIdentity = try identity(teamID: "OTHER12345")
    var evaluatedRequirement: String?
    let validator = SecurityPeerValidator(
        auditTokenProvider: { _ in validToken() },
        evaluator: { _, requirement in
            evaluatedRequirement = requirement
            return requirement == trustedIdentity.requirement
        }
    )
    expectRejected(identity: candidateIdentity, validator: validator)
    #expect(evaluatedRequirement == candidateIdentity.requirement)
}

@Test
func sameTeamWrongBundleCannotSatisfyImmutableIdentityRequirement() throws {
    let trustedIdentity = try identity()
    let candidateIdentity = try identity(bundleID: "com.openpass.other")
    var evaluatedRequirement: String?
    let validator = SecurityPeerValidator(
        auditTokenProvider: { _ in validToken() },
        evaluator: { _, requirement in
            evaluatedRequirement = requirement
            return requirement == trustedIdentity.requirement
        }
    )
    expectRejected(identity: candidateIdentity, validator: validator)
    #expect(evaluatedRequirement == candidateIdentity.requirement)
}

@Test
func nonSuccessDynamicValidityResultRejectsPeer() throws {
    let expectedIdentity = try identity()
    var evaluatorCalled = false
    let validator = SecurityPeerValidator(
        auditTokenProvider: { _ in validToken() },
        evaluator: { token, requirement in
            evaluatorCalled = token == validToken() && requirement == expectedIdentity.requirement
            return false
        }
    )
    expectRejected(identity: expectedIdentity, validator: validator)
    #expect(evaluatorCalled)
}

@Test
func validAuditTokenAndExactIdentityActivateAndReturnSession() throws {
    let expectedIdentity = try identity()
    let connection = PeerConnection()
    var evaluatorCalled = false
    let validator = SecurityPeerValidator(
        auditTokenProvider: { _ in validToken() },
        evaluator: { token, requirement in
            evaluatorCalled = token == validToken() && requirement == expectedIdentity.requirement
            return evaluatorCalled
        }
    )
    let session = try #require(ConnectionAdmission(
        identity: expectedIdentity,
        broker: VaultBroker(),
        peerValidator: validator
    ).accept(connection))
    #expect(evaluatorCalled)
    #expect(session.isActive)
    #expect(connection.events.last == "activate")
}

@Test
func invalidRequirementSyntaxFailsClosed() {
    #expect(!SecurityPeerValidator.evaluate(token: validToken(), requirement: "and ("))
}

@Test
func securityGuestLookupFailureFailsClosed() throws {
    let expectedIdentity = try identity()
    let missingGuestToken = Data(repeating: 0, count: MemoryLayout<audit_token_t>.size)
    #expect(!SecurityPeerValidator.evaluate(
        token: missingGuestToken,
        requirement: expectedIdentity.requirement
    ))
}

@Test
func listenerReturnsFalseForRejectedPeer() throws {
    let delegate = VaultListenerDelegate(
        broker: VaultBroker(),
        identity: try identity(),
        peerValidator: ClosurePeerValidator { _, _ in false }
    )
    let listener = NSXPCListener.anonymous()
    let connection = NSXPCConnection(listenerEndpoint: listener.endpoint)
    #expect(!delegate.listener(listener, shouldAcceptNewConnection: connection))
}
