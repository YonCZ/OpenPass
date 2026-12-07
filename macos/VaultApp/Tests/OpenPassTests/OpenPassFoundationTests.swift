import Foundation
import LocalAuthentication
import Testing
@testable import OpenPass
@testable import VaultBrokerCore
@testable import VaultProtocol

private final class IdleDouble: IdleActivityProviding {
    var seconds: TimeInterval = 0
    func secondsSinceLastInput() -> TimeInterval { seconds }
}

private final class AuthenticationResultDouble: @unchecked Sendable {
    var value: Bool?
}

private final class AuthenticationContextDouble: FreshAuthenticationContext, @unchecked Sendable {
    var touchIDAuthenticationAllowableReuseDuration = 60.0
    private(set) var policies: [LAPolicy] = []
    private(set) var invalidations = 0
    let result: Bool

    init(result: Bool = true) {
        self.result = result
    }

    func evaluatePolicy(
        _ policy: LAPolicy,
        localizedReason: String,
        completion: @escaping @Sendable (Bool) -> Void
    ) {
        policies.append(policy)
        completion(result)
    }

    func invalidate() {
        invalidations += 1
    }
}

@Test
func desktopEntryFailsClosedWithoutExplicitProductionInjection() {
    #expect(throws: VaultHostCompositionError.providerUnavailable) {
        _ = try OpenPassProductionHost.start(injection: nil)
    }
}

@Test
func idleLocksAtBoundaryAndWakingActivityRearmsCheck() {
    let idle = IdleDouble()
    var locks = 0
    let lifecycle = VaultLifecycleController(idleActivity: idle, observeSystemNotifications: false) {
        locks += 1
    }
    idle.seconds = 899
    lifecycle.evaluateIdle()
    #expect(locks == 0)
    idle.seconds = 900
    lifecycle.evaluateIdle()
    lifecycle.evaluateIdle()
    #expect(locks == 1)
    idle.seconds = 0
    lifecycle.evaluateIdle()
    #expect(locks == 1)
    idle.seconds = 901
    lifecycle.evaluateIdle()
    #expect(locks == 2)
}

@Test
func metadataProofUsesFreshZeroReuseContextAndInvalidatesIt() {
    var contexts: [AuthenticationContextDouble] = []
    let authenticator = FreshAuthenticator {
        let context = AuthenticationContextDouble()
        contexts.append(context)
        return context
    }
    for _ in 0..<2 {
        let result = AuthenticationResultDouble()
        authenticator.authenticateMetadata(reason: "Confirm vault metadata") { result.value = $0 }
        #expect(result.value == true)
    }
    #expect(contexts.count == 2)
    #expect(contexts[0] !== contexts[1])
    for context in contexts {
        #expect(context.touchIDAuthenticationAllowableReuseDuration == 0)
        #expect(context.policies == [.deviceOwnerAuthentication])
        #expect(context.invalidations == 1)
    }
}

@Test
func paletteFilterSearchesOnlyProjectNameAndURL() {
    let first = VaultMetadata(
        id: UUID(),
        project: "acme",
        key: "TOKEN",
        kind: .apiKey,
        url: "https://api.example.test",
        username: "hidden-match@example.test",
        modified: 1,
        revision: 1
    )
    let second = VaultMetadata(
        id: UUID(),
        project: "other",
        key: "PASSWORD",
        kind: .login,
        url: nil,
        username: "person@example.test",
        modified: 1,
        revision: 1
    )
    #expect(PaletteFilter.records([second, first], query: "ACM").map(\.id) == [first.id])
    #expect(PaletteFilter.records([second, first], query: "TOKEN").map(\.id) == [first.id])
    #expect(PaletteFilter.records([second, first], query: "api.example").map(\.id) == [first.id])
    #expect(PaletteFilter.records([second, first], query: "hidden-match").isEmpty)
    #expect(PaletteFilter.records([second, first], query: "").count == 2)
}
