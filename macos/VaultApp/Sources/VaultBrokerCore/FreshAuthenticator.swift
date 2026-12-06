import Foundation
@preconcurrency import LocalAuthentication

public protocol FreshAuthenticationContext: AnyObject, Sendable {
    var touchIDAuthenticationAllowableReuseDuration: TimeInterval { get set }
    func evaluatePolicy(
        _ policy: LAPolicy,
        localizedReason: String,
        completion: @escaping @Sendable (Bool) -> Void
    )
    func invalidate()
}

final class LocalAuthenticationContext: FreshAuthenticationContext, @unchecked Sendable {
    private let context = LAContext()

    var touchIDAuthenticationAllowableReuseDuration: TimeInterval {
        get { context.touchIDAuthenticationAllowableReuseDuration }
        set { context.touchIDAuthenticationAllowableReuseDuration = newValue }
    }

    func evaluatePolicy(
        _ policy: LAPolicy,
        localizedReason: String,
        completion: @escaping @Sendable (Bool) -> Void
    ) {
        context.evaluatePolicy(policy, localizedReason: localizedReason) { success, _ in
            completion(success)
        }
    }

    func invalidate() {
        context.invalidate()
    }
}

public final class FreshAuthenticator: @unchecked Sendable {
    private let makeContext: () -> any FreshAuthenticationContext

    public convenience init() {
        self.init { LocalAuthenticationContext() }
    }

    init(makeContext: @escaping () -> any FreshAuthenticationContext) {
        self.makeContext = makeContext
    }

    public func authenticateMetadata(reason: String, completion: @escaping @Sendable (Bool) -> Void) {
        let context = makeContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success in
            context.invalidate()
            completion(success)
        }
    }
}
