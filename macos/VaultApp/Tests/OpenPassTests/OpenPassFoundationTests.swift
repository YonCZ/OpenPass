import AppKit
import Foundation
import LocalAuthentication
import Testing
@testable import OpenPass
@testable import VaultBrokerCore
@testable import VaultProtocol

private final class ClipboardDouble: ClipboardStore {
    private(set) var changeCount = 0
    private(set) var value: String?
    private(set) var concealed = false
    private(set) var clearCalls = 0

    func write(secret: String, concealedType: String) -> Bool {
        changeCount += 1
        value = secret
        concealed = concealedType == SecureClipboard.concealedType
        return true
    }

    func clear() {
        changeCount += 1
        value = nil
        concealed = false
        clearCalls += 1
    }

    func replaceExternally() {
        changeCount += 1
        value = "unrelated user copy"
    }
}

private final class PasteboardDouble: SystemPasteboard {
    private(set) var changeCount = 0
    private(set) var value: String?
    private(set) var concealedData: Data?
    private(set) var clearCalls = 0
    var concealedWriteSucceeds = true

    func clearContents() -> Int {
        changeCount += 1
        if value != nil { clearCalls += 1 }
        value = nil
        concealedData = nil
        return changeCount
    }

    func setString(_ string: String, forType type: NSPasteboard.PasteboardType) -> Bool {
        guard type == .string else { return false }
        value = string
        return true
    }

    func setData(_ data: Data?, forType type: NSPasteboard.PasteboardType) -> Bool {
        guard type == NSPasteboard.PasteboardType(SecureClipboard.concealedType), concealedWriteSucceeds else {
            return false
        }
        concealedData = data
        return true
    }
}

private final class ClipboardTaskDouble: ClipboardScheduledTask {
    private(set) var cancelled = false
    let operation: () -> Void

    init(operation: @escaping () -> Void) {
        self.operation = operation
    }

    func cancel() {
        cancelled = true
    }

    func fire() {
        if !cancelled { operation() }
    }
}

private final class ClipboardSchedulerDouble: ClipboardScheduling {
    private(set) var tasks: [ClipboardTaskDouble] = []

    func schedule(after delay: TimeInterval, operation: @escaping () -> Void) -> any ClipboardScheduledTask {
        #expect(delay == 30)
        let task = ClipboardTaskDouble(operation: operation)
        tasks.append(task)
        return task
    }
}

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
func clipboardWritesConcealedValueAndCancelsPriorClear() {
    let store = ClipboardDouble()
    let scheduler = ClipboardSchedulerDouble()
    let clipboard = SecureClipboard(store: store, scheduler: scheduler)
    #expect(clipboard.write("first fixture value"))
    let firstChange = store.changeCount
    #expect(clipboard.write("second fixture value"))
    #expect(store.value == "second fixture value")
    #expect(store.concealed)
    #expect(scheduler.tasks.count == 2)
    #expect(scheduler.tasks[0].cancelled)
    #expect(store.changeCount == firstChange + 1)
    scheduler.tasks[0].fire()
    #expect(store.clearCalls == 0)
    scheduler.tasks[1].fire()
    #expect(store.clearCalls == 1)
    #expect(store.value == nil)
}

@Test
func concealedTypeFailureClearsSecretAndSuccessfulWriteAddsNoCleanup() {
    let failedPasteboard = PasteboardDouble()
    failedPasteboard.concealedWriteSucceeds = false
    let failedStore = SystemClipboardStore(pasteboard: failedPasteboard)
    #expect(!failedStore.write(secret: "palette fixture value", concealedType: SecureClipboard.concealedType))
    #expect(failedPasteboard.clearCalls == 1)
    #expect(failedPasteboard.value == nil)
    #expect(failedPasteboard.concealedData == nil)

    let successfulPasteboard = PasteboardDouble()
    let successfulStore = SystemClipboardStore(pasteboard: successfulPasteboard)
    #expect(successfulStore.write(secret: "palette fixture value", concealedType: SecureClipboard.concealedType))
    #expect(successfulPasteboard.clearCalls == 0)
    #expect(successfulPasteboard.value == "palette fixture value")
    #expect(successfulPasteboard.concealedData == Data([1]))
}

@Test
func clipboardReplacementPreventsTimedLockAndTerminationClears() {
    for action in ["timer", "lock", "termination"] {
        let store = ClipboardDouble()
        let scheduler = ClipboardSchedulerDouble()
        let clipboard = SecureClipboard(store: store, scheduler: scheduler)
        #expect(clipboard.write("palette fixture value"))
        store.replaceExternally()
        switch action {
        case "timer": scheduler.tasks[0].fire()
        case "lock": clipboard.clearOnLock()
        default: clipboard.clearOnTermination()
        }
        #expect(store.clearCalls == 0)
        #expect(store.value == "unrelated user copy")
    }

    let store = ClipboardDouble()
    let scheduler = ClipboardSchedulerDouble()
    let clipboard = SecureClipboard(store: store, scheduler: scheduler)
    #expect(clipboard.write("palette fixture value"))
    clipboard.clearOnLock()
    #expect(store.clearCalls == 1)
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
