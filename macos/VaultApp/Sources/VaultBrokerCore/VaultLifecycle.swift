import AppKit
import ApplicationServices
import Foundation

public protocol IdleActivityProviding: AnyObject {
    func secondsSinceLastInput() -> TimeInterval
}

public final class CGEventIdleActivity: IdleActivityProviding {
    public init() {}

    public func secondsSinceLastInput() -> TimeInterval {
        CGEventSource.secondsSinceLastEventType(
            .combinedSessionState,
            eventType: CGEventType(rawValue: ~0)!
        )
    }
}

protocol LifecycleTimer: AnyObject {
    func cancel()
}

extension DispatchWorkItem: LifecycleTimer {}

public final class VaultLifecycleController: @unchecked Sendable {
    public static let idleThreshold: TimeInterval = 900

    private let idleActivity: any IdleActivityProviding
    private let lockVault: () -> Void
    private let observeSystemNotifications: Bool
    private let lock = NSLock()
    private var observers: [NSObjectProtocol] = []
    private var timer: (any LifecycleTimer)?
    private var idleLockIssued = false
    private var running = false

    public init(
        idleActivity: any IdleActivityProviding,
        observeSystemNotifications: Bool = true,
        lockVault: @escaping () -> Void
    ) {
        self.idleActivity = idleActivity
        self.observeSystemNotifications = observeSystemNotifications
        self.lockVault = lockVault
    }

    public func start() {
        lock.lock()
        guard !running else {
            lock.unlock()
            return
        }
        running = true
        lock.unlock()
        guard observeSystemNotifications else { return }
        let workspace = NSWorkspace.shared.notificationCenter
        for name in [
            NSWorkspace.willSleepNotification,
            NSWorkspace.screensDidSleepNotification,
            NSWorkspace.sessionDidResignActiveNotification
        ] {
            let observer = workspace.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                self?.requestLock()
            }
            lock.lock()
            observers.append(observer)
            lock.unlock()
        }
        let distributed = DistributedNotificationCenter.default()
        let screenObserver = distributed.addObserver(
            forName: NSNotification.Name("com.apple.screenIsLocked"),
            object: nil,
            queue: .main
        ) { [weak self] _ in
            self?.requestLock()
        }
        let terminationObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.willTerminateNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            self?.requestLock()
        }
        lock.lock()
        observers.append(contentsOf: [screenObserver, terminationObserver])
        lock.unlock()
        scheduleIdleCheck()
    }

    public func stop() {
        lock.lock()
        let observers = self.observers
        self.observers.removeAll()
        timer?.cancel()
        timer = nil
        running = false
        lock.unlock()
        let workspace = NSWorkspace.shared.notificationCenter
        let distributed = DistributedNotificationCenter.default()
        for observer in observers {
            workspace.removeObserver(observer)
            distributed.removeObserver(observer)
            NotificationCenter.default.removeObserver(observer)
        }
    }

    public func requestLock() {
        lockVault()
    }

    func evaluateIdle() {
        let seconds = idleActivity.secondsSinceLastInput()
        lock.lock()
        if seconds < Self.idleThreshold {
            idleLockIssued = false
            lock.unlock()
            return
        }
        let shouldLock = !idleLockIssued
        idleLockIssued = true
        lock.unlock()
        if shouldLock { requestLock() }
    }

    private func scheduleIdleCheck() {
        lock.lock()
        guard running else {
            lock.unlock()
            return
        }
        let item = DispatchWorkItem { [weak self] in
            self?.evaluateIdle()
            self?.scheduleIdleCheck()
        }
        timer = item
        lock.unlock()
        DispatchQueue.main.asyncAfter(deadline: .now() + 30, execute: item)
    }
}
