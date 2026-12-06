import AppKit
import Foundation

public protocol ClipboardStore: AnyObject {
    var changeCount: Int { get }
    func write(secret: String, concealedType: String) -> Bool
    func clear()
}

public protocol ClipboardScheduledTask: AnyObject {
    func cancel()
}

extension DispatchWorkItem: ClipboardScheduledTask {}

public protocol ClipboardScheduling: AnyObject {
    func schedule(after delay: TimeInterval, operation: @escaping () -> Void) -> any ClipboardScheduledTask
}

public final class MainClipboardScheduler: ClipboardScheduling {
    public init() {}

    public func schedule(
        after delay: TimeInterval,
        operation: @escaping () -> Void
    ) -> any ClipboardScheduledTask {
        let item = DispatchWorkItem(block: operation)
        DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: item)
        return item
    }
}

public final class SystemClipboardStore: ClipboardStore {
    private let pasteboard: NSPasteboard

    public init() {
        pasteboard = .general
    }

    public var changeCount: Int { pasteboard.changeCount }

    public func write(secret: String, concealedType: String) -> Bool {
        pasteboard.clearContents()
        guard pasteboard.setString(secret, forType: .string) else { return false }
        return pasteboard.setData(Data([1]), forType: NSPasteboard.PasteboardType(concealedType))
    }

    public func clear() {
        pasteboard.clearContents()
    }
}

public final class SecureClipboard: @unchecked Sendable {
    public static let concealedType = "org.nspasteboard.ConcealedType"
    public static let clearDelay: TimeInterval = 30

    private struct WrittenItem {
        let nonce: UUID
        let changeCount: Int
    }

    private let lock = NSLock()
    private let store: any ClipboardStore
    private let scheduler: any ClipboardScheduling
    private var written: WrittenItem?
    private var clearTask: (any ClipboardScheduledTask)?

    public init(store: any ClipboardStore, scheduler: any ClipboardScheduling) {
        self.store = store
        self.scheduler = scheduler
    }

    @discardableResult
    public func write(_ secret: String) -> Bool {
        lock.lock()
        clearTask?.cancel()
        clearTask = nil
        written = nil
        guard store.write(secret: secret, concealedType: Self.concealedType) else {
            lock.unlock()
            return false
        }
        let item = WrittenItem(nonce: UUID(), changeCount: store.changeCount)
        written = item
        let nonce = item.nonce
        clearTask = scheduler.schedule(after: Self.clearDelay) { [weak self] in
            self?.clear(nonce: nonce)
        }
        lock.unlock()
        return true
    }

    public func clearOnLock() {
        lock.lock()
        clearTask?.cancel()
        clearTask = nil
        clearCurrentItem()
        lock.unlock()
    }

    public func clearOnTermination() {
        clearOnLock()
    }

    private func clear(nonce: UUID) {
        lock.lock()
        defer { lock.unlock() }
        guard written?.nonce == nonce else { return }
        clearTask = nil
        clearCurrentItem()
    }

    private func clearCurrentItem() {
        guard let written else { return }
        self.written = nil
        if store.changeCount == written.changeCount { store.clear() }
    }
}
