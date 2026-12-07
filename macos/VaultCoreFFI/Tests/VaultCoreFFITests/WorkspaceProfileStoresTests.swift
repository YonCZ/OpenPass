import Foundation
import Security
import Testing
@testable import VaultCoreFFI

private let workspaceVaultID = UUID(uuidString: "99999999-8888-7777-6666-555555555555")!
private let workspaceAccessGroup = "ABCDE12345.com.openpass.shared"
private let workspaceAccount = String(repeating: "a", count: 64)
private let otherWorkspaceAccount = String(repeating: "b", count: 64)

private func makeWorkspaceStore(_ backend: FakeSecurityBackend) -> KeychainWorkspaceProfileStore {
    KeychainWorkspaceProfileStore(
        vaultID: workspaceVaultID,
        accessGroup: workspaceAccessGroup,
        backend: backend
    )
}

private func expectWorkspaceFlags(_ calls: [FakeCall]) {
    #expect(!calls.isEmpty)
    for call in calls {
        let query = call.query
        #expect(query[kSecClass as String] as? String == kSecClassGenericPassword as String)
        #expect(query[kSecAttrAccessGroup as String] as? String == workspaceAccessGroup)
        #expect(query[kSecUseDataProtectionKeychain as String] as? Bool == true)
        #expect(query[kSecAttrSynchronizable as String] as? Bool == false)
        #expect(
            query[kSecAttrAccessible as String] as? String ==
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String
        )
        let service = query[kSecAttrService as String] as? String
        #expect(service == "com.openpass.workspace-profile" || service == "com.openpass.workspace-profile-index")
        if call.operation == .copy {
            #expect(query[kSecReturnData as String] as? Bool == true)
            #expect(query[kSecMatchLimit as String] as? String == kSecMatchLimitOne as String)
        }
    }
}

@Test
func workspaceProfileStoreScopesOwnerAndUsesAddUpdateListAndDelete() throws {
    let backend = FakeSecurityBackend()
    let store = makeWorkspaceStore(backend)
    let first = Data("first version".utf8)
    let second = Data("second version".utf8)
    #expect(try store.loadProfile(account: workspaceAccount) == nil)
    try store.saveProfile(account: workspaceAccount, value: first)
    #expect(try store.loadProfile(account: workspaceAccount) == first)
    try store.saveProfile(account: otherWorkspaceAccount, value: Data("other".utf8))
    #expect(try store.profileAccounts() == [workspaceAccount, otherWorkspaceAccount])
    try store.saveProfile(account: workspaceAccount, value: second)
    #expect(try store.loadProfile(account: workspaceAccount) == second)
    #expect(backend.calls.contains { $0.operation == .update })
    try store.deleteProfile(account: workspaceAccount)
    #expect(try store.loadProfile(account: workspaceAccount) == nil)
    #expect(try store.profileAccounts() == [otherWorkspaceAccount])
    #expect(backend.calls.contains { $0.operation == .delete })
    expectWorkspaceFlags(backend.calls)
    let profileCall = try #require(backend.calls.first { $0.operation == .add })
    let account = try #require(profileCall.query[kSecAttrAccount as String] as? String)
    #expect(account.hasPrefix(workspaceVaultID.uuidString + "/"))
    #expect(account == workspaceVaultID.uuidString + "/" + workspaceAccount)
}

@Test
func workspaceProfileStoreRejectsMalformedLimitsAndBackendFailures() throws {
    let backend = FakeSecurityBackend()
    let store = makeWorkspaceStore(backend)
    for account in ["", "short", String(repeating: "A", count: 64), String(repeating: "a", count: 65)] {
        #expect(throws: WorkspaceProfileStoreError.malformedProfile) {
            try store.saveProfile(account: account, value: Data([1]))
        }
    }
    #expect(throws: WorkspaceProfileStoreError.malformedProfile) {
        try store.saveProfile(account: workspaceAccount, value: Data())
    }
    #expect(throws: WorkspaceProfileStoreError.malformedProfile) {
        try store.saveProfile(
            account: workspaceAccount,
            value: Data(repeating: 1, count: KeychainWorkspaceProfileStore.maximumValueBytes + 1)
        )
    }
    backend.failNext(.copy, with: errSecAuthFailed)
    #expect(throws: WorkspaceProfileStoreError.security(errSecAuthFailed)) {
        _ = try store.loadProfile(account: workspaceAccount)
    }
    backend.failNext(.add, with: errSecInteractionNotAllowed)
    #expect(throws: WorkspaceProfileStoreError.security(errSecInteractionNotAllowed)) {
        try store.saveProfile(account: workspaceAccount, value: Data([1]))
    }
    backend.failNext(.copy, with: errSecNotAvailable)
    #expect(throws: WorkspaceProfileStoreError.security(errSecNotAvailable)) {
        _ = try store.profileAccounts()
    }
    expectWorkspaceFlags(backend.calls)
}

@Test
func workspaceProfileStoreFailsClosedForCorruptItemsAndIndex() throws {
    let backend = FakeSecurityBackend()
    let store = makeWorkspaceStore(backend)
    let account = "\(workspaceVaultID.uuidString)/\(workspaceAccount)"
    backend.seed(
        Data(),
        service: "com.openpass.workspace-profile",
        account: account,
        accessGroup: workspaceAccessGroup
    )
    #expect(throws: WorkspaceProfileStoreError.malformedProfile) {
        _ = try store.loadProfile(account: workspaceAccount)
    }
    for malformed in [Data([2, 0]), Data([1, 1, 0]), Data([1, 1, 0, 64, 0x61])] {
        let local = FakeSecurityBackend()
        let localStore = makeWorkspaceStore(local)
        local.seed(
            malformed,
            service: "com.openpass.workspace-profile-index",
            account: workspaceVaultID.uuidString,
            accessGroup: workspaceAccessGroup
        )
        #expect(throws: WorkspaceProfileStoreError.malformedProfile) {
            _ = try localStore.profileAccounts()
        }
    }
}

@Test
func workspaceProfileStoreIsBounded() throws {
    let backend = FakeSecurityBackend()
    let store = makeWorkspaceStore(backend)
    for index in 0..<KeychainWorkspaceProfileStore.maximumProfiles {
        let account = String(format: "%064x", index + 1)
        try store.saveProfile(account: account, value: Data([1]))
    }
    #expect(try store.profileAccounts().count == KeychainWorkspaceProfileStore.maximumProfiles)
    #expect(throws: WorkspaceProfileStoreError.profileLimitExceeded) {
        try store.saveProfile(account: String(repeating: "f", count: 64), value: Data([2]))
    }
}
