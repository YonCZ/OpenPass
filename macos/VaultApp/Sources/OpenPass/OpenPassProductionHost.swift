import Foundation
import VaultBrokerCore
import VaultCoreFFI

struct OpenPassHostInjection {
    let configuration: VaultHostConfiguration
    let syncDirectory: URL
    let backupDirectory: URL
    let keyProvider: any ProductionVaultKeyProvider
    let trustStore: any WriterTrustStore
    let revisions: any VaultRevisionStore
}

enum OpenPassProductionHost {
    static func start(injection: OpenPassHostInjection?) throws -> VaultHostComposition {
        guard let injection else { throw VaultHostCompositionError.providerUnavailable }
        let store = try VaultFileStore(
            syncDirectory: injection.syncDirectory,
            backupDirectory: injection.backupDirectory
        )
        let host = VaultHostComposition(
            configuration: injection.configuration,
            store: store,
            keyProvider: injection.keyProvider,
            trustStore: injection.trustStore,
            revisions: injection.revisions
        )
        try host.start()
        return host
    }
}
