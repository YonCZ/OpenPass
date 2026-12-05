import Darwin
import Foundation
import VaultProtocol

var coreLimit = rlimit(rlim_cur: 0, rlim_max: 0)
setrlimit(RLIMIT_CORE, &coreLimit)

let application = VaultCLIApplication(
    client: XPCVaultClient(),
    secrets: FDSecretReader(),
    output: StandardCLIOutput()
)
let result = application.run(
    arguments: CommandLine.arguments,
    environment: ProcessInfo.processInfo.environment
)
exit(result)
