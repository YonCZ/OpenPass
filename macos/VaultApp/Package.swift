// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "VaultApp",
    platforms: [.macOS("26.0")],
    products: [
        .library(name: "VaultProtocol", targets: ["VaultProtocol"]),
        .library(name: "VaultProvisioning", targets: ["VaultProvisioning"]),
        .library(name: "VaultBrokerCore", targets: ["VaultBrokerCore"]),
        .library(name: "VaultSecureEnclave", targets: ["VaultSecureEnclave"]),
        .executable(name: "vault", targets: ["VaultCLI"]),
        .executable(name: "VaultMCP", targets: ["VaultMCP"]),
        .executable(name: "OpenPass", targets: ["OpenPass"])
    ],
    dependencies: [
        .package(path: "../VaultCoreFFI")
    ],
    targets: [
        .target(name: "VaultProtocol"),
        .target(
            name: "VaultProvisioning",
            dependencies: ["VaultProtocol"]
        ),
        .target(
            name: "VaultBrokerCore",
            dependencies: [
                "VaultProtocol",
                "VaultProvisioning",
                .product(name: "VaultCoreFFI", package: "VaultCoreFFI")
            ]
        ),
        .target(
            name: "VaultSecureEnclave",
            dependencies: [
                "VaultBrokerCore",
                .product(name: "VaultCoreFFI", package: "VaultCoreFFI")
            ]
        ),
        .executableTarget(
            name: "VaultCLI",
            dependencies: ["VaultProtocol"]
        ),
        .executableTarget(
            name: "VaultMCP",
            dependencies: ["VaultProtocol"]
        ),
        .executableTarget(
            name: "OpenPass",
            dependencies: [
                "VaultProtocol",
                "VaultBrokerCore",
                "VaultSecureEnclave",
                .product(name: "VaultCoreFFI", package: "VaultCoreFFI")
            ],
            resources: [.process("Resources")]
        ),
        .testTarget(
            name: "VaultProtocolTests",
            dependencies: ["VaultProtocol"]
        ),
        .testTarget(
            name: "VaultProvisioningTests",
            dependencies: ["VaultProvisioning", "VaultProtocol"]
        ),
        .testTarget(
            name: "VaultBrokerCoreTests",
            dependencies: ["VaultBrokerCore", "VaultCoreFFI"]
        ),
        .testTarget(
            name: "VaultCLITests",
            dependencies: ["VaultCLI", "VaultProtocol"]
        ),
        .testTarget(
            name: "VaultMCPTests",
            dependencies: ["VaultMCP", "VaultProtocol"]
        ),
        .testTarget(
            name: "VaultSecureEnclaveTests",
            dependencies: ["VaultSecureEnclave", "VaultCoreFFI"]
        ),
        .testTarget(
            name: "OpenPassTests",
            dependencies: ["OpenPass", "VaultProtocol", "VaultBrokerCore"]
        )
    ]
)
