// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "VaultApp",
    platforms: [.macOS("26.0")],
    products: [
        .library(name: "VaultProtocol", targets: ["VaultProtocol"]),
        .library(name: "VaultBrokerCore", targets: ["VaultBrokerCore"]),
        .executable(name: "vault", targets: ["VaultCLI"]),
        .executable(name: "VaultMCP", targets: ["VaultMCP"]),
        .executable(name: "VaultNativeHost", targets: ["VaultNativeHost"])
    ],
    dependencies: [
        .package(path: "../VaultCoreFFI")
    ],
    targets: [
        .target(name: "VaultProtocol"),
        .target(
            name: "VaultBrokerCore",
            dependencies: [
                "VaultProtocol",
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
            name: "VaultNativeHost",
            dependencies: ["VaultProtocol"]
        ),
        .testTarget(
            name: "VaultProtocolTests",
            dependencies: ["VaultProtocol"]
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
            name: "VaultNativeHostTests",
            dependencies: ["VaultNativeHost", "VaultProtocol"]
        )
    ]
)
