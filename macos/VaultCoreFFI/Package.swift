// swift-tools-version: 6.0
import Foundation
import PackageDescription

let packageDirectory = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
let rustArchive = packageDirectory
    .deletingLastPathComponent()
    .deletingLastPathComponent()
    .appendingPathComponent("target/debug/libopenpass_core.a")
    .path

let package = Package(
    name: "VaultCoreFFI",
    platforms: [.macOS(.v15)],
    products: [
        .library(name: "VaultCoreFFI", targets: ["VaultCoreFFI"])
    ],
    targets: [
        .systemLibrary(name: "CVaultCore", path: "Sources/CVaultCore"),
        .target(
            name: "VaultCoreFFI",
            dependencies: ["CVaultCore"],
            linkerSettings: [.unsafeFlags([rustArchive])]
        ),
        .testTarget(
            name: "VaultCoreFFITests",
            dependencies: ["VaultCoreFFI"],
            resources: [.process("Fixtures")]
        ),
    ]
)
