// swift-tools-version: 6.0
import Foundation
import PackageDescription

let packageDirectory = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
let productionRustArchive = packageDirectory
    .deletingLastPathComponent()
    .deletingLastPathComponent()
    .appendingPathComponent("target/debug/libopenpass_core.a")
    .path
let isolatedRustArchive = ProcessInfo.processInfo.environment["OPENPASS_FFI_FIXTURE_ARCHIVE"].flatMap { path in
    (path as NSString).isAbsolutePath ? path : nil
}
let rustArchive = isolatedRustArchive ?? productionRustArchive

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
