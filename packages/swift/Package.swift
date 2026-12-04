// swift-tools-version:5.9
import Foundation
import PackageDescription

// On Apple platforms, build the native library first with `scripts/build-xcframework.sh`, which
// creates PQCKitFFI.xcframework next to this file. Elsewhere (Linux, or local development), the
// package links against `libpqckit` from `cargo build -p pqckit-ffi --release`; pass its directory
// with `-Xlinker -L<repo>/target/release`.
let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
let hasXCFramework = FileManager.default.fileExists(
    atPath: root.appendingPathComponent("PQCKitFFI.xcframework").path)

let native: Target = hasXCFramework
    ? .binaryTarget(name: "CPQCKit", path: "PQCKitFFI.xcframework")
    : .systemLibrary(name: "CPQCKit", path: "Sources/CPQCKit")

let package = Package(
    name: "PQCKit",
    platforms: [.iOS(.v13), .macOS(.v11), .tvOS(.v13), .watchOS(.v6), .visionOS(.v1)],
    products: [.library(name: "PQCKit", targets: ["PQCKit"])],
    targets: [
        native,
        .target(
            name: "PQCKit",
            dependencies: ["CPQCKit"],
            linkerSettings: [.linkedFramework("Security", .when(platforms: [.iOS, .macOS, .tvOS, .watchOS, .visionOS]))]
        ),
        .testTarget(name: "PQCKitTests", dependencies: ["PQCKit"]),
    ]
)
