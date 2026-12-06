// swift-tools-version: 6.2

// Shared code for the Revaulter app on iPhone, iPad and Mac
// Revaulter.xcframework is built by `make mobile-xcframework` from client/lib/mobile

import PackageDescription

let package = Package(
    name: "RevaulterKit",
    defaultLocalization: "en",
    platforms: [
        .iOS(.v26),
        .macOS(.v26),
    ],
    products: [
        .library(name: "RevaulterKit", targets: ["RevaulterKit"]),
    ],
    targets: [
        .binaryTarget(
            name: "Revaulter",
            path: "Revaulter.xcframework"
        ),
        .target(
            name: "RevaulterKit",
            dependencies: ["Revaulter"],
            linkerSettings: [
                // The Go runtime resolves DNS through libresolv
                .linkedLibrary("resolv"),
            ]
        ),
        .testTarget(
            name: "RevaulterKitTests",
            dependencies: ["RevaulterKit", "Revaulter"]
        ),
        // Runs the app's models against a real server started by tools/e2e-app-harness
        // It's skipped unless REVAULTER_E2E_HARNESS points to the harness binary: run it with `make test-apple-e2e`
        .testTarget(
            name: "RevaulterKitE2ETests",
            dependencies: ["RevaulterKit", "Revaulter"]
        ),
    ]
)
