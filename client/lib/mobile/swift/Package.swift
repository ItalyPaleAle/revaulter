// swift-tools-version: 6.2

// Swift smoke tests for Revaulter.xcframework (run via `make test-mobile-swift`)

import PackageDescription

let package = Package(
    name: "RevaulterSmokeTest",
    platforms: [
        .macOS(.v26),
    ],
    targets: [
        .binaryTarget(
            name: "Revaulter",
            path: "Revaulter.xcframework"
        ),
        .testTarget(
            name: "RevaulterSmokeTests",
            dependencies: ["Revaulter"]
        ),
    ]
)
