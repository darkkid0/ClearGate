// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "ClearGate",
    defaultLocalization: "zh-Hans",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .executable(name: "ClearGate", targets: ["ClearGate"])
    ],
    targets: [
        .executableTarget(
            name: "ClearGate",
            path: "Sources/ClearGate",
            resources: [
                .copy("Resources/Locales")
            ],
            linkerSettings: [
                .linkedFramework("AppKit"),
                .linkedFramework("SwiftUI"),
                .linkedFramework("Carbon"),
                .linkedFramework("FinderSync"),
                .linkedFramework("Security"),
                .linkedFramework("ServiceManagement"),
                .linkedFramework("UniformTypeIdentifiers")
            ]
        ),
        .testTarget(
            name: "ClearGateTests",
            dependencies: ["ClearGate"],
            path: "Tests/ClearGateTests"
        )
    ]
)
