// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "SanctumHands",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "SanctumHandsCore", targets: ["SanctumHandsCore"]),
        .executable(name: "sanctum-handsd", targets: ["SanctumHandsDaemon"]),
    ],
    targets: [
        .target(
            name: "SanctumHandsCore",
            path: "Sources/SanctumHandsCore",
            linkerSettings: [
                .linkedFramework("ApplicationServices"),
                .linkedFramework("LocalAuthentication"),
                .linkedFramework("Security"),
                .linkedFramework("CryptoKit"),
            ]
        ),
        .executableTarget(
            name: "SanctumHandsDaemon",
            dependencies: ["SanctumHandsCore"],
            path: "Sources/SanctumHandsDaemon"
        ),
        .testTarget(
            name: "SanctumHandsTests",
            dependencies: ["SanctumHandsCore"],
            path: "Tests/SanctumHandsTests"
        ),
    ]
)
