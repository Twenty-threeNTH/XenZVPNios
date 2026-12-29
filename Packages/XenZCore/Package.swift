// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "XenZCore",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
        .tvOS(.v17),
    ],
    products: [
        .library(
            name: "XenZCore",
            targets: ["XenZCore"]
        ),
    ],
    dependencies: [
        .package(url: "https://github.com/jpsim/Yams.git", from: "6.4.1"),
    ],
    targets: [
        .target(
            name: "XenZCore",
            dependencies: [
                .product(name: "Yams", package: "Yams"),
            ]
        ),
        .testTarget(
            name: "XenZCoreTests",
            dependencies: ["XenZCore"]
        ),
    ]
)
