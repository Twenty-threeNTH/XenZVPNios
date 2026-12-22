// swift-tools-version: 5.9

import PackageDescription

let package = Package(
    name: "XenZCore",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "XenZCore",
            targets: ["XenZCore"]
        ),
    ],
    dependencies: [
        .package(url: "https://github.com/jpsim/Yams.git", from: "5.1.3"),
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
