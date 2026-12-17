// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "FipsSignerKit",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "FipsSignerKit", targets: ["FipsSignerKit"]),
        .library(name: "FipsSignerSampleUI", targets: ["FipsSignerSampleUI"]),
    ],
    dependencies: [
        // Same secp256k1 package and version as Clave FIPS.
        .package(url: "https://github.com/21-DOT-DEV/swift-secp256k1.git", exact: "0.23.0"),
    ],
    targets: [
        .target(
            name: "FipsSignerKit",
            dependencies: [.product(name: "P256K", package: "swift-secp256k1")]
        ),
        .target(
            name: "FipsSignerSampleUI",
            dependencies: ["FipsSignerKit"]
        ),
        .testTarget(
            name: "FipsSignerKitTests",
            dependencies: ["FipsSignerKit", .product(name: "P256K", package: "swift-secp256k1")]
        ),
    ]
)
