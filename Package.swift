// swift-tools-version: 6.2.3

import PackageDescription

import class Foundation.ProcessInfo

let package = Package(
    name: "swift-opa-sdk",
    platforms: [
        .macOS(.v15),
        .iOS(.v18),
    ],
    products: [
        .library(
            name: "SwiftOPASDK",
            targets: ["SwiftOPASDK"]
        ),
        .library(
            name: "RegoExtensions",
            targets: ["RegoExtensions"]
        ),
    ],
    dependencies: [
        .package(url: "https://github.com/open-policy-agent/swift-opa", from: "0.0.12"),
        .package(url: "https://github.com/apple/swift-certificates.git", from: "1.0.0"),
        .package(url: "https://github.com/apple/swift-collections", from: "1.1.0"),
        .package(url: "https://github.com/apple/swift-log", from: "1.7.1"),
        .package(url: "https://github.com/apple/swift-nio.git", from: "2.100.0"),
        .package(url: "https://github.com/apple/swift-nio-ssl.git", from: "2.30.0"),
        .package(url: "https://github.com/swift-server/async-http-client", from: "1.34.0"),
        // TODO: Swap for whatever our solution ends up being.
        // Placeholder until we decide how to handle tar.gz wrangling:
        .package(url: "https://github.com/tsolomko/SWCompression", from: "4.9.1"),
        .package(url: "https://github.com/jpsim/Yams", from: "6.2.1"),
    ],
    targets: [
        .target(
            name: "SwiftOPASDK",
            dependencies: [
                .product(name: "SwiftOPA", package: "swift-opa"),
                .product(name: "Yams", package: "Yams"),
                "Config",
                "RegoExtensions",
                "Runtime",
            ]
        ),
        .target(
            name: "Config",
            dependencies: [
                .product(name: "SwiftOPA", package: "swift-opa")
            ],
            path: "Sources/Config"
        ),
        .target(
            name: "RegoExtensions",
            dependencies: [
                .product(name: "SwiftOPA", package: "swift-opa"),
                .product(name: "Yams", package: "Yams"),
            ],
            path: "Sources/RegoExtensions"
        ),
        .target(
            name: "Runtime",
            dependencies: [
                "Config",
                "RegoExtensions",
                .product(name: "AsyncHTTPClient", package: "async-http-client"),
                .product(name: "DequeModule", package: "swift-collections"),
                .product(name: "Logging", package: "swift-log"),
                .product(name: "SwiftOPA", package: "swift-opa"),
                .product(name: "SWCompression", package: "SWCompression"),
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "Yams", package: "Yams"),
            ],
            path: "Sources/Runtime"
        ),
        .testTarget(
            name: "SwiftOPASDKTests",
            dependencies: ["SwiftOPASDK"]
        ),
        .testTarget(
            name: "ConfigTests",
            dependencies: ["Config"]
        ),
        .testTarget(
            name: "RegoExtensionTests",
            dependencies: ["RegoExtensions"]
        ),
        .testTarget(
            name: "RuntimeTests",
            dependencies: [
                "Runtime",
                .product(name: "NIOCore", package: "swift-nio"),
                .product(name: "NIOPosix", package: "swift-nio"),
                .product(name: "NIOHTTP1", package: "swift-nio"),
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "X509", package: "swift-certificates"),
            ]
        ),
    ]
)

// Swift Package Index adds SPI_GENERATE_DOCS (https://github.com/SwiftPackageIndex/SwiftPackageIndex-Server/issues/2336)
// when building documentation.
let spiGenerateDocs = ProcessInfo.processInfo.environment["SPI_GENERATE_DOCS"] != nil

// Conditionally add the swift-docc plugin only when previewing docs locally.
// Preview with:
// ```
// SWIFT_PREVIEW_DOCS=1 swift package --disable-sandbox preview-documentation --target Runtime
// ```
let previewDocs = ProcessInfo.processInfo.environment["SWIFT_PREVIEW_DOCS"] != nil
let addDoccPlugin = previewDocs || spiGenerateDocs

// If the `SWIFT_OPA_ALLOW_SWIFT_CRYPTO_BETA` environment variable is set
// swift-opa-sdk will accept swift-crypto beta releases as a dependency.
//
// Note: A beta release can only be used if other packages in the dependency tree
// that have a direct dependency on swift-crypto accept beta releases as well.
if ProcessInfo.processInfo.environment["SWIFT_OPA_ALLOW_SWIFT_CRYPTO_BETA"] == nil {
    package.dependencies += [
        .package(url: "https://github.com/apple/swift-crypto.git", "1.0.0"..<"5.0.0")
    ]
} else {
    package.dependencies += [
        .package(url: "https://github.com/apple/swift-crypto.git", "1.0.0"..<"5.0.0-beta.max")
    ]
}

if addDoccPlugin {
    package.dependencies.append(
        .package(url: "https://github.com/swiftlang/swift-docc-plugin", from: "1.5.0")
    )
}
