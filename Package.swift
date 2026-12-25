// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Wirefire",
    defaultLocalization: "en",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "WireCore", targets: ["WireCore"]),
        .library(name: "WireCapture", targets: ["WireCapture"]),
        .executable(name: "wirefire", targets: ["wirefire"]),
        .executable(name: "WirefireApp", targets: ["WirefireApp"]),
    ],
    targets: [
        .systemLibrary(name: "CPcap"),
        // Dissection, analysis, filtering. No UI, no privileges, no I/O beyond reading files.
        .target(name: "WireCore"),
        // Live sources: Apple's tcpdump, SSH, and the socket table.
        .target(name: "WireCapture", dependencies: ["WireCore", "CPcap"]),
        .executableTarget(name: "wirefire", dependencies: ["WireCore", "WireCapture"]),
        .executableTarget(name: "WirefireApp", dependencies: ["WireCore", "WireCapture"]),
        .testTarget(
            name: "WireCoreTests",
            dependencies: ["WireCore"],
            resources: [.copy("Fixtures")]
        ),
        .testTarget(name: "WireCaptureTests", dependencies: ["WireCapture", "WireCore"]),
    ],
    swiftLanguageModes: [.v6]
)
