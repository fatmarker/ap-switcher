// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "APSwitcher",
    platforms: [
        .macOS(.v14)
    ],
    targets: [
        .target(name: "ForcedAssociationBridge", path: "Sources/ForcedAssociationBridge", publicHeadersPath: "include"),
        .executableTarget(
            name: "APSwitcher",
            dependencies: ["ForcedAssociationBridge"],
            path: "Sources/APSwitcher"
        ),
        .testTarget(name: "APSwitcherTests", dependencies: ["APSwitcher", "ForcedAssociationBridge"])
    ]
)
