// swift-tools-version: 6.0
//
// The Swift package of the Party Night Prover: the `PartyNightProver` library
// (bindings/swift/Sources) over the prover's C library, which comes as the
// binary target `Pnp` (Pnp.xcframework: libpnp.a for ios-arm64 and
// ios-arm64-simulator, with pnp.h and the `Pnp` clang module). iOS only.
//
// Where Pnp.xcframework comes from, first match wins:
//   1. PNP_PREBUILT_DIR in the environment: an absolute path to a directory that
//      holds a Pnp.xcframework (scripts/build-xcframework.sh --out DIR). It
//      replaces the binary of whatever resolves this package, a remote
//      dependency's included, and no checksum is checked: it is for building
//      and testing this repository. Xcode started from the Dock does not see a
//      shell's variables;
//   2. bindings/swift/Pnp.xcframework, where scripts/build-xcframework.sh puts
//      it by default (ignored by git). SwiftPM caches a manifest's evaluation by
//      its text and environment, not by the files beside it: after building or
//      removing that xcframework, run `swift package purge-cache` (or build with
//      `--manifest-cache none`), or set PNP_PREBUILT_DIR, as the repository's
//      scripts do;
//   3. the GitHub release of this version: Pnp.xcframework.zip under the tag
//      v<releaseVersion>, verified by SwiftPM against `releaseChecksum`. This is
//      what an application that depends on the package by its URL gets.
//
// A release records its version and the archive's checksum below in the
// commit its tag (v<version>) names; scripts/ci/check-swift-release.sh holds
// the two to the tag and the uploaded archive. One version covers every package
// of the project.

import Foundation
import PackageDescription

let releaseVersion = "0.1.0"
// The SHA-256 of the release's Pnp.xcframework.zip; set by the release.
let releaseChecksum = "0000000000000000000000000000000000000000000000000000000000000000"
let releaseURL =
    "https://github.com/cardananium/party-night-prover/releases/download/v\(releaseVersion)/Pnp.xcframework.zip"

let packageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent().path
let localXCFramework = "bindings/swift/Pnp.xcframework"

/// `path` (absolute) relative to the package directory, lexically: SwiftPM takes
/// a binary target's local path relative to the package root and joins the two
/// as text, so neither side may have its symbolic links resolved (that would
/// turn /tmp into /private/tmp on one side only).
func relativeToPackage(_ path: String) -> String {
    // The components of an absolute path, `.` and `..` applied as text (never
    // NSString.standardizingPath, which also drops a /private prefix).
    func components(_ path: String) -> [String] {
        var out: [String] = []
        for part in path.split(separator: "/").map(String.init) where part != "." {
            if part == ".." { _ = out.popLast() } else { out.append(part) }
        }
        return out
    }
    let from = components(packageDir)
    let to = components(path)
    var common = 0
    while common < min(from.count, to.count) && from[common] == to[common] { common += 1 }
    return (Array(repeating: "..", count: from.count - common) + to[common...]).joined(separator: "/")
}

func pnpBinaryTarget() -> Target {
    if let dir = ProcessInfo.processInfo.environment["PNP_PREBUILT_DIR"], !dir.isEmpty {
        guard dir.hasPrefix("/") else {
            fatalError("PNP_PREBUILT_DIR must be an absolute path (a manifest does not run in the shell's directory): \(dir)")
        }
        return .binaryTarget(name: "Pnp", path: relativeToPackage(dir + "/Pnp.xcframework"))
    }
    if FileManager.default.fileExists(atPath: packageDir + "/" + localXCFramework) {
        return .binaryTarget(name: "Pnp", path: localXCFramework)
    }
    guard releaseChecksum.contains(where: { $0 != "0" }) else {
        fatalError("""
            PartyNightProver \(releaseVersion) has no published Pnp.xcframework.zip yet (releaseChecksum is \
            the placeholder). In a checkout, build one with scripts/build-xcframework.sh and set \
            PNP_PREBUILT_DIR to the directory that holds it; otherwise depend on a released version.
            """)
    }
    return .binaryTarget(name: "Pnp", url: releaseURL, checksum: releaseChecksum)
}

let package = Package(
    name: "PartyNightProver",
    platforms: [
        // The deployment target libpnp.a is built for (IPHONEOS_DEPLOYMENT_TARGET
        // in scripts/build-xcframework.sh).
        .iOS(.v16)
    ],
    products: [
        .library(name: "PartyNightProver", targets: ["PartyNightProver"])
    ],
    targets: [
        pnpBinaryTarget(),
        .target(
            name: "PartyNightProver",
            dependencies: ["Pnp"],
            path: "bindings/swift/Sources/PartyNightProver",
            resources: [
                // The required-reason APIs the static library calls (file
                // timestamps, disk space), declared for the app's privacy report.
                .copy("PrivacyInfo.xcprivacy"),
                // The Metal libraries prebuilt for iPhones, loaded by default
                // (Gpu.bundledLibraryDirectory); built and checked by
                // scripts/build-xcframework.sh --metallibs.
                .copy("MetalProfiles"),
            ],
            // What libpnp.a needs from the system: the list rustc reports for the
            // static library (scripts/build-xcframework.sh checks that every entry
            // is named here). A static library carries no link commands of its own.
            linkerSettings: [
                .linkedFramework("Metal"),
                .linkedFramework("CoreGraphics"),
                .linkedFramework("CoreFoundation"),
                .linkedFramework("Security"),
                .linkedLibrary("iconv"),
            ]
        ),
        .testTarget(
            name: "PartyNightProverTests",
            dependencies: ["PartyNightProver"],
            path: "bindings/swift/Tests/PartyNightProverTests",
            resources: [.copy("Fixtures")]
        ),
    ]
)
