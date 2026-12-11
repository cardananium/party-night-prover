require "json"

package = JSON.parse(File.read(File.join(__dir__, "package.json")))

# The iOS half of @cardananium/prover-react-native (and of its -src variant,
# @cardananium/prover-react-native-src, which is this package with the Rust
# sources and package.json's "partyNightProver": { "build": "source" }).
#
# The prover is libpnp.a (rust/crates/host/pnp-ffi as a staticlib) with pnp.h.
# This package takes it, by default, as ios/Pnp.xcframework: the npm package
# does not carry it, and at `pod install` this podspec puts it in ios/
# (ios/pnp-prebuilt.rb) from PNP_PREBUILT_DIR when that is set, else from the
# GitHub release of the package's version, Pnp.xcframework.zip under
# v<version>, downloaded once (https only) and accepted only if its SHA-256 is
# the one the package records in ios/Pnp.xcframework.zip.sha256, as the Android
# module does with the AAR; in a checkout without that file, from a build of
# its own (npm run build:ios). So no line in the app's Podfile is needed for it.
#
# The -src variant (or PNP_BUILD_FROM_SOURCE=1 at `pod install` in a checkout)
# builds it instead, from the Rust sources, while Xcode builds the pod: a
# script phase (ios/pnp-source.rb, ios/pnp-source-build.sh) runs the release's
# build of the slice for the platform being built and puts libpnp.a in the
# pod's build directory, which the app links with -lpnp. `pod install` only
# checks that rustup, the pinned toolchain, the iOS targets and llvm-tools are
# there, and names what to install when one is not.
#
# It is a static library: linked into the app, never embedded. The
# TurboModule (cpp/PartyNightProver.cpp) is compiled by this pod against the
# React headers install_modules_dependencies provides and the generated
# RNPartyNightProverSpecJSI.h from the app's ReactCodegen pod;
# ios/PartyNightProverModule.mm registers it.
source_build = package.dig("partyNightProver", "build") == "source" || ENV["PNP_BUILD_FROM_SOURCE"] == "1"
if source_build
  require_relative "ios/pnp-source"
  pnp_source = PartyNightProverSource.prepare!(__dir__)
  Pod::UI.puts("PartyNightProver: libpnp.a is built from #{pnp_source.root} while Xcode builds the pod") if defined?(Pod::UI)
else
  require_relative "ios/pnp-prebuilt"
  pnp_prebuilt = PartyNightProverPrebuilt.ensure!(File.join(__dir__, "ios"), package["version"])
  Pod::UI.puts("PartyNightProver: #{pnp_prebuilt}") if defined?(Pod::UI)
end
Pod::Spec.new do |s|
  s.name         = "PartyNightProver"
  s.version      = package["version"]
  s.summary      = package["description"]
  s.homepage     = package["homepage"] || "https://github.com/cardananium/party-night-prover"
  s.license      = package["license"]
  s.authors      = package["author"] || "The Party Night Prover authors"

  # scripts/build-rust.sh builds against IPHONEOS_DEPLOYMENT_TARGET 16.0
  # (blst's ___chkstk_darwin needs a modern floor); an app below that
  # cannot link libpnp.a whatever this says.
  s.platforms    = { :ios => "16.0" }
  # Release tags are v<version> (v0.1.0 is the first).
  s.source       = { :git => "https://github.com/cardananium/party-night-prover.git", :tag => "v#{s.version}" }

  s.source_files = "ios/**/*.{h,mm}", "cpp/**/*.{h,cpp}"
  s.public_header_files = "ios/**/*.h"
  if source_build
    # libpnp.a, built by the script phase into the pod's build directory, which
    # is on the app's library search path; -lpnp through s.libraries below.
    s.script_phase = PartyNightProverSource.script_phase(pnp_source)
    # The phase also puts pnp.h there (and pnp_bench.h for a measurement build
    # only, so that cpp/'s __has_include(<pnp_bench.h>) matches the library).
    pnp_headers = "\"$(CONFIGURATION_BUILD_DIR)/pnp-include\""
  else
    s.vendored_frameworks = "ios/Pnp.xcframework"
    # pnp.h is inside the xcframework's Headers; CocoaPods adds the framework
    # slice's headers to the search path, this makes `#include <pnp.h>` from
    # cpp/ explicit rather than incidental.
    pnp_headers = "\"$(PODS_TARGET_SRCROOT)/ios/Pnp.xcframework/ios-arm64/Headers\""
  end

  # What libpnp.a itself needs, as rustc reports it for the static library
  # (Metal for pnp-metal, the seam's Apple GPU backend, selected by RN's checked
  # gpu:auto policy; CoreGraphics and CoreFoundation for the Metal bindings;
  # Security for the OS entropy; libiconv), and the C++ runtime for the module.
  s.frameworks = "Metal", "MetalPerformanceShaders", "CoreGraphics", "CoreFoundation", "Security"
  s.libraries  = source_build ? ["c++", "iconv", "pnp"] : ["c++", "iconv"]

  s.pod_target_xcconfig = {
    "CLANG_CXX_LANGUAGE_STANDARD" => "c++20",
    # pnp.h: the xcframework's, or the one the source build's phase puts beside libpnp.a.
    "HEADER_SEARCH_PATHS" => "#{pnp_headers} \"$(PODS_TARGET_SRCROOT)/cpp\"",
    # The simulator slice is arm64 only (ios-arm64-simulator: scripts/build-rust.sh
    # builds aarch64-apple-ios-sim; there is no x86_64-apple-ios build, as
    # there is no x86_64 Android image on this host either). A Release build
    # for the simulator compiles ARCHS = arm64 x86_64 by default, and
    # CocoaPods' [CP] Copy XCFrameworks then finds no slice matching both
    # ("Unable to find matching slice … for the current build architectures
    # (arm64 x86_64)") and the app's link fails with `library 'pnp' not
    # found` — observed on the example. Both the pod and
    # the app target drop x86_64 for the simulator.
    "EXCLUDED_ARCHS[sdk=iphonesimulator*]" => "x86_64",
  }
  s.user_target_xcconfig = {
    "EXCLUDED_ARCHS[sdk=iphonesimulator*]" => "x86_64",
  }

  # React Native >= 0.71: React-Core, RCT-Folly, glog, ReactCodegen,
  # ReactCommon/turbomodule/{core,bridging}, the folly compiler flags and
  # the C++ standard. RN >= 0.76 is new-architecture only.
  install_modules_dependencies(s)
end
