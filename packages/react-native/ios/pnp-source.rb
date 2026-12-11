# frozen_string_literal: true
#
# The source build of the prover for PartyNightProver.podspec: what the
# @cardananium/prover-react-native-src package does instead of downloading
# Pnp.xcframework (ios/pnp-prebuilt.rb). It is chosen by the package's
# package.json ("partyNightProver": { "build": "source" }, which the -src
# package's pack script writes), or by PNP_BUILD_FROM_SOURCE=1 at `pod install`
# in a checkout of the repository.
#
# At `pod install` it finds the Rust sources and checks the tools the build
# will need, naming what to install when one is missing; it builds nothing.
# The build is a script phase of the pod (ios/pnp-source-build.sh), which runs
# while Xcode builds the pod, before its C++ compiles: libpnp.a for the
# platform being built (aarch64-apple-ios for a device, aarch64-apple-ios-sim
# for the simulator) through the sources' scripts/build-ios-staticlib.sh, the
# build step of the release's xcframework, into the pod's build directory,
# where the application's link finds it (-lpnp), with pnp.h in pnp-include/
# beside it (and pnp_bench.h for a measurement build only, as the xcframework
# carries it only then: the module's __has_include(<pnp_bench.h>) must agree
# with the library's exports).
#
# The sources are, in order:
#   1. PNP_PROVER_SOURCE (environment): the root of a checkout or of an unpacked
#      source tree (rust/Cargo.toml, rust-toolchain.toml, scripts/), absolute;
#   2. the package's prover-src/pnp (the -src tarball);
#   3. the checkout the package lies in (packages/react-native of the repository).
#
# packages/scripts/ios-source.test.rb holds this file's checks.

require "open3"

module PartyNightProverSource
  TARGETS = %w[aarch64-apple-ios aarch64-apple-ios-sim].freeze

  class Error < StandardError; end

  # What the podspec needs: the sources' root, absolute and resolved (the script
  # phase is handed this path, not one relative to the pod's directory, which may
  # be a symbolic link), and whether they carry the measurement build's.
  Prepared = Struct.new(:root, :bench, keyword_init: true)

  def self.prepare!(pod_dir, env: ENV, check_tools: true)
    root = source_root(pod_dir, env)
    preflight!(root, env) if check_tools
    Prepared.new(root: root, bench: File.directory?(File.join(root, "rust/crates/test/pnp-workload")))
  end

  def self.source_tree?(dir)
    %w[rust/Cargo.toml rust/Cargo.lock rust-toolchain.toml scripts/build-ios-staticlib.sh scripts/path-remap.sh]
      .all? { |f| File.file?(File.join(dir, f)) }
  end

  def self.source_root(pod_dir, env)
    given = env["PNP_PROVER_SOURCE"].to_s
    unless given.empty?
      unless given.start_with?("/")
        raise Error, "PartyNightProver: PNP_PROVER_SOURCE must be an absolute path (pod install does not run in " \
                     "the directory it was set in): #{given}"
      end
      return File.realpath(given) if source_tree?(given)

      raise Error, "PartyNightProver: PNP_PROVER_SOURCE=#{given} is not the root of the prover's sources " \
                   "(rust/Cargo.toml, rust-toolchain.toml, scripts/build-ios-staticlib.sh)"
    end
    [File.join(pod_dir, "prover-src", "pnp"), File.expand_path("../..", pod_dir)].each do |candidate|
      return File.realpath(candidate) if source_tree?(candidate)
    end
    raise Error, "PartyNightProver: no Rust sources to build libpnp from: the package has no prover-src/ " \
                 "(it is not the -src package) and lies in no checkout of the repository; set PNP_PROVER_SOURCE"
  end

  def self.pinned(root)
    line = File.read(File.join(root, "rust-toolchain.toml"))[/^channel\s*=\s*"([^"]+)"/, 1]
    raise Error, "PartyNightProver: #{root}/rust-toolchain.toml names no channel" unless line

    line
  end

  # rustup, the pinned toolchain, the two iOS targets, llvm-tools and an iOS SDK.
  def self.preflight!(root, env)
    toolchain = pinned(root)
    cargo_bin = File.join(env["CARGO_HOME"].to_s.empty? ? File.join(Dir.home, ".cargo") : env["CARGO_HOME"], "bin")
    path = [env["PATH"].to_s, cargo_bin].join(File::PATH_SEPARATOR)
    rustup = find("rustup", path)
    unless rustup
      raise Error, "PartyNightProver: rustup is not installed (neither on PATH nor in #{cargo_bin}): install it " \
                   "from https://rustup.rs, then: rustup toolchain install #{toolchain} --profile minimal " \
                   "--target #{TARGETS.join(' --target ')} --component llvm-tools"
    end
    toolchains, = Open3.capture2e(rustup, "toolchain", "list")
    unless toolchains.lines.any? { |l| l.start_with?("#{toolchain}-") }
      raise Error, "PartyNightProver: the Rust toolchain #{toolchain} (the sources' rust-toolchain.toml) is not " \
                   "installed: rustup toolchain install #{toolchain} --profile minimal " \
                   "--target #{TARGETS.join(' --target ')} --component llvm-tools"
    end
    installed, = Open3.capture2e(rustup, "target", "list", "--installed", "--toolchain", toolchain)
    missing = TARGETS - installed.lines.map(&:strip)
    unless missing.empty?
      raise Error, "PartyNightProver: the Rust target(s) #{missing.join(', ')} are not installed for #{toolchain}: " \
                   "rustup target add --toolchain #{toolchain} #{missing.join(' ')}"
    end
    components, = Open3.capture2e(rustup, "component", "list", "--installed", "--toolchain", toolchain)
    unless components.lines.any? { |l| l.start_with?("llvm-tools") }
      raise Error, "PartyNightProver: rustup's llvm-tools component (llvm-strip, which strips the library's " \
                   "debug information as the release does) is not installed for #{toolchain}: " \
                   "rustup component add llvm-tools --toolchain #{toolchain}"
    end
    xcrun = find("xcrun", path) || "xcrun"
    _, status = Open3.capture2e(xcrun, "--sdk", "iphoneos", "--show-sdk-path")
    return if status.success?

    raise Error, "PartyNightProver: xcrun finds no iOS SDK: install Xcode, select it with xcode-select, " \
                 "and accept its licence once (sudo xcodebuild -license accept)"
  end

  def self.find(name, path)
    path.split(File::PATH_SEPARATOR).each do |dir|
      next if dir.empty?

      candidate = File.join(dir, name)
      return candidate if File.file?(candidate) && File.executable?(candidate)
    end
    nil
  end

  # The pod's script phase: the build for the platform being built, before the
  # module's C++ compiles. Always run; cargo decides what is out of date.
  def self.script_phase(prepared)
    {
      name: "[PartyNightProver] libpnp from the Rust sources",
      script: "PNP_PROVER_SOURCE=#{shell_quote(prepared.root)} " \
              "/bin/bash \"${PODS_TARGET_SRCROOT}/ios/pnp-source-build.sh\"",
      execution_position: :before_compile,
      # Joined, so that no line reads as an absolute path to a header (the release's
      # check-no-home-paths.mjs reads this file in both tarballs).
      output_files: ["${CONFIGURATION_BUILD_DIR}/libpnp.a", File.join("${CONFIGURATION_BUILD_DIR}", "pnp-include", "pnp.h")],
      always_out_of_date: "1",
    }
  end

  def self.shell_quote(text)
    "'#{text.gsub("'", %q('"'"'))}'"
  end
end
