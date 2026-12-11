# frozen_string_literal: true
#
# The React Native podspec's source build (packages/react-native/ios/pnp-source.rb):
# where the sources are found, what `pod install` checks and how it names what is
# missing, and the script phase it hands to the pod.
#
#   ruby packages/scripts/ios-source.test.rb
#
# Needs ruby with minitest (bundled with Ruby). The tools are stand-ins: shell
# scripts named rustup and xcrun on a PATH of the test's own.

require "minitest/autorun"
require "fileutils"
require "tmpdir"
require_relative "../react-native/ios/pnp-source"

class IosSourceTest < Minitest::Test
  S = PartyNightProverSource

  def setup
    @dir = Dir.mktmpdir("pnp-source-test-")
    @pod = File.join(@dir, "app", "node_modules", "pkg")
    FileUtils.mkdir_p(@pod)
    @bin = File.join(@dir, "bin")
    FileUtils.mkdir_p(@bin)
  end

  def teardown
    FileUtils.rm_rf(@dir)
  end

  def tree(root, channel: "1.99.1")
    %w[rust/Cargo.toml rust/Cargo.lock scripts/build-ios-staticlib.sh scripts/path-remap.sh].each do |f|
      FileUtils.mkdir_p(File.dirname(File.join(root, f)))
      File.write(File.join(root, f), "")
    end
    File.write(File.join(root, "rust-toolchain.toml"), "[toolchain]\nchannel = \"#{channel}\"\n")
    root
  end

  # rustup and xcrun that answer as told.
  def tools(toolchains: "1.99.1-aarch64-apple-darwin (active)\n", targets: "aarch64-apple-ios\naarch64-apple-ios-sim\n",
            components: "llvm-tools-aarch64-apple-darwin\nrustc-aarch64-apple-darwin\n", sdk: true)
    File.write(File.join(@bin, "rustup"), <<~SH)
      #!/bin/sh
      case "$1 $2" in
        "toolchain list") printf '%s' '#{toolchains}' ;;
        "target list") printf '%s' '#{targets}' ;;
        "component list") printf '%s' '#{components}' ;;
      esac
    SH
    File.write(File.join(@bin, "xcrun"), "#!/bin/sh\n#{sdk ? 'echo /sdk' : 'echo no SDK >&2; exit 1'}\n")
    FileUtils.chmod(0o755, [File.join(@bin, "rustup"), File.join(@bin, "xcrun")])
    { "PATH" => "#{@bin}:/usr/bin:/bin", "CARGO_HOME" => File.join(@dir, "no-cargo") }
  end

  def test_the_packages_own_sources_come_first
    tree(File.join(@pod, "prover-src", "pnp"))
    prepared = S.prepare!(@pod, env: tools)
    assert_equal File.realpath(File.join(@pod, "prover-src", "pnp")), prepared.root
    refute prepared.bench
  end

  def test_a_checkout_is_the_fallback_and_bench_follows_the_tree
    root = tree(File.expand_path("../..", @pod))
    FileUtils.mkdir_p(File.join(root, "rust/crates/test/pnp-workload"))
    prepared = S.prepare!(@pod, env: tools)
    assert_equal File.realpath(root), prepared.root
    assert prepared.bench
  end

  def test_pnp_prover_source_must_be_absolute_and_a_source_tree
    error = assert_raises(S::Error) { S.prepare!(@pod, env: tools.merge("PNP_PROVER_SOURCE" => "relative/dir")) }
    assert_match(/must be an absolute path/, error.message)
    error = assert_raises(S::Error) { S.prepare!(@pod, env: tools.merge("PNP_PROVER_SOURCE" => @dir)) }
    assert_match(/is not the root of the prover's sources/, error.message)
    other = tree(File.join(@dir, "elsewhere"))
    assert_equal File.realpath(other), S.prepare!(@pod, env: tools.merge("PNP_PROVER_SOURCE" => other)).root
  end

  def test_no_sources_says_so
    error = assert_raises(S::Error) { S.prepare!(@pod, env: tools) }
    assert_match(/no Rust sources/, error.message)
  end

  def test_a_missing_tool_is_named_with_its_install_command
    tree(File.join(@pod, "prover-src", "pnp"))
    env = tools
    File.delete(File.join(@bin, "rustup"))
    error = assert_raises(S::Error) { S.prepare!(@pod, env: env) }
    assert_match(%r{rustup is not installed .*https://rustup\.rs.*rustup toolchain install 1\.99\.1}, error.message)

    error = assert_raises(S::Error) { S.prepare!(@pod, env: tools(toolchains: "stable-aarch64-apple-darwin\n")) }
    assert_match(/toolchain\s1\.99\.1 .*is not installed: rustup toolchain install 1\.99\.1 .*--target aarch64-apple-ios-sim/, error.message)

    error = assert_raises(S::Error) { S.prepare!(@pod, env: tools(targets: "aarch64-apple-ios\n")) }
    assert_match(/aarch64-apple-ios-sim are not installed for 1\.99\.1: rustup target add --toolchain\s1\.99\.1 aarch64-apple-ios-sim/, error.message)

    error = assert_raises(S::Error) { S.prepare!(@pod, env: tools(components: "rustc-aarch64-apple-darwin\n")) }
    assert_match(/llvm-tools .*rustup component add llvm-tools --toolchain\s1\.99\.1/, error.message)

    error = assert_raises(S::Error) { S.prepare!(@pod, env: tools(sdk: false)) }
    assert_match(/no iOS SDK/, error.message)
  end

  def test_the_pinned_channel_is_the_sources_own
    tree(File.join(@pod, "prover-src", "pnp"), channel: "1.42.0")
    error = assert_raises(S::Error) { S.prepare!(@pod, env: tools) }
    assert_match(/toolchain\s1\.42\.0/, error.message)
  end

  def test_a_symlinked_pod_under_a_path_with_a_space_gets_the_resolved_absolute_root
    real = File.join(@dir, "My Wallet", "node_modules", "pkg")
    FileUtils.mkdir_p(real)
    tree(File.join(real, "prover-src", "pnp"))
    link = File.join(@dir, "linked-pkg")
    File.symlink(real, link)
    prepared = S.prepare!(link, env: tools)
    assert_equal File.realpath(File.join(real, "prover-src", "pnp")), prepared.root
    script = S.script_phase(prepared)[:script]
    assert_includes script, "PNP_PROVER_SOURCE='#{prepared.root}'"
    assert_includes script, "My Wallet"
  end

  def test_the_script_phase_builds_before_the_compile_into_the_pods_directory
    tree(File.join(@pod, "prover-src", "pnp"))
    phase = S.script_phase(S.prepare!(@pod, env: tools))
    assert_equal :before_compile, phase[:execution_position]
    assert_equal ["${CONFIGURATION_BUILD_DIR}/libpnp.a", "${CONFIGURATION_BUILD_DIR}/pnp-include/pnp.h"], phase[:output_files]
    assert_equal "1", phase[:always_out_of_date]
    assert_includes phase[:script], "PNP_PROVER_SOURCE='#{File.realpath(File.join(@pod, "prover-src", "pnp"))}'"
    assert_includes phase[:script], "${PODS_TARGET_SRCROOT}/ios/pnp-source-build.sh"
  end
end
