# frozen_string_literal: true
#
# The React Native podspec's xcframework (packages/react-native/ios/pnp-prebuilt.rb):
# where it comes from, and the download's guarantees.
#
#   ruby packages/scripts/ios-prebuilt.test.rb
#
# Needs ruby with minitest (bundled with Ruby), zip and unzip. Serves its archives
# from a server on 127.0.0.1 over http, which PNP_ALLOW_INSECURE_RELEASE_URL=1
# admits; that the default refuses anything but https is one of the tests.

require "minitest/autorun"
require "digest"
require "fileutils"
require "socket"
require "tmpdir"
require_relative "../react-native/ios/pnp-prebuilt"

class IosPrebuiltTest < Minitest::Test
  P = PartyNightProverPrebuilt
  VERSION = "9.9.9"

  # A one-file-per-path HTTP server: answers GET /v<version>/<file> from `files`,
  # counts the requests.
  class Server
    attr_reader :port, :requests

    def initialize(files)
      @files = files
      @requests = 0
      @server = TCPServer.new("127.0.0.1", 0)
      @port = @server.addr[1]
      @thread = Thread.new { loop { serve(@server.accept) } }
    end

    def serve(client)
      line = client.gets.to_s
      while (header = client.gets) && header != "\r\n"; end
      @requests += 1
      path = line.split[1].to_s
      body = @files[path]
      if body
        client.write("HTTP/1.1 200 OK\r\nContent-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n")
        client.write(body)
      else
        client.write("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
      end
    ensure
      client.close
    end

    def close
      @thread.kill
      @server.close
    end
  end

  def setup
    @root = Dir.mktmpdir("pnp-prebuilt-test-")
    @ios = File.join(@root, "pkg", "ios")
    FileUtils.mkdir_p(@ios)
    @cache = File.join(@root, "cache")
  end

  def teardown
    @server&.close
    FileUtils.rm_rf(@root)
  end

  # An xcframework-shaped tree, zipped as the release zips it: Pnp.xcframework at
  # the root.
  def make_zip(&extra)
    src = File.join(@root, "src-#{rand(1 << 30)}")
    xcf = File.join(src, "Pnp.xcframework")
    FileUtils.mkdir_p(File.join(xcf, "ios-arm64", "Headers"))
    File.write(File.join(xcf, "Info.plist"), "<plist/>\n")
    File.write(File.join(xcf, "ios-arm64", "libpnp.a"), "!<arch>\n")
    File.write(File.join(xcf, "ios-arm64", "Headers", "pnp.h"), "/* pnp */\n")
    extra&.call(src)
    zip = File.join(src, "Pnp.xcframework.zip")
    Dir.chdir(src) { system("zip", "-q", "-r", "-y", zip, *Dir.children(src).reject { |n| n.end_with?(".zip") }, exception: true) }
    File.binread(zip)
  end

  def record(bytes)
    File.write(File.join(@ios, "Pnp.xcframework.zip.sha256"), "#{Digest::SHA256.hexdigest(bytes)}  Pnp.xcframework.zip\n")
  end

  def env(extra = {})
    { "PNP_DOWNLOAD_CACHE" => @cache, "PNP_RELEASE_BASE_URL" => "http://127.0.0.1:#{@server&.port}",
      "PNP_ALLOW_INSECURE_RELEASE_URL" => "1" }.merge(extra)
  end

  def serve(bytes)
    @server = Server.new("/v#{VERSION}/Pnp.xcframework.zip" => bytes)
  end

  def test_the_release_archive_is_downloaded_verified_and_unpacked_once
    bytes = make_zip
    record(bytes)
    serve(bytes)
    line = P.ensure!(@ios, VERSION, env: env)
    assert_match(/the release's Pnp.xcframework.zip/, line)
    assert File.file?(File.join(@ios, "Pnp.xcframework", "ios-arm64", "libpnp.a"))
    assert_equal 1, @server.requests
    assert_empty Dir.glob(File.join(@cache, "*.part"))
    # Verified and unpacked: a second install neither downloads nor unpacks.
    assert_match(/unpacked earlier/, P.ensure!(@ios, VERSION, env: env))
    assert_equal 1, @server.requests
    # Removed from ios/, it comes back from the cache without a download.
    FileUtils.rm_rf(File.join(@ios, "Pnp.xcframework"))
    P.ensure!(@ios, VERSION, env: env)
    assert_equal 1, @server.requests
    assert File.file?(File.join(@ios, "Pnp.xcframework", "Info.plist"))
  end

  def test_a_mismatch_is_refused_and_nothing_is_used
    record(make_zip)
    serve(make_zip { |src| File.write(File.join(src, "Pnp.xcframework", "Info.plist"), "<plist>other</plist>\n") })
    error = assert_raises(P::Error) { P.ensure!(@ios, VERSION, env: env) }
    assert_match(/has sha256 .*, the package expects .*nothing was used/, error.message)
    refute File.exist?(File.join(@ios, "Pnp.xcframework"))
    assert_empty Dir.glob(File.join(@cache, "*"))
  end

  def test_only_https_unless_admitted
    record(make_zip)
    serve(make_zip)
    error = assert_raises(P::Error) { P.ensure!(@ios, VERSION, env: env("PNP_ALLOW_INSECURE_RELEASE_URL" => nil)) }
    assert_match(/is not https/, error.message)
    assert_equal 0, @server.requests
  end

  def test_offline_says_so_and_how_to_do_without
    record(make_zip)
    port = TCPServer.new("127.0.0.1", 0).then { |s| s.addr[1].tap { s.close } }
    error = assert_raises(P::Error) do
      P.ensure!(@ios, VERSION, env: env("PNP_RELEASE_BASE_URL" => "http://127.0.0.1:#{port}"))
    end
    assert_match(/cannot download .*Pnp.xcframework.zip .*PNP_PREBUILT_DIR/, error.message)
    refute File.exist?(File.join(@ios, "Pnp.xcframework"))
  end

  def test_a_missing_release_is_an_http_error
    record(make_zip)
    @server = Server.new({})
    error = assert_raises(P::Error) { P.ensure!(@ios, VERSION, env: env) }
    assert_match(/answered HTTP 404/, error.message)
  end

  def test_an_entry_outside_the_xcframework_is_refused
    bytes = make_zip { |src| File.write(File.join(src, "evil.txt"), "x") }
    record(bytes)
    serve(bytes)
    error = assert_raises(P::Error) { P.ensure!(@ios, VERSION, env: env) }
    assert_match(/not a path under Pnp.xcframework/, error.message)
    refute File.exist?(File.join(@ios, "Pnp.xcframework"))
  end

  def test_a_parent_segment_is_refused
    bytes = make_zip
    # Rewrite one entry's name to climb out (zip will not store "..", so patch the bytes:
    # "Pnp.xcframework/ios-arm64/libpnp.a" -> "Pnp.xcframework/../../../xlibpnp.a", same length).
    evil = bytes.gsub("Pnp.xcframework/ios-arm64/libpnp.a", "Pnp.xcframework/../../../.libpnp.a")
    refute_equal bytes, evil
    record(evil)
    serve(evil)
    error = assert_raises(P::Error) { P.ensure!(@ios, VERSION, env: env) }
    assert_match(/not a path under Pnp.xcframework/, error.message)
    refute File.exist?(File.join(@root, "pkg", ".libpnp.a"))
  end

  def test_a_symbolic_link_is_refused
    bytes = make_zip { |src| File.symlink("/etc", File.join(src, "Pnp.xcframework", "etc")) }
    record(bytes)
    serve(bytes)
    error = assert_raises(P::Error) { P.ensure!(@ios, VERSION, env: env) }
    assert_match(/symbolic link/, error.message)
    refute File.exist?(File.join(@ios, "Pnp.xcframework"))
  end

  def test_pnp_prebuilt_dir_wins_and_is_copied
    bytes = make_zip
    record(bytes)
    dir = File.join(@root, "prebuilt")
    FileUtils.mkdir_p(File.join(dir, "Pnp.xcframework"))
    File.write(File.join(dir, "Pnp.xcframework", "Info.plist"), "<plist>local</plist>\n")
    line = P.ensure!(@ios, VERSION, env: env("PNP_PREBUILT_DIR" => dir))
    assert_match(/copied from PNP_PREBUILT_DIR/, line)
    assert_equal "<plist>local</plist>\n", File.read(File.join(@ios, "Pnp.xcframework", "Info.plist"))
    # Without the variable the recorded release replaces it again.
    serve(bytes)
    P.ensure!(@ios, VERSION, env: env)
    assert_equal "<plist/>\n", File.read(File.join(@ios, "Pnp.xcframework", "Info.plist"))
  end

  def test_a_checkout_without_a_record_uses_its_own_build_or_says_what_to_do
    error = assert_raises(P::Error) { P.ensure!(@ios, VERSION, env: env) }
    assert_match(/PNP_PREBUILT_DIR .*npm run build:ios/, error.message)
    FileUtils.mkdir_p(File.join(@ios, "Pnp.xcframework"))
    File.write(File.join(@ios, "Pnp.xcframework", "Info.plist"), "<plist/>\n")
    assert_match(/a local build/, P.ensure!(@ios, VERSION, env: env))
  end

  def test_an_entry_with_other_attributes_is_checked_too
    # An entry written by another system (FAT attributes) that the long listing
    # shows differently: its name must still pass the checks.
    zip = File.join(@root, "fat.zip")
    script = <<~PY
      import sys, zipfile
      with zipfile.ZipFile(sys.argv[1], "w") as z:
          for name, data in [("Pnp.xcframework/Info.plist", b"<plist/>"), ("outside/../../evil.txt", b"x")]:
              info = zipfile.ZipInfo(name)
              info.create_system = 0
              z.writestr(info, data)
    PY
    system("python3", "-c", script, zip, exception: true)
    bytes = File.binread(zip)
    record(bytes)
    serve(bytes)
    error = assert_raises(P::Error) { P.ensure!(@ios, VERSION, env: env) }
    assert_match(%r{'outside/\.\./\.\./evil\.txt' is not a path under}, error.message)
    refute File.exist?(File.join(@ios, "Pnp.xcframework"))
  end

  def test_a_tree_changed_since_it_was_verified_is_unpacked_again
    bytes = make_zip
    record(bytes)
    serve(bytes)
    P.ensure!(@ios, VERSION, env: env)
    lib = File.join(@ios, "Pnp.xcframework", "ios-arm64", "libpnp.a")
    File.write(lib, "")
    assert_match(/as Pnp.xcframework.zip.sha256 says/, P.ensure!(@ios, VERSION, env: env))
    assert_equal "!<arch>\n", File.read(lib)
    assert_equal 1, @server.requests, "unpacked again from the cache, not downloaded again"
  end

  def test_a_relative_prebuilt_dir_is_refused
    error = assert_raises(P::Error) { P.ensure!(@ios, VERSION, env: env("PNP_PREBUILT_DIR" => "relative/dir")) }
    assert_match(/must be an absolute path/, error.message)
  end

  def test_replacing_survives_a_target_that_appears_or_vanishes
    target = File.join(@ios, "Pnp.xcframework")
    staging = Dir.mktmpdir(".x.", @ios)
    fresh = File.join(staging, "fresh")
    FileUtils.mkdir_p(fresh)
    File.write(File.join(fresh, "Info.plist"), "fresh")
    FileUtils.mkdir_p(target)
    File.write(File.join(target, "Info.plist"), "old")
    P.replace(fresh, target, staging)
    assert_equal "fresh", File.read(File.join(target, "Info.plist"))
    FileUtils.rm_rf(staging)
  end

  def test_a_malformed_record_is_refused
    File.write(File.join(@ios, "Pnp.xcframework.zip.sha256"), "abc  Pnp.xcframework.zip\n")
    error = assert_raises(P::Error) { P.ensure!(@ios, VERSION, env: env) }
    assert_match(/expected '<sha256>  Pnp.xcframework.zip'/, error.message)
  end
end
