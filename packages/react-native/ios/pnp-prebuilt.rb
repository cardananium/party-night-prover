# frozen_string_literal: true
#
# Where PartyNightProver.podspec gets ios/Pnp.xcframework (libpnp.a for the
# device and the arm64 simulator, with pnp.h): the npm package does not carry
# it. At `pod install` the podspec calls PartyNightProverPrebuilt.ensure!,
# which takes, in order:
#
#   1. PNP_PREBUILT_DIR (environment): a directory that holds a Pnp.xcframework
#      (scripts/build-xcframework.sh --out DIR, or the bench build for the
#      example), copied into ios/;
#   2. the GitHub release of the package's version, when the package records
#      the release's archive (ios/Pnp.xcframework.zip.sha256, written by the
#      release, as android/prover-android.aar.sha256 is for the AAR):
#      Pnp.xcframework.zip is downloaded once into a cache, accepted only if its
#      SHA-256 is the recorded one, and unpacked into ios/;
#   3. an ios/Pnp.xcframework already there and not from a release: a
#      checkout's own build (npm run build:ios).
#
# The download, as the Android module's:
#   * https only (PNP_ALLOW_INSECURE_RELEASE_URL=1 admits an http: base, for a
#     mirror under test; PNP_RELEASE_BASE_URL replaces the release's base URL),
#     every redirect too;
#   * into a temporary file of its own in the cache, renamed into place only
#     once its SHA-256 is the recorded one, so two installs sharing the cache
#     cannot clobber each other; a temporary file a killed install left is
#     removed by a later one once it is a day old;
#   * a mismatch is refused and nothing is used; a failed connection says so,
#     with the cache's path and how to install without the download;
#   * the archive's entries are all checked before any is unpacked: every name
#     unzip lists under Pnp.xcframework/, every path segment [A-Za-z0-9_.+-]+
#     and none "." or "..", no symbolic link; it is unpacked into a staging
#     directory beside ios/Pnp.xcframework, which is replaced only by a
#     complete unpacking (renames, tried again if a concurrent install moves
#     things in between); .Pnp.xcframework.verified records the archive's
#     SHA-256 and the unpacked files' sizes, and a tree that no longer matches
#     is unpacked again.
#
# PNP_PREBUILT_DIR must be an absolute path.
#
# The cache is PNP_DOWNLOAD_CACHE, else ~/Library/Caches/cardananium-prover
# (macOS) or $XDG_CACHE_HOME/cardananium-prover; files are named by their
# SHA-256. scripts/ios-prebuilt.test.rb (packages/scripts) holds all of this.

require "digest"
require "fileutils"
require "net/http"
require "open3"
require "openssl"
require "tmpdir"
require "uri"

module PartyNightProverPrebuilt
  ZIP = "Pnp.xcframework.zip"
  XCF = "Pnp.xcframework"
  VERIFIED = ".Pnp.xcframework.verified"
  RELEASES = "https://github.com/cardananium/party-night-prover/releases/download"
  SEGMENT = /\A[A-Za-z0-9_.+-]+\z/
  DAY = 24 * 60 * 60

  class Error < StandardError; end

  # Make <ios_dir>/Pnp.xcframework the one this package needs; returns a line
  # that says where it came from.
  def self.ensure!(ios_dir, version, env: ENV)
    target = File.join(ios_dir, XCF)
    verified = File.join(ios_dir, VERIFIED)
    prebuilt = env["PNP_PREBUILT_DIR"].to_s
    unless prebuilt.empty?
      unless prebuilt.start_with?("/")
        raise Error, "PartyNightProver: PNP_PREBUILT_DIR must be an absolute path (pod install does not run " \
                     "in the directory it was set in): #{prebuilt}"
      end
      return from_prebuilt(prebuilt, target, verified)
    end

    checksum_file = File.join(ios_dir, "#{ZIP}.sha256")
    if File.file?(checksum_file)
      expected = expected_checksum(checksum_file)
      if File.file?(verified) && File.read(verified) == marker(expected, target)
        return "#{target} (the release's, sha256 #{expected}, unpacked earlier)"
      end
      zip = released(version, expected, env)
      install(zip, expected, ios_dir, target, verified)
      return "#{target} (the release's #{ZIP}, sha256 #{expected}, as #{ZIP}.sha256 says)"
    end

    return "#{target} (a local build)" if File.file?(File.join(target, "Info.plist"))

    raise Error, "PartyNightProver: no Pnp.xcframework. The package records no release archive " \
                 "(ios/#{ZIP}.sha256) and ios/#{XCF} is missing: set PNP_PREBUILT_DIR to a directory " \
                 "that holds #{XCF} (scripts/build-xcframework.sh --out DIR), or build one into ios/ " \
                 "with npm run build:ios"
  end

  # The recorded SHA-256 of the release's archive: "<sha256>  Pnp.xcframework.zip".
  def self.expected_checksum(file)
    line = File.read(file).strip
    fields = line.split(/\s+/)
    unless fields.length == 2 && fields[0].match?(/\A[0-9a-f]{64}\z/) && fields[1] == ZIP
      raise Error, "PartyNightProver: #{file}: expected '<sha256>  #{ZIP}', found '#{line}'"
    end
    fields[0]
  end

  def self.hint
    "set PNP_PREBUILT_DIR to a directory that holds #{XCF} to install without the download"
  end

  def self.cache_dir(env)
    dir = env["PNP_DOWNLOAD_CACHE"].to_s
    return dir unless dir.empty?
    if RUBY_PLATFORM.include?("darwin")
      File.join(Dir.home, "Library", "Caches", "cardananium-prover")
    else
      File.join(env["XDG_CACHE_HOME"].to_s.empty? ? File.join(Dir.home, ".cache") : env["XDG_CACHE_HOME"],
                "cardananium-prover")
    end
  end

  def self.sha256_file(path)
    Digest::SHA256.file(path).hexdigest
  end

  # The release's archive in the cache, verified: from the cache when it is
  # there under its SHA-256, else downloaded.
  def self.released(version, expected, env)
    cache = cache_dir(env)
    cached = File.join(cache, "#{expected}.zip")
    return cached if File.file?(cached) && sha256_file(cached) == expected

    base = env["PNP_RELEASE_BASE_URL"].to_s
    base = RELEASES if base.empty?
    url = "#{base.chomp('/')}/v#{version}/#{ZIP}"
    insecure = env["PNP_ALLOW_INSECURE_RELEASE_URL"] == "1"
    check_scheme(url, insecure)

    FileUtils.mkdir_p(cache)
    Dir.glob(File.join(cache, "*.part")).each do |stale|
      File.delete(stale) if File.mtime(stale) < Time.now - DAY
    rescue SystemCallError
      nil
    end
    part = nil
    begin
      part = Dir::Tmpname.create(["#{ZIP}.", ".part"], cache) { |path| File.open(path, File::WRONLY | File::CREAT | File::EXCL, 0o644).close }
      got = download(url, part, insecure)
      unless got == expected
        raise Error, "PartyNightProver: #{url} has sha256 #{got}, the package expects #{expected}; nothing was used"
      end
      File.rename(part, cached)
      part = nil
      cached
    rescue Error
      raise
    rescue SocketError, SystemCallError, IOError, Timeout::Error, Net::HTTPBadResponse, OpenSSL::SSL::SSLError => e
      raise Error, "PartyNightProver: cannot download #{url} (#{e.class}: #{e.message}); the cache is #{cache}; #{hint}"
    ensure
      File.delete(part) if part && File.exist?(part)
    end
  end

  def self.check_scheme(url, insecure)
    scheme = URI.parse(url).scheme
    return if scheme == "https"
    return if insecure && scheme == "http"

    raise Error, "PartyNightProver: #{url} is not https; PNP_ALLOW_INSECURE_RELEASE_URL=1 admits an http: mirror"
  end

  # GET `url` into `path` (following redirects, each checked like the first),
  # and return the SHA-256 of what was written.
  def self.download(url, path, insecure, redirects = 5)
    uri = URI.parse(url)
    Net::HTTP.start(uri.host, uri.port, use_ssl: uri.scheme == "https", open_timeout: 30, read_timeout: 120) do |http|
      http.request(Net::HTTP::Get.new(uri)) do |response|
        case response
        when Net::HTTPRedirection
          raise Error, "PartyNightProver: #{url}: too many redirects" if redirects.zero?

          location = URI.join(url, response["location"]).to_s
          check_scheme(location, insecure)
          return download(location, path, insecure, redirects - 1)
        when Net::HTTPOK
          digest = Digest::SHA256.new
          File.open(path, "wb") do |out|
            response.read_body do |chunk|
              out.write(chunk)
              digest.update(chunk)
            end
          end
          return digest.hexdigest
        else
          raise Error, "PartyNightProver: #{url} answered HTTP #{response.code}; #{hint}"
        end
      end
    end
  end

  # The archive's entries, every one checked, before anything is unpacked. The
  # names come from `unzip -Z1`, which lists every entry whatever system wrote
  # it, so an entry the checks cannot read fails them; a symbolic link (only a
  # Unix entry can be one) is found in the long listing.
  def self.check_entries(zip)
    names, status = Open3.capture2e("unzip", "-Z1", zip)
    raise Error, "PartyNightProver: cannot list #{zip}: #{names.strip}" unless status.success?

    names = names.lines.map(&:chomp)
    raise Error, "PartyNightProver: #{zip} holds no entries" if names.empty?

    names.each do |name|
      segments = name.chomp("/").split("/", -1)
      ok = segments.first == XCF && segments.all? { |s| s.match?(SEGMENT) && s != "." && s != ".." }
      raise Error, "PartyNightProver: #{zip}: the entry '#{name}' is not a path under #{XCF}/" unless ok
    end

    listing, status = Open3.capture2e("unzip", "-Z", zip)
    raise Error, "PartyNightProver: cannot list #{zip}: #{listing.strip}" unless status.success?

    link = listing.lines.find { |l| l.match?(/\Al[-rwxsStT]{9}\s/) }
    raise Error, "PartyNightProver: #{zip}: #{link.split(/\s+/, 9).last.chomp} is a symbolic link" if link
  end

  # What .Pnp.xcframework.verified holds for a tree unpacked from the archive
  # `expected`: that SHA-256, then the size and path of every file under
  # `target`, so a tree changed or emptied since is unpacked again.
  def self.marker(expected, target)
    files = Dir.glob("**/*", File::FNM_DOTMATCH, base: target).reject { |f| File.basename(f) == "." }
    files = files.select { |f| File.file?(File.join(target, f)) }.sort
    ([expected] + files.map { |f| "#{File.size(File.join(target, f))} #{f}" }).join("\n") + "\n"
  end

  # Unpack the verified archive into a staging directory beside `target`, then
  # put it in place.
  def self.install(zip, expected, ios_dir, target, verified)
    got = sha256_file(zip)
    raise Error, "PartyNightProver: #{zip} has sha256 #{got}, the package expects #{expected}" unless got == expected

    check_entries(zip)
    staging = Dir.mktmpdir(".#{XCF}.", ios_dir)
    begin
      output, status = Open3.capture2e("unzip", "-q", "-o", zip, "-d", staging)
      raise Error, "PartyNightProver: cannot unpack #{zip}: #{output.strip}" unless status.success?
      unless File.file?(File.join(staging, XCF, "Info.plist"))
        raise Error, "PartyNightProver: #{zip} holds no #{XCF}/Info.plist"
      end

      replace(File.join(staging, XCF), target, staging)
      File.write(verified, marker(expected, target))
    ensure
      FileUtils.rm_rf(staging)
    end
  end

  # PNP_PREBUILT_DIR's Pnp.xcframework, copied into place (or used where it is).
  def self.from_prebuilt(dir, target, verified)
    source = File.join(dir, XCF)
    unless File.file?(File.join(source, "Info.plist"))
      raise Error, "PartyNightProver: PNP_PREBUILT_DIR=#{dir} holds no #{XCF} (scripts/build-xcframework.sh --out DIR), " \
                   "or unset PNP_PREBUILT_DIR to use the release's"
    end
    FileUtils.rm_f(verified)
    if File.exist?(target) && File.realpath(source) == File.realpath(target)
      return "#{target} (PNP_PREBUILT_DIR, in place)"
    end

    staging = Dir.mktmpdir(".#{XCF}.", File.dirname(target))
    begin
      FileUtils.cp_r(source, File.join(staging, XCF))
      replace(File.join(staging, XCF), target, staging)
    ensure
      FileUtils.rm_rf(staging)
    end
    "#{target} (copied from PNP_PREBUILT_DIR=#{dir})"
  end

  # `fresh` takes `target`'s place by renames within one directory tree; the old
  # one goes into `staging`, which the caller removes. Another pod install doing
  # the same at once can move `target` away or put its own there between the two
  # renames; that is tried again, and what fails after that is said plainly.
  def self.replace(fresh, target, staging)
    attempt = 0
    begin
      attempt += 1
      File.rename(target, File.join(staging, "#{XCF}.old#{attempt}")) if File.exist?(target)
      File.rename(fresh, target)
    rescue Errno::ENOENT, Errno::EEXIST, Errno::ENOTEMPTY
      retry if attempt < 5
      raise Error, "PartyNightProver: cannot put #{XCF} in place at #{target}: another pod install keeps " \
                   "replacing it; run pod install again"
    rescue SystemCallError => e
      raise Error, "PartyNightProver: cannot put #{XCF} in place at #{target} (#{e.class}: #{e.message})"
    end
  end
end
