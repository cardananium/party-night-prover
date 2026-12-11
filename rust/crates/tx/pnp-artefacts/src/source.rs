//! The sources that artefacts are fetched from: the bucket, an HTTP base of
//! the application, or a directory (a bundle the application ships, a mirror
//! on a LAN, a test fixture).
//!
//! A source is asked for a path **from an offset**, and a resume needs
//! nothing more. An HTTP source sends `Range: bytes=<from>-` and reports
//! whether the server honoured it (`206`) or started over (`200`). In the
//! second case the fetcher restarts the `.part`, so that it does not append
//! bytes of the wrong offset.

use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::{mpsc, Arc, OnceLock},
    thread,
    time::Duration,
};

use crate::Error;

/// An open read of one artefact from `from` to its end.
pub struct Opened {
    /// The bytes, starting at `from`.
    pub reader: Box<dyn Read + Send>,
    /// The offset the reader actually starts at: what was asked for, or 0
    /// when the source could not resume and serves the whole file.
    pub from: u64,
    /// The file's total length when the source says (`Content-Range` /
    /// `Content-Length`); the manifest's `bytes` is the authority either way.
    pub total: Option<u64>,
}

/// A place artefacts can be read from by bucket path.
pub trait Source: Send + Sync {
    /// Open `path` at byte offset `from`. `Ok(None)` when the source has no
    /// such file; `Err` on a transport failure. A source that cannot resume
    /// returns `from: 0` and the fetcher starts the file over.
    fn open(&self, path: &str, from: u64) -> Result<Option<Opened>, Error>;

    /// A name for error messages.
    fn describe(&self) -> String;
}

/// A directory laid out like the bucket: `<dir>/<path>`.
#[derive(Clone, Debug)]
pub struct DirSource {
    pub dir: PathBuf,
}

impl DirSource {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        DirSource { dir: dir.into() }
    }
}

impl Source for DirSource {
    fn open(&self, path: &str, from: u64) -> Result<Option<Opened>, Error> {
        let p = self.dir.join(path);
        let mut f = match File::open(&p) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(Error::Io {
                    path: p.display().to_string(),
                    source: e,
                })
            }
        };
        let total = f.metadata().map(|m| m.len()).ok();
        let from = from.min(total.unwrap_or(from));
        f.seek(SeekFrom::Start(from)).map_err(|e| Error::Io {
            path: p.display().to_string(),
            source: e,
        })?;
        Ok(Some(Opened {
            reader: Box::new(f),
            from,
            total,
        }))
    }

    fn describe(&self) -> String {
        format!("dir {}", self.dir.display())
    }
}

/// An HTTP base URL: the bucket, a CDN, or a mirror of the application.
///
/// A file is fetched with `GET {base}/{path}`, with `Range` for a resume.
#[derive(Clone, Debug)]
pub struct HttpSource {
    pub base: String,
    /// TCP connect timeout (10 s by default).
    pub connect_timeout: Duration,
    /// The longest silence tolerated between two chunks of a body (30 s).
    ///
    /// It is not a timeout for the whole request: a 6 GiB SRS takes minutes
    /// on a phone's link. A dead link is handled by the fetcher's resume.
    pub read_timeout: Duration,
    /// The client, built once per source: `ClientBuilder::build` loads the
    /// platform's root certificates, ~130 ms on macOS, and a source opens
    /// a dozen files (on iOS the certificate goes to the system's trust
    /// evaluation instead, and on Android the roots are read from the
    /// system's CA directories: [`platform_tls`]). Built without a connection pool
    /// (`pool_max_idle_per_host(0)`), so nothing of one open's runtime
    /// outlives it; the client itself is runtime-agnostic.
    client: Arc<OnceLock<reqwest::Client>>,
}

impl HttpSource {
    /// `base` with any trailing `/` removed.
    pub fn new(base: impl Into<String>) -> Self {
        let mut base = base.into();
        while base.ends_with('/') {
            base.pop();
        }
        HttpSource {
            base,
            connect_timeout: Duration::from_secs(10),
            read_timeout: Duration::from_secs(30),
            client: Arc::new(OnceLock::new()),
        }
    }

    fn client(&self) -> Result<reqwest::Client, String> {
        if let Some(c) = self.client.get() {
            return Ok(c.clone());
        }
        let builder = reqwest::Client::builder()
            .connect_timeout(self.connect_timeout)
            .read_timeout(self.read_timeout)
            .pool_max_idle_per_host(0)
            .user_agent(concat!("pnp-artefacts/", env!("CARGO_PKG_VERSION")));
        #[cfg(all(target_vendor = "apple", not(target_os = "macos")))]
        let builder = builder.use_preconfigured_tls(platform_tls()?);
        #[cfg(target_os = "android")]
        let builder = builder.use_preconfigured_tls(platform_tls(self.is_https())?);
        let c = builder
            .build()
            .map_err(|e| format!("client: {}", chain(&e)))?;
        Ok(self.client.get_or_init(|| c).clone())
    }

    /// The network's bucket ([`crate::manifest::BUCKET`]), or
    /// `MIDNIGHT_PARAM_SOURCE` when set.
    ///
    /// That variable is the proof server's override, and
    /// `ci/fetch-artefacts.sh` honours it too.
    pub fn bucket() -> Self {
        match std::env::var("MIDNIGHT_PARAM_SOURCE") {
            Ok(s) if !s.trim().is_empty() => HttpSource::new(s.trim()),
            _ => HttpSource::new(crate::manifest::BUCKET),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}/{}", self.base, path)
    }

    /// Whether the base is an `https://` one: only such a source needs the
    /// roots, a plain-HTTP one (a LAN mirror) works without any.
    #[cfg(any(target_os = "android", test))]
    fn is_https(&self) -> bool {
        self.base
            .get(..8)
            .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    }
}

/// The TLS configuration on iOS (and Apple's other systems but macOS):
/// the server's certificate is judged by the system's own trust evaluation
/// (Security.framework's `SecTrust`, through rustls-platform-verifier),
/// with the crypto provider reqwest itself would take (a process default,
/// else ring). Not reqwest's `rustls-tls-native-roots`: rustls-native-certs
/// reads the system's roots through Security.framework on macOS only and
/// everywhere else looks for OpenSSL's files (`/etc/ssl/certs`), which an
/// iOS app does not have and an iOS simulator finds empty on the Mac — an
/// empty root store, so every handshake failed with an unknown issuer
/// before a byte was asked for. iOS gives an app no list of its roots to
/// load; its trust evaluation is the platform's root store there. HTTP/1.1
/// only, as reqwest offers without its `http2` feature.
#[cfg(all(target_vendor = "apple", not(target_os = "macos")))]
fn platform_tls() -> Result<rustls::ClientConfig, String> {
    use rustls_platform_verifier::BuilderVerifierExt;
    // rustls 0.23.46 deprecates ring's provider, which has no post-quantum key
    // exchange. It stays the fallback here, as before: moving the fetch to
    // another provider is a change of its own, not part of a patch update.
    #[allow(deprecated)]
    let ring = rustls::crypto::ring::default_provider;
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(ring()));
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls: {e}"))?
        .with_platform_verifier()
        .map_err(|e| format!("tls: {e}"))?
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// The TLS configuration on Android: the roots are the system's CA
/// certificates, read from where Android keeps them ([`android_roots`]) once
/// a process ([`system_roots`]), and rustls (webpki) verifies the server
/// against them ([`roots_tls`]). Not reqwest's `rustls-tls-native-roots`:
/// rustls-native-certs reads the system store on macOS and Windows only and
/// elsewhere asks openssl-probe, whose paths (OpenSSL's `/etc/ssl/certs`,
/// Termux's) an Android device does not have — an empty root store, so every
/// HTTPS handshake failed with an unknown issuer until 2026-12.
#[cfg(target_os = "android")]
fn platform_tls(https: bool) -> Result<rustls::ClientConfig, String> {
    roots_tls(system_roots(), https, &ANDROID_CA_DIRS.join(" or "))
}

/// The system's roots, read once a process: 130 to 150 files, and a source
/// builds its client once, but every fetch call makes a source. A CA the
/// user switches off while the process runs is left out from the next start.
#[cfg(target_os = "android")]
fn system_roots() -> Arc<rustls::RootCertStore> {
    static ROOTS: OnceLock<Arc<rustls::RootCertStore>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            // Android's user of this process (its uid over AID_USER_OFFSET):
            // where the system CAs that user switched off in Settings are named.
            // SAFETY: getuid has no preconditions and cannot fail.
            let user = unsafe { libc::getuid() } / 100_000;
            let removed = PathBuf::from(format!("/data/misc/user/{user}/cacerts-removed"));
            Arc::new(android_roots(&ANDROID_CA_DIRS.map(Path::new), &removed))
        })
        .clone()
}

/// A client configuration over `roots`, with the crypto provider reqwest
/// itself would take (a process default, else ring) and HTTP/1.1 only, as
/// before. No roots at all refuses an `https` source by name (`from`, where
/// they were looked for) before a connection is tried; a plain-HTTP source
/// takes the configuration whatever the roots, as it never uses them (a
/// redirect to `https` is judged against what there is).
#[cfg(any(target_os = "android", test))]
fn roots_tls(
    roots: Arc<rustls::RootCertStore>,
    https: bool,
    from: &str,
) -> Result<rustls::ClientConfig, String> {
    if https && roots.is_empty() {
        return Err(format!("tls: no CA certificate in {from}"));
    }
    // rustls 0.23.46 deprecates ring's provider, which has no post-quantum key
    // exchange. It stays the fallback here, as before: moving the fetch to
    // another provider is a change of its own, not part of a patch update.
    #[allow(deprecated)]
    let ring = rustls::crypto::ring::default_provider;
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(ring()));
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// Where Android keeps the system's CA certificates, in the order Conscrypt
/// looks: the Conscrypt module's own set (updatable, Android 14 and later),
/// else the system image's. One file per certificate (`<subject hash>.<n>`,
/// a PEM block after the certificate's text).
#[cfg(target_os = "android")]
const ANDROID_CA_DIRS: [&str; 2] = [
    "/apex/com.android.conscrypt/cacerts",
    "/system/etc/security/cacerts",
];

/// The roots an Android app trusts by default, as Conscrypt's
/// `TrustedCertificateStore` builds them: the certificates of the first of
/// `dirs` that has any, less those whose file name is in `removed` (the
/// system CAs the device's user switched off in Settings; the name is
/// tested, the directory is not listed). User-added CAs (`cacerts-added`)
/// are not read: an app targeting Android 7 or later trusts them only when
/// its network security configuration says so, and this client does not
/// read that configuration. A certificate webpki cannot take as an anchor is
/// left out, as rustls-native-certs leaves it out.
#[cfg(any(target_os = "android", test))]
fn android_roots(dirs: &[&Path], removed: &Path) -> rustls::RootCertStore {
    use rustls::pki_types::{pem::PemObject, CertificateDer};
    let mut roots = rustls::RootCertStore::empty();
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        let mut any = false;
        for entry in entries.flatten() {
            let Ok(pem) = std::fs::read(entry.path()) else {
                continue;
            };
            let certs: Vec<_> = CertificateDer::pem_slice_iter(&pem).flatten().collect();
            any |= !certs.is_empty();
            if removed.join(entry.file_name()).exists() {
                continue;
            }
            for cert in certs {
                let _ = roots.add(cert);
            }
        }
        if any {
            break;
        }
    }
    roots
}

/// An error and the errors beneath it (`Error::source`), each told once:
/// reqwest's own text names the request only ("error sending request for
/// url (…)"), and what failed — the name lookup, the connection, the TLS
/// handshake, the certificate and why — is in the chain under it.
fn chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut out = e.to_string();
    let mut next = e.source();
    while let Some(cause) = next {
        let text = cause.to_string();
        if !text.is_empty() && !out.contains(&text) {
            out.push_str(": ");
            out.push_str(&text);
        }
        next = cause.source();
    }
    out
}

/// How the async client is bridged to the fetcher's `Read`: one thread per
/// open, owning a current-thread tokio runtime, pushing the body's chunks
/// through a bounded channel. Safe to call from inside or outside another
/// runtime (a `block_on` on the caller's thread would panic inside tokio),
/// and nothing of the body is held beyond `CHUNKS` chunks in flight.
const CHUNKS: usize = 8;

enum Msg {
    Head {
        status: u16,
        total: Option<u64>,
        from: u64,
    },
    Chunk(bytes::Bytes),
    End,
    Err(String),
}

struct ChannelReader {
    rx: mpsc::Receiver<Msg>,
    cur: bytes::Bytes,
    done: bool,
}

impl Read for ChannelReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.cur.is_empty() {
            if self.done {
                return Ok(0);
            }
            match self.rx.recv() {
                Ok(Msg::Chunk(b)) => self.cur = b,
                Ok(Msg::End) | Err(_) => {
                    self.done = true;
                    return Ok(0);
                }
                Ok(Msg::Err(e)) => {
                    self.done = true;
                    return Err(io::Error::other(e));
                }
                Ok(Msg::Head { .. }) => {}
            }
        }
        let n = out.len().min(self.cur.len());
        out[..n].copy_from_slice(&self.cur[..n]);
        let _ = self.cur.split_to(n);
        Ok(n)
    }
}

impl Source for HttpSource {
    fn open(&self, path: &str, from: u64) -> Result<Option<Opened>, Error> {
        use futures::StreamExt;
        let url = self.url(path);
        let (tx, rx) = mpsc::sync_channel::<Msg>(CHUNKS);
        let client = self.client().map_err(|what| Error::Transport {
            url: url.clone(),
            what,
        })?;
        let url_t = url.clone();
        thread::Builder::new()
            .name("pnp-artefacts-http".into())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = tx.send(Msg::Err(format!("tokio runtime: {e}")));
                        return;
                    }
                };
                rt.block_on(async move {
                    let mut req = client.get(&url_t);
                    if from > 0 {
                        req = req.header(reqwest::header::RANGE, format!("bytes={from}-"));
                    }
                    let res = match req.send().await {
                        Ok(r) => r,
                        Err(e) => {
                            let _ = tx.send(Msg::Err(chain(&e)));
                            return;
                        }
                    };
                    let status = res.status().as_u16();
                    // 206: the range was honoured, `Content-Range: bytes a-b/total`.
                    // 200: the whole file from 0. Anything else is the caller's.
                    let (got_from, total) = match status {
                        206 => {
                            let cr = res
                                .headers()
                                .get(reqwest::header::CONTENT_RANGE)
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_string)
                                .unwrap_or_default();
                            let (start, total) = parse_content_range(&cr);
                            (start.unwrap_or(from), total)
                        }
                        200 => (0, res.content_length()),
                        _ => (from, None),
                    };
                    if tx
                        .send(Msg::Head {
                            status,
                            total,
                            from: got_from,
                        })
                        .is_err()
                    {
                        return;
                    }
                    if !(status == 200 || status == 206) {
                        let _ = tx.send(Msg::End);
                        return;
                    }
                    let mut stream = res.bytes_stream();
                    while let Some(item) = stream.next().await {
                        let msg = match item {
                            Ok(b) => Msg::Chunk(b),
                            Err(e) => Msg::Err(chain(&e)),
                        };
                        let stop = matches!(msg, Msg::Err(_));
                        if tx.send(msg).is_err() || stop {
                            return;
                        }
                    }
                    let _ = tx.send(Msg::End);
                });
            })
            .map_err(|e| Error::Transport {
                url: url.clone(),
                what: format!("spawn: {e}"),
            })?;
        // The head, before anything is returned.
        let (status, total, got_from) = match rx.recv() {
            Ok(Msg::Head {
                status,
                total,
                from,
            }) => (status, total, from),
            Ok(Msg::Err(e)) => return Err(Error::Transport { url, what: e }),
            _ => {
                return Err(Error::Transport {
                    url,
                    what: "no response".into(),
                })
            }
        };
        match status {
            200 | 206 => Ok(Some(Opened {
                reader: Box::new(ChannelReader {
                    rx,
                    cur: bytes::Bytes::new(),
                    done: false,
                }),
                from: got_from,
                total,
            })),
            404 => Ok(None),
            // The offset is at or past the end: nothing more to read from
            // there. An empty reader at `from`; the fetcher verifies what
            // it has.
            416 => Ok(Some(Opened {
                reader: Box::new(io::empty()),
                from,
                total: None,
            })),
            s => Err(Error::Transport {
                url,
                what: format!("HTTP {s}"),
            }),
        }
    }

    fn describe(&self) -> String {
        format!("http {}", self.base)
    }
}

/// `bytes <start>-<end>/<total>` → `(start, total)`; either may be absent.
fn parse_content_range(v: &str) -> (Option<u64>, Option<u64>) {
    let rest = v.trim().strip_prefix("bytes").map(str::trim).unwrap_or("");
    let (range, total) = match rest.split_once('/') {
        Some((r, t)) => (r, t.trim().parse::<u64>().ok()),
        None => (rest, None),
    };
    let start = range
        .split_once('-')
        .and_then(|(s, _)| s.trim().parse::<u64>().ok());
    (start, total)
}

/// The default source: the bucket, unless `MIDNIGHT_PARAM_SOURCE` says
/// otherwise (a `file:` or plain directory path there is a [`DirSource`]).
pub fn default_source() -> Box<dyn Source> {
    default_source_at(crate::manifest::BUCKET)
}

/// The default source for `manifest`: the manifest's bucket, unless
/// `MIDNIGHT_PARAM_SOURCE` overrides it.
///
/// The override is the same one [`default_source`] honours. The `ledger-9`
/// manifest uses `https://srs.midnight.network`. The legacy manifest
/// (`testnet-02`) keeps its original bucket and pins.
pub fn default_source_for(manifest: &crate::manifest::Manifest) -> Box<dyn Source> {
    default_source_at(&manifest.bucket)
}

fn default_source_at(bucket: &str) -> Box<dyn Source> {
    if let Ok(s) = std::env::var("MIDNIGHT_PARAM_SOURCE") {
        let s = s.trim();
        if let Some(dir) = s.strip_prefix("file://") {
            return Box::new(DirSource::new(dir));
        }
        if !s.is_empty() && !s.contains("://") && Path::new(s).is_dir() {
            return Box::new(DirSource::new(s));
        }
        if !s.is_empty() {
            return Box::new(HttpSource::new(s));
        }
    }
    Box::new(HttpSource::new(bucket))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two throwaway self-signed CA certificates (P-256, CN "pnp-artefacts
    /// test root a" / "b"), for the Android root reader.
    const ROOT_A: &str = "-----BEGIN CERTIFICATE-----\nMIIBfzCCASSgAwIBAgIUPDMyvS5kcsUALliErgQLGFVxY0kwCgYIKoZIzj0EAwIw\nJDEiMCAGA1UEAwwZcG5wLWFydGVmYWN0cyB0ZXN0IHJvb3QgYTAgFw0yNjEyMDQw\nMDA3MTFaGA8yMTI2MTExMDAwMDcxMVowJDEiMCAGA1UEAwwZcG5wLWFydGVmYWN0\ncyB0ZXN0IHJvb3QgYTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABBmfDe42hKT4\niMGepFxwvtoqxiK58u+1nFr1hwiTEFH+6CCkRERCUcyIl4Eo/E5xoMRd/SeAFtaQ\nubcPeQyZZSqjMjAwMB0GA1UdDgQWBBTI8KIysa7Z7KlqmVnzPOpXU2h+mTAPBgNV\nHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0kAMEYCIQDvmGwg/dFSRxBPIph0PRo6\noo85ckxErQUa2qS4b1bsWQIhAPJQ4/xB6F9qlO5gYC++Zrq4aYlwR6obVneEmiaC\nUhHZ\n-----END CERTIFICATE-----";
    const ROOT_B: &str = "-----BEGIN CERTIFICATE-----\nMIIBfjCCASSgAwIBAgIUZAPNzjg7ysJAMjDbL+731cTtNAEwCgYIKoZIzj0EAwIw\nJDEiMCAGA1UEAwwZcG5wLWFydGVmYWN0cyB0ZXN0IHJvb3QgYjAgFw0yNjEyMDQw\nMDA3MTFaGA8yMTI2MTExMDAwMDcxMVowJDEiMCAGA1UEAwwZcG5wLWFydGVmYWN0\ncyB0ZXN0IHJvb3QgYjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABDZXQ0RbMd1s\nuR3j8DO9KYW8MRi5exnOc40jfAmqxR2ncFEkWBtAl8wONxiwbx+qpkBXPKivi4pk\n52RV1bMudPajMjAwMB0GA1UdDgQWBBTFuMuguMtqy6fx9FMENphXWE3NrTAPBgNV\nHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIQDtuK8ENXzw/1yah3+42OnU\n2M5H6xF7Vk6WART/8WtySwIgBMsVTvWZH6w9JEOSXJkfxL85KFOqdHxv+Wv+9+jG\nqwU=\n-----END CERTIFICATE-----";

    /// A file as Android lays it out: the certificate's text, then its PEM.
    fn android_file(dir: &Path, name: &str, pem: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(
            dir.join(name),
            format!("Certificate:\n    Data:\n        Version: 3 (0x2)\n{pem}\n"),
        )
        .unwrap();
    }

    #[test]
    fn android_roots_are_the_first_set_less_the_removed() {
        let t = tempfile::tempdir().unwrap();
        let (apex, system, removed) = (
            t.path().join("apex"),
            t.path().join("system"),
            t.path().join("removed"),
        );
        let missing = t.path().join("missing");
        android_file(&system, "aaaaaaaa.0", ROOT_A);
        android_file(&system, "bbbbbbbb.0", ROOT_B);
        // No module set: the system image's, both certificates.
        assert_eq!(android_roots(&[&missing, &system], &removed).len(), 2);
        // A module set without a certificate (a stray file) is not a set.
        std::fs::create_dir_all(&apex).unwrap();
        std::fs::write(apex.join("README"), "no certificate here").unwrap();
        assert_eq!(android_roots(&[&apex, &system], &removed).len(), 2);
        // The module's set, when it has one, is the whole set.
        android_file(&apex, "aaaaaaaa.0", ROOT_A);
        assert_eq!(android_roots(&[&apex, &system], &removed).len(), 1);
        // A certificate the user switched off is left out by its file name,
        // and the system image's set does not stand in for it.
        std::fs::create_dir_all(&removed).unwrap();
        std::fs::write(removed.join("aaaaaaaa.0"), "").unwrap();
        assert_eq!(android_roots(&[&apex, &system], &removed).len(), 0);
        assert_eq!(android_roots(&[&missing, &system], &removed).len(), 1);
        // Nothing anywhere: no roots (an https source is refused, roots_tls).
        assert_eq!(android_roots(&[&missing], &removed).len(), 0);
    }

    #[test]
    fn plain_http_needs_no_roots_and_https_does() {
        let none = Arc::new(rustls::RootCertStore::empty());
        let from = "/nowhere/cacerts";
        // A device whose CA directories cannot be read: a plain-HTTP mirror
        // still gets its client, an https source is refused by name.
        assert!(roots_tls(none.clone(), false, from).is_ok());
        let e = roots_tls(none, true, from).unwrap_err();
        assert_eq!(e, "tls: no CA certificate in /nowhere/cacerts");
        let t = tempfile::tempdir().unwrap();
        android_file(t.path(), "aaaaaaaa.0", ROOT_A);
        let roots = Arc::new(android_roots(&[t.path()], &t.path().join("removed")));
        let config = roots_tls(roots, true, from).unwrap();
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
        // Which bases are https: the scheme, in any case, and nothing else.
        assert!(HttpSource::new("https://srs.midnight.network").is_https());
        assert!(HttpSource::new("HTTPS://mirror.example/").is_https());
        assert!(!HttpSource::new("http://10.0.2.2:6399").is_https());
        assert!(!HttpSource::new("https:/broken").is_https());
        assert!(!HttpSource::new("").is_https());
    }

    #[test]
    fn content_range_parses() {
        assert_eq!(
            parse_content_range("bytes 100-199/200"),
            (Some(100), Some(200))
        );
        assert_eq!(parse_content_range("bytes 5-9/*"), (Some(5), None));
        assert_eq!(parse_content_range(""), (None, None));
    }

    #[test]
    fn a_transport_error_names_its_cause() {
        // A port nobody listens on: reqwest's text alone is "error sending
        // request for url (…)"; the chain under it says the connection was
        // refused.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let s = HttpSource::new(format!("http://127.0.0.1:{port}"));
        let what = match s.open("bls_midnight_2p13", 0) {
            Err(Error::Transport { what, .. }) => what,
            Err(e) => panic!("not a transport error: {e}"),
            Ok(_) => panic!("a port nobody listens on answered"),
        };
        assert!(what.starts_with("error sending request"), "{what}");
        assert!(
            what.to_lowercase().contains("connect"),
            "the cause is in the text: {what}"
        );
    }

    #[test]
    fn a_chain_tells_each_cause_once() {
        #[derive(Debug)]
        struct E(&'static str, Option<Box<E>>);
        impl std::fmt::Display for E {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.0)
            }
        }
        impl std::error::Error for E {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                self.1.as_deref().map(|e| e as _)
            }
        }
        let e = E(
            "error sending request",
            Some(Box::new(E(
                "client error (Connect)",
                Some(Box::new(E(
                    "invalid peer certificate: UnknownIssuer",
                    Some(Box::new(E("UnknownIssuer", None))),
                ))),
            ))),
        );
        assert_eq!(
            chain(&e),
            "error sending request: client error (Connect): invalid peer certificate: UnknownIssuer"
        );
    }

    #[test]
    fn a_dir_source_seeks_and_reports_absence() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a"), b"hello world").unwrap();
        let s = DirSource::new(dir.path());
        let mut o = s.open("a", 6).unwrap().unwrap();
        let mut v = Vec::new();
        o.reader.read_to_end(&mut v).unwrap();
        assert_eq!(v, b"world");
        assert_eq!((o.from, o.total), (6, Some(11)));
        assert!(s.open("b", 0).unwrap().is_none());
    }
}
