//! Where the binary listens when it is not told: on loopback only.
//!
//! The server has no authentication and no TLS, so reaching it from another
//! machine has to be asked for (`--all-interfaces`, `--bind`). The option's own
//! cases are unit tests in `src/main.rs`; this one starts the real binary and
//! reads the address it reports and the socket it holds, so a change of the
//! default anywhere between the flag parser and the listener is seen.

use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};

/// Kills the child when the test ends, however it ends.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Start the binary on an ephemeral port with `args` and return it with the
/// address of its first "listening on" line.
fn start(args: &[&str]) -> (Running, SocketAddr) {
    let (running, addr, _) = start_with_banner(args);
    (running, addr)
}

/// [`start`], with the rest of the "listening on" line too.
fn start_with_banner(args: &[&str]) -> (Running, SocketAddr, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pnp-proof-server"))
        .args(["--port", "0"])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start pnp-proof-server");
    let stderr = child.stderr.take().expect("stderr");
    let running = Running(child);
    for line in BufReader::new(stderr).lines() {
        let line = line.expect("a line of stderr");
        if let Some(rest) = line.strip_prefix("pnp-proof-server listening on ") {
            let addr = rest.split_whitespace().next().expect("an address");
            return (
                running,
                addr.parse().expect("a socket address"),
                rest.to_string(),
            );
        }
    }
    panic!("pnp-proof-server exited without saying where it listens");
}

#[test]
fn by_default_the_server_listens_on_loopback_only() {
    let (_server, addr) = start(&[]);
    assert_eq!(addr.ip().to_string(), "127.0.0.1", "reported {addr}");
    assert!(addr.port() != 0, "an ephemeral port was bound");
    TcpStream::connect(addr).expect("loopback accepts connections");
}

#[test]
fn the_help_names_loopback_as_the_default() {
    let out = Command::new(env!("CARGO_BIN_EXE_pnp-proof-server"))
        .arg("--help")
        .output()
        .expect("run --help");
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(help.contains("[default: 127.0.0.1]"), "{help}");
    assert!(help.contains("--all-interfaces"), "{help}");
    assert!(!help.contains("0.0.0.0]"), "{help}");
}

/// The ledger line the binary answers for: 9 unless told otherwise, and what
/// that changes on the wire without a proof or an artefact.
#[test]
fn the_ledger_line_is_9_by_default_and_8_on_request() {
    use pnp_proof_server::Client;
    let (_server, addr, banner) = start_with_banner(&[]);
    assert!(
        banner.contains("ledger 9 (answers like proof-server 9.0.x)"),
        "{banner}"
    );
    let c = Client::new(&format!("http://{addr}"));
    let (st, ct, body) = c.get("/proof-versions").unwrap();
    assert_eq!(
        (st, ct.as_str(), body.as_slice()),
        (200, "text/plain;charset=utf-8", &b"[\"V2\", \"V3\"]"[..])
    );
    let (_, _, version) = c.get("/version").unwrap();
    assert_eq!(version, env!("CARGO_PKG_VERSION").as_bytes());
    let (_, _, ready) = c.get("/ready").unwrap();
    assert!(String::from_utf8(ready)
        .unwrap()
        .contains("\"jobCapacity\":10,"));
    assert_eq!(c.request("POST", "/version", Vec::new()).unwrap().0, 405);

    let (_server8, addr8, banner8) = start_with_banner(&["--ledger", "8"]);
    assert!(
        banner8.contains("ledger 8 (answers like proof-server 8.1.x)"),
        "{banner8}"
    );
    let c8 = Client::new(&format!("http://{addr8}"));
    let (_, _, body) = c8.get("/proof-versions").unwrap();
    assert_eq!(body, b"[\"V2\"]");
    let (_, _, version) = c8.get("/version").unwrap();
    assert_eq!(version, b"8.1.0");
    assert_eq!(c8.request("POST", "/version", Vec::new()).unwrap().0, 404);
}

#[test]
fn the_reported_version_and_capacity_can_be_set() {
    use pnp_proof_server::Client;
    let (_server, addr) = start(&["--report-version", "9.0.2", "--job-capacity", "3"]);
    let c = Client::new(&format!("http://{addr}"));
    assert_eq!(c.get("/version").unwrap().2, b"9.0.2");
    let (_, _, ready) = c.get("/ready").unwrap();
    assert!(String::from_utf8(ready)
        .unwrap()
        .contains("\"jobCapacity\":3,"));
}

#[test]
fn an_unknown_ledger_line_is_refused() {
    let out = Command::new(env!("CARGO_BIN_EXE_pnp-proof-server"))
        .args(["--port", "0", "--ledger", "7"])
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--ledger takes 8 or 9"));
}

/// CORS is the container's by default: the preflight a browser sends answered
/// and the origin echoed back; with `--no-cors`, no header at all.
#[test]
fn cors_answers_as_the_container_unless_turned_off() {
    let http = reqwest::blocking::Client::new();
    let preflight = |addr: SocketAddr| {
        http.request(reqwest::Method::OPTIONS, format!("http://{addr}/prove"))
            .header("origin", "http://example.com")
            .header("access-control-request-method", "POST")
            .header("access-control-request-headers", "content-type")
            .send()
            .unwrap()
    };
    let (_off, addr) = start(&["--no-cors"]);
    let r = preflight(addr);
    assert!(r.headers().get("access-control-allow-origin").is_none());
    let r = http
        .get(format!("http://{addr}/version"))
        .header("origin", "http://example.com")
        .send()
        .unwrap();
    assert!(r.headers().get("access-control-allow-origin").is_none());

    let (_on, addr) = start(&[]);
    let r = preflight(addr);
    assert_eq!(r.status().as_u16(), 200);
    let h = r.headers();
    assert_eq!(h["access-control-allow-origin"], "http://example.com");
    assert_eq!(h["access-control-allow-headers"], "content-type");
    assert_eq!(h["access-control-allow-credentials"], "true");
    assert_eq!(h["access-control-max-age"], "3600");
    assert!(h["access-control-allow-methods"]
        .to_str()
        .unwrap()
        .contains("POST"));
    let r = http
        .get(format!("http://{addr}/version"))
        .header("origin", "http://example.com")
        .send()
        .unwrap();
    assert_eq!(
        r.headers()["access-control-allow-origin"],
        "http://example.com"
    );
    assert_eq!(r.text().unwrap(), env!("CARGO_PKG_VERSION"));
}
