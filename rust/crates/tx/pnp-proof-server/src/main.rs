//! `pnp-proof-server --port 6300`: the container's command line, the
//! container's routes (`pnp_tx::wire`, `pnp_proof_server::ledger9::wire`), our
//! prover behind them.
//!
//! Flags mirror `midnight-proof-server --help` (9.0.2) where the shim has
//! the behaviour: `-p/--port` (`MIDNIGHT_PROOF_SERVER_PORT`, default 6300),
//! `-v/--verbose` (`MIDNIGHT_PROOF_SERVER_VERBOSE`; logs one line per
//! request, never a body), `--job-capacity`
//! (`MIDNIGHT_PROOF_SERVER_JOB_CAPACITY`; only what `/ready` reports).
//! `--num-workers`, `--job-timeout` and `--no-fetch-params` are accepted and
//! ignored, so a `docker run` command line carries over.
//!
//! `--ledger 9` (the default) answers like proof-server 9.0.x, `--ledger 8`
//! like 8.1.x; `--report-version` replaces the text `/version` answers.
//!
//! One difference is deliberate. The container listens on every interface;
//! this server has no authentication and no TLS, and a request carries the
//! private transcript, so it listens on `127.0.0.1` unless told otherwise:
//! `--bind <ADDR>` picks another address and `--all-interfaces` is the explicit
//! spelling of `--bind 0.0.0.0` (inside a container, where the published port
//! must reach the process). Both options are ours.
//!
//! `--backend host` (the default) is `pnp_tx::Prover` — upstream's walk over
//! our paged contexts, the same provider `pnp_prove_tx` runs; `--backend
//! ledger` is the ledger's in-process prover directly (the container's own).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

/// Where the server listens when neither `--bind` nor `--all-interfaces` is given.
const DEFAULT_BIND: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// What `--all-interfaces` stands for.
const ALL_INTERFACES: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

const USAGE: &str = "Usage: pnp-proof-server [OPTIONS]

Options:
  -p, --port <PORT>        [env: MIDNIGHT_PROOF_SERVER_PORT=] [default: 6300]
      --bind <ADDR>        address to listen on [default: 127.0.0.1]
      --all-interfaces     listen on every interface (0.0.0.0): the same as
                           --bind 0.0.0.0. The server has no authentication or
                           TLS; use it only behind a boundary you control, for
                           example inside a container
  -v, --verbose            [env: MIDNIGHT_PROOF_SERVER_VERBOSE=]
      --ledger <8|9>       the ledger line to answer for: 9 is proof-server
                           9.0.x (ZKIR V2 and V3), 8 is 8.1.x (ZKIR V2)
                           [default: 9]
      --backend <NAME>     host | ledger [default: host]; `ledger` (the
                           ledger's own in-process prover) is ledger 8 only
      --prove-tx-zkir3     (ledger 9) prove a ZKIR 3 contract call on /prove-tx;
                           the container refuses it there (use /check and
                           /prove, as wallets do)
      --no-cors            send no CORS headers, so browsers (web pages, browser
                           wallets) cannot call the server; by default it
                           answers them as the container does, with permissive
                           CORS headers and preflights
      --report-version <V> the text GET /version answers [default: this
                           program's version for ledger 9, 8.1.0 for ledger 8]
      --job-capacity <N>   [env: MIDNIGHT_PROOF_SERVER_JOB_CAPACITY=] the
                           jobCapacity /ready reports; the shim has no queue
                           [default: 10 for ledger 9, 0 for ledger 8]
      --num-workers, --job-timeout, --no-fetch-params: accepted, ignored
  -h, --help";

/// The socket to listen on: `--all-interfaces`, else `--bind`, else loopback.
fn listen_addr(bind: Option<&str>, all_interfaces: bool, port: u16) -> Result<SocketAddr, String> {
    let ip = match (bind, all_interfaces) {
        (Some(_), true) => return Err("--bind and --all-interfaces are alternatives".into()),
        (None, true) => ALL_INTERFACES,
        (None, false) => DEFAULT_BIND,
        (Some(a), false) => a
            .parse::<IpAddr>()
            .map_err(|_| format!("--bind {a}: not an IP address"))?,
    };
    Ok(SocketAddr::new(ip, port))
}

fn env_or<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut port: u16 = env_or("MIDNIGHT_PROOF_SERVER_PORT", 6300);
    let mut bind: Option<String> = None;
    let mut all_interfaces = false;
    let mut verbose = std::env::var("MIDNIGHT_PROOF_SERVER_VERBOSE")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);
    let mut backend = "auto".to_string();
    let mut ledger = pnp_proof_server::Ledger::V9;
    let mut report_version: Option<String> = None;
    let mut cors = true;
    let mut zkir3_in_prove_tx = false;
    let mut job_capacity: Option<u64> = std::env::var("MIDNIGHT_PROOF_SERVER_JOB_CAPACITY")
        .ok()
        .and_then(|v| v.parse().ok());
    while let Some(a) = args.next() {
        match a.as_str() {
            "-p" | "--port" => {
                port = args
                    .next()
                    .and_then(|v| v.parse().ok())
                    .expect("--port <PORT>")
            }
            "--bind" => bind = Some(args.next().expect("--bind <ADDR>")),
            "--all-interfaces" => all_interfaces = true,
            "-v" | "--verbose" => verbose = true,
            "--backend" => backend = args.next().expect("--backend <ledger|pnp>"),
            "--ledger" => {
                ledger = match args.next().as_deref() {
                    Some("8") => pnp_proof_server::Ledger::V8,
                    Some("9") => pnp_proof_server::Ledger::V9,
                    _ => {
                        eprintln!("--ledger takes 8 or 9; see --help");
                        std::process::exit(2);
                    }
                }
            }
            "--cors" => cors = true,
            "--no-cors" => cors = false,
            "--prove-tx-zkir3" => zkir3_in_prove_tx = true,
            "--report-version" => report_version = Some(args.next().expect("--report-version <V>")),
            "--job-capacity" => {
                job_capacity = Some(
                    args.next()
                        .and_then(|v| v.parse().ok())
                        .expect("--job-capacity <N>"),
                )
            }
            "--num-workers" | "--job-timeout" => {
                let _ = args.next();
            }
            "--no-fetch-params" => {}
            "-h" | "--help" => {
                println!("{USAGE}");
                return;
            }
            other => {
                eprintln!("unknown argument {other}; see --help");
                std::process::exit(2);
            }
        }
    }
    let mut profile = pnp_proof_server::Profile::for_ledger(ledger);
    if let Some(v) = report_version {
        profile.version = v;
    }
    if let Some(n) = job_capacity {
        profile.job_capacity = n;
    }
    profile.cors = cors;
    let (engine, name): (Arc<dyn pnp_proof_server::Engine>, String) =
        match (ledger, backend.as_str()) {
            (pnp_proof_server::Ledger::V9, "host" | "auto") => {
                let b =
                    pnp_proof_server::Ledger9Backend::new().zkir3_in_prove_tx(zkir3_in_prove_tx);
                let name = pnp_proof_server::Engine::name(&b);
                (Arc::new(b), name)
            }
            (pnp_proof_server::Ledger::V8, "host" | "auto") => {
                let b: Arc<dyn pnp_proof_server::Backend> =
                    Arc::new(pnp_proof_server::HostBackend::new());
                let name = b.name();
                (Arc::new(pnp_proof_server::Ledger8::new(b)), name)
            }
            (pnp_proof_server::Ledger::V8, "ledger") => {
                let b: Arc<dyn pnp_proof_server::Backend> =
                    Arc::new(pnp_proof_server::LedgerBackend::new());
                let name = b.name();
                (Arc::new(pnp_proof_server::Ledger8::new(b)), name)
            }
            (pnp_proof_server::Ledger::V9, "ledger") => {
                eprintln!(
                    "--backend ledger is the ledger 8 in-process prover; it needs --ledger 8"
                );
                std::process::exit(2);
            }
            (_, other) => {
                eprintln!("backend {other} is not in this build (host, ledger are)");
                std::process::exit(2);
            }
        };
    let addr = listen_addr(bind.as_deref(), all_interfaces, port).unwrap_or_else(|e| {
        eprintln!("{e}; see --help");
        std::process::exit(2);
    });
    let server = pnp_proof_server::serve_engine(addr, engine, profile.clone(), verbose)
        .unwrap_or_else(|e| {
            eprintln!("bind {addr}: {e}");
            std::process::exit(1);
        });
    eprintln!(
        "pnp-proof-server listening on {} — ledger {} (answers like proof-server {}), backend: {}",
        server.local_addr(),
        match ledger {
            pnp_proof_server::Ledger::V8 => 8,
            pnp_proof_server::Ledger::V9 => 9,
        },
        match ledger {
            pnp_proof_server::Ledger::V8 => "8.1.x",
            pnp_proof_server::Ledger::V9 => "9.0.x",
        },
        name
    );
    if !server.local_addr().ip().is_loopback() {
        eprintln!(
            "warning: listening on {}, which other machines can reach; the server \
             has no authentication or TLS and a request carries the private witness",
            server.local_addr().ip()
        );
    }
    if zkir3_in_prove_tx && ledger == pnp_proof_server::Ledger::V8 {
        eprintln!("note: --prove-tx-zkir3 has no effect with --ledger 8");
    }
    if verbose {
        eprintln!("verbose: one line per request (path, status, ms); bodies are never logged");
    }
    // Serve until killed.
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_is_loopback_on_the_containers_port() {
        let addr = listen_addr(None, false, 6300).unwrap();
        assert_eq!(addr, "127.0.0.1:6300".parse().unwrap());
        assert!(addr.ip().is_loopback());
    }

    #[test]
    fn every_interface_only_by_name() {
        let all = listen_addr(None, true, 6300).unwrap();
        assert_eq!(all, "0.0.0.0:6300".parse().unwrap());
        // The same address through `--bind` is just as explicit.
        assert_eq!(listen_addr(Some("0.0.0.0"), false, 6300).unwrap(), all);
        // Not a default for any other input.
        for port in [0, 1, 6300, u16::MAX] {
            assert!(listen_addr(None, false, port).unwrap().ip().is_loopback());
        }
    }

    #[test]
    fn bind_takes_an_ip_of_either_family() {
        assert_eq!(
            listen_addr(Some("192.168.1.5"), false, 7).unwrap(),
            "192.168.1.5:7".parse().unwrap()
        );
        assert_eq!(
            listen_addr(Some("::1"), false, 7).unwrap(),
            "[::1]:7".parse().unwrap()
        );
        assert!(listen_addr(Some("localhost"), false, 7).is_err());
    }

    #[test]
    fn the_two_options_are_alternatives() {
        assert!(listen_addr(Some("127.0.0.1"), true, 7).is_err());
    }

    #[test]
    fn the_help_names_the_default_and_the_explicit_option() {
        assert!(USAGE.contains("[default: 127.0.0.1]"));
        assert!(USAGE.contains("--all-interfaces"));
        assert!(!USAGE.contains("[default: 0.0.0.0]"));
    }
}
