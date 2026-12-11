//! The command line as a CI script sees it: the container smoke test, the exit
//! statuses, and the `PNP_RUN` line of a proof that could not be made. None of
//! these needs a key or the parameter cache.

use std::process::{Command, Output};

/// Run the binary with `MIDNIGHT_PP` pointing at a directory that holds nothing.
fn run(args: &[&str]) -> Output {
    let empty = std::env::temp_dir().join(format!("pnp-selfcheck-empty-{}", std::process::id()));
    std::fs::create_dir_all(&empty).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_pnp-selfcheck"))
        .args(args)
        .env("MIDNIGHT_PP", &empty)
        .output()
        .expect("the binary starts");
    let _ = std::fs::remove_dir(&empty);
    out
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn run_line(o: &Output) -> serde_json::Value {
    let out = stdout(o);
    let line = out
        .lines()
        .find_map(|l| l.strip_prefix("PNP_RUN "))
        .unwrap_or_else(|| panic!("no PNP_RUN line in {out:?}"));
    serde_json::from_str(line).expect("the line is JSON")
}

#[test]
fn help_is_the_container_smoke_test() {
    let o = run(&["--help"]);
    assert_eq!(o.status.code(), Some(0));
    let out = stdout(&o);
    assert!(out.starts_with("pnp-selfcheck "), "{out}");
    for flag in [
        "--deployed",
        "--synthetic-k",
        "--paged",
        "--budget-mib",
        "--json",
    ] {
        assert!(out.contains(flag), "--help does not mention {flag}");
    }
}

#[test]
fn a_mistyped_flag_is_a_usage_error() {
    let o = run(&["--budget-mb", "5", "--deployed", "midnight/dust/spend"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("unknown argument"));
    assert!(!stdout(&o).contains("PNP_RUN"));
}

#[test]
fn a_location_that_is_not_deployed_is_the_callers_to_fix() {
    let o = run(&["--deployed", "midnight/nothing/here", "--json"]);
    assert_eq!(o.status.code(), Some(2), "{}", stdout(&o));
    let r = run_line(&o);
    assert_eq!(r["ok"], false);
    assert!(r["error"]
        .as_str()
        .unwrap()
        .contains("not a deployed circuit"));
}

#[test]
fn a_missing_artefact_names_the_fetch_script() {
    for args in [
        &["--deployed", "midnight/dust/spend", "--paged", "--json"][..],
        &["--deployed", "midnight/dust/spend", "--json"][..],
    ] {
        let o = run(args);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {}", stdout(&o));
        let r = run_line(&o);
        assert_eq!(r["ok"], false);
        assert!(r["error"].as_str().unwrap().contains("fetch-artefacts"));
    }
}

#[test]
fn a_synthetic_proof_needs_its_key_file() {
    let o = run(&["--synthetic-k", "13", "--paged", "--json"]);
    assert_eq!(o.status.code(), Some(2), "{}", stdout(&o));
    assert!(run_line(&o)["error"]
        .as_str()
        .unwrap()
        .contains("--write-key"));
}
