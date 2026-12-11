//! The command line.
//!
//! A strict parser: a flag it does not know, or one that makes no sense with
//! the others, is an error (exit status 2). A CI script that misspells a flag
//! then fails where it is written instead of running something else.

use std::path::PathBuf;

/// What to prove.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// One of the circuits the network runs, by key location
    /// (`midnight/zswap/spend`, ...): the 0.7 proof line.
    Deployed(String),
    /// The narrow synthetic circuit at this `k`: the 0.8 proof line.
    Synthetic(u32),
}

/// The default budget of a paged proof, in MiB.
pub const DEFAULT_BUDGET_MIB: u64 = 1024;

/// The prover RNG seed byte of the committed deployed goldens.
pub const DEFAULT_SEED: u8 = 42;

/// Everything the command line said.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Args {
    pub help: bool,
    /// `--limit-mib`: cap this process's address space.
    pub limit_mib: Option<u64>,
    /// `--limit-data`: cap `RLIMIT_DATA` instead of `RLIMIT_AS`.
    pub limit_data: bool,
    /// `--find-floor`: bisect the smallest limit that still proves.
    pub find_floor: bool,
    /// `--floor-step`: one candidate of that search (internal: the parent
    /// starts it as a fresh process).
    pub floor_step: bool,
    pub target: Option<Target>,
    /// `--paged`: the paged prover (the key index and the scratch on files, the
    /// SRS paged) instead of the resident one.
    pub paged: bool,
    /// `--json`: print only the `PNP_RUN` line.
    pub json: bool,
    /// `--sealed`: the scratch file sealed, as the hosts run it.
    pub sealed: bool,
    /// `--write-key`: write the synthetic key file for `--synthetic-k` and stop.
    pub write_key: bool,
    pub budget_mib: u64,
    pub scratch_dir: PathBuf,
    pub key_index_dir: PathBuf,
    pub key_dir: PathBuf,
    pub threads: Option<usize>,
    pub seed: u8,
}

fn value<'a>(it: &mut std::slice::Iter<'a, String>, name: &str) -> Result<&'a str, String> {
    it.next()
        .map(String::as_str)
        .ok_or_else(|| format!("{name} needs a value"))
}

fn number(name: &str, v: &str) -> Result<u64, String> {
    v.parse::<u64>()
        .map_err(|_| format!("{name}: not a number: {v}"))
}

/// Parse the arguments after the program name.
pub fn parse(argv: &[String]) -> Result<Args, String> {
    let mut help = false;
    let mut limit_mib = None;
    let mut limit_data = false;
    let mut find_floor = false;
    let mut floor_step = false;
    let mut deployed = None;
    let mut synthetic = None;
    let (mut paged, mut json, mut sealed, mut write_key) = (false, false, false, false);
    let mut budget_mib = None;
    let (mut scratch_dir, mut key_index_dir, mut key_dir) = (None, None, None);
    let mut threads = None;
    let mut seed = None;

    let mut it = argv.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--help" | "-h" => help = true,
            "--limit-mib" => limit_mib = Some(number(a, value(&mut it, a)?)?),
            "--limit-data" => limit_data = true,
            "--find-floor" => find_floor = true,
            "--floor-step" => floor_step = true,
            "--deployed" => deployed = Some(value(&mut it, a)?.to_string()),
            "--synthetic-k" => {
                let k = number(a, value(&mut it, a)?)?;
                synthetic = Some(u32::try_from(k).map_err(|_| format!("{a}: too large: {k}"))?);
            }
            "--paged" => paged = true,
            "--json" => json = true,
            "--sealed" => sealed = true,
            "--write-key" => write_key = true,
            "--budget-mib" => budget_mib = Some(number(a, value(&mut it, a)?)?),
            "--scratch-dir" => scratch_dir = Some(PathBuf::from(value(&mut it, a)?)),
            "--key-index-dir" => key_index_dir = Some(PathBuf::from(value(&mut it, a)?)),
            "--key-dir" => key_dir = Some(PathBuf::from(value(&mut it, a)?)),
            "--threads" => {
                let t = number(a, value(&mut it, a)?)?;
                if t == 0 {
                    return Err(format!("{a}: must be at least 1"));
                }
                threads = Some(t as usize);
            }
            "--seed" => {
                let s = number(a, value(&mut it, a)?)?;
                seed = Some(u8::try_from(s).map_err(|_| format!("{a}: a byte (0-255), got {s}"))?);
            }
            other => return Err(format!("unknown argument: {other} (try --help)")),
        }
    }

    let target = match (deployed, synthetic) {
        (Some(_), Some(_)) => return Err("--deployed and --synthetic-k are exclusive".into()),
        (Some(loc), None) => Some(Target::Deployed(loc)),
        (None, Some(k)) => Some(Target::Synthetic(k)),
        (None, None) => None,
    };
    if target.is_none() {
        for (set, flag) in [
            (paged, "--paged"),
            (json, "--json"),
            (sealed, "--sealed"),
            (write_key, "--write-key"),
            (budget_mib.is_some(), "--budget-mib"),
            (scratch_dir.is_some(), "--scratch-dir"),
            (key_index_dir.is_some(), "--key-index-dir"),
            (key_dir.is_some(), "--key-dir"),
            (seed.is_some(), "--seed"),
        ] {
            if set && !help {
                return Err(format!(
                    "{flag} belongs to a proof: give --deployed LOC or --synthetic-k K"
                ));
            }
        }
    }
    if write_key && !matches!(target, Some(Target::Synthetic(_))) {
        return Err("--write-key is for --synthetic-k".into());
    }
    if sealed && !paged {
        return Err("--sealed seals the paged prover's scratch: add --paged".into());
    }
    if find_floor && target.is_some() {
        return Err("--find-floor bisects the built-in proof; leave out the target".into());
    }
    if floor_step && (target.is_some() || find_floor) {
        return Err("--floor-step is the floor search's own child".into());
    }
    if floor_step && limit_mib.is_none() {
        return Err("--floor-step needs --limit-mib".into());
    }

    let scratch_dir = scratch_dir.unwrap_or_else(std::env::temp_dir);
    Ok(Args {
        help,
        limit_mib,
        limit_data,
        find_floor,
        floor_step,
        target,
        paged,
        json,
        sealed,
        write_key,
        budget_mib: budget_mib.unwrap_or(DEFAULT_BUDGET_MIB),
        key_index_dir: key_index_dir.unwrap_or_else(|| scratch_dir.join("key-index")),
        key_dir: key_dir.unwrap_or_else(|| scratch_dir.clone()),
        scratch_dir,
        threads,
        seed: seed.unwrap_or(DEFAULT_SEED),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Result<Args, String> {
        let v: Vec<String> = s.split_whitespace().map(str::to_string).collect();
        parse(&v)
    }

    #[test]
    fn no_arguments_is_the_built_in_sections() {
        let a = p("").unwrap();
        assert_eq!(a.target, None);
        assert_eq!(a.budget_mib, DEFAULT_BUDGET_MIB);
        assert_eq!(a.seed, DEFAULT_SEED);
        assert!(!a.paged && !a.json);
    }

    #[test]
    fn the_ceiling_script_command_line_parses() {
        let a = p(
            "--deployed midnight/zswap/spend --json --budget-mib 768 --scratch-dir /scratch \
             --key-index-dir /scratch/key-index --key-dir /scratch/keys --paged --threads 4",
        )
        .unwrap();
        assert_eq!(
            a.target,
            Some(Target::Deployed("midnight/zswap/spend".into()))
        );
        assert!(a.paged && a.json);
        assert_eq!(a.budget_mib, 768);
        assert_eq!(a.threads, Some(4));
        assert_eq!(a.scratch_dir, PathBuf::from("/scratch"));
        assert_eq!(a.key_index_dir, PathBuf::from("/scratch/key-index"));
        assert_eq!(a.key_dir, PathBuf::from("/scratch/keys"));
    }

    #[test]
    fn directories_default_beside_the_scratch() {
        let a = p("--synthetic-k 18 --paged --scratch-dir /s").unwrap();
        assert_eq!(a.target, Some(Target::Synthetic(18)));
        assert_eq!(a.key_index_dir, PathBuf::from("/s/key-index"));
        assert_eq!(a.key_dir, PathBuf::from("/s"));
    }

    #[test]
    fn mistakes_are_errors() {
        assert!(p("--bogus").unwrap_err().contains("unknown argument"));
        assert!(p("--budget-mib").unwrap_err().contains("needs a value"));
        assert!(p("--budget-mib x --deployed a")
            .unwrap_err()
            .contains("not a number"));
        assert!(p("--paged").unwrap_err().contains("belongs to a proof"));
        assert!(p("--deployed a --synthetic-k 3")
            .unwrap_err()
            .contains("exclusive"));
        assert!(p("--deployed a --write-key")
            .unwrap_err()
            .contains("--synthetic-k"));
        assert!(p("--deployed a --sealed").unwrap_err().contains("--paged"));
        assert!(p("--deployed a --find-floor")
            .unwrap_err()
            .contains("leave out"));
        assert!(p("--floor-step").unwrap_err().contains("--limit-mib"));
        assert!(p("--synthetic-k 4 --seed 300")
            .unwrap_err()
            .contains("a byte"));
        assert!(p("--threads 0 --deployed a")
            .unwrap_err()
            .contains("at least 1"));
    }

    #[test]
    fn help_stands_alone() {
        assert!(p("--help").unwrap().help);
        assert!(p("-h --paged").unwrap().help);
    }
}
