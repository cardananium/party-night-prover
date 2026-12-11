//! The journal: a record of what was attempted, which survives a kill of the
//! process.
//!
//! On iOS, exceeding the memory limit raises no error that can be caught:
//! jetsam terminates the process. The only way to learn which circuit size
//! killed the app is to write the intent to disk and flush it before the
//! attempt, then write the outcome after it. The next launch reads the file
//! to learn what happened.
//!
//! The format is one JSON object per line, appended and fsynced. A partially
//! written tail therefore costs at most the last record.

use std::{
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::Path,
};

pub struct Journal {
    file: File,
}

impl Journal {
    pub fn open(path: &Path) -> std::io::Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Journal { file })
    }

    /// Appends one record and forces it to storage before returning.
    ///
    /// The fsync is required: a buffered write is lost when the process is
    /// killed, and that is the case the journal exists to record.
    pub fn write(&mut self, record: &str) -> std::io::Result<()> {
        self.file.write_all(record.as_bytes())?;
        self.file.write_all(b"\n")?;
        self.file.flush()?;
        self.file.sync_all()
    }

    pub fn attempt(&mut self, witness_bytes: u32, budget: Option<u64>) -> std::io::Result<()> {
        let budget = budget
            .map(|b| b.to_string())
            .unwrap_or_else(|| "null".into());
        self.write(&format!(
            r#"{{"event":"attempt","witness_bytes":{witness_bytes},"budget":{budget}}}"#
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn success(
        &mut self,
        witness_bytes: u32,
        k: u32,
        setup_ms: u64,
        prove_ms: u64,
        peak: u64,
        disk_read: u64,
        disk_written: u64,
    ) -> std::io::Result<()> {
        self.write(&format!(
            r#"{{"event":"ok","witness_bytes":{witness_bytes},"k":{k},"setup_ms":{setup_ms},"prove_ms":{prove_ms},"peak_footprint":{peak},"disk_read":{disk_read},"disk_written":{disk_written}}}"#
        ))
    }

    pub fn failure(&mut self, witness_bytes: u32, reason: &str) -> std::io::Result<()> {
        let reason = reason.replace('"', "'").replace('\n', " ");
        self.write(&format!(
            r#"{{"event":"error","witness_bytes":{witness_bytes},"reason":"{reason}"}}"#
        ))
    }
}

/// Reads a journal back and summarises it: the largest witness size that
/// completed, and any size that was attempted without a matching outcome.
/// An attempt without an outcome indicates that the OS killed the process.
pub fn summarise(path: &Path) -> std::io::Result<Summary> {
    let file = File::open(path)?;
    let mut summary = Summary::default();
    let mut open_attempt: Option<u32> = None;

    for line in BufReader::new(file).lines() {
        let line = line?;
        let size = field(&line, "witness_bytes").and_then(|v| v.parse::<u32>().ok());
        let Some(size) = size else { continue };

        if line.contains(r#""event":"attempt""#) {
            open_attempt = Some(size);
        } else {
            if open_attempt == Some(size) {
                open_attempt = None;
            }
            if line.contains(r#""event":"ok""#) {
                summary.largest_completed = Some(summary.largest_completed.unwrap_or(0).max(size));
            } else if line.contains(r#""event":"error""#) {
                summary.errored.push(size);
            }
        }
    }

    summary.killed_at = open_attempt;
    Ok(summary)
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Summary {
    /// Largest witness size that produced a proof.
    pub largest_completed: Option<u32>,
    /// A size that was attempted but reported no outcome. The process was
    /// terminated, on iOS almost certainly by jetsam.
    pub killed_at: Option<u32>,
    /// Sizes that failed with a catchable error.
    pub errored: Vec<u32>,
}

/// Minimal field extraction. The journal is written by this module, so the
/// shape is known and a JSON dependency is not needed.
fn field<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let key = format!("\"{name}\":");
    let start = line.find(&key)? + key.len();
    let rest = &line[start..];
    let end = rest.find([',', '}'])?;
    Some(rest[..end].trim_matches('"'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("pnp-journal-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn records_a_completed_run() {
        let path = tmp("ok");
        let mut j = Journal::open(&path).unwrap();
        j.attempt(24, Some(1_000)).unwrap();
        j.success(24, 13, 100, 200, 4096, 0, 0).unwrap();
        let s = summarise(&path).unwrap();
        assert_eq!(s.largest_completed, Some(24));
        assert_eq!(s.killed_at, None);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn an_attempt_without_an_outcome_reads_as_a_kill() {
        let path = tmp("kill");
        let mut j = Journal::open(&path).unwrap();
        j.attempt(24, None).unwrap();
        j.success(24, 13, 1, 2, 3, 0, 0).unwrap();
        // The process died here: intent recorded, outcome never written.
        j.attempt(512, None).unwrap();
        drop(j);

        let s = summarise(&path).unwrap();
        assert_eq!(s.largest_completed, Some(24));
        assert_eq!(
            s.killed_at,
            Some(512),
            "the size that killed us must be recoverable"
        );
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn catchable_errors_are_distinguished_from_kills() {
        let path = tmp("err");
        let mut j = Journal::open(&path).unwrap();
        j.attempt(2048, None).unwrap();
        j.failure(2048, "allocation failed").unwrap();
        let s = summarise(&path).unwrap();
        assert_eq!(s.killed_at, None);
        assert_eq!(s.errored, vec![2048]);
        std::fs::remove_file(&path).ok();
    }
}
