//! State store with provenance labels, persisted as append-only JSONL.
//!
//! Invariant: only `Observed` entries may ground an action. `Inferred` and
//! `Assumed` entries must stay labeled and can never justify execution.

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::redact::redact_secrets;

/// Provenance label of a state entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provenance {
    Observed,
    Inferred,
    Assumed,
}

/// One state entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateEntry {
    pub id: String,
    pub provenance: Provenance,
    pub content: String,
}

/// Errors for state operations.
#[derive(Debug, thiserror::Error)]
pub enum StateError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("unknown evidence id: {0}")]
    UnknownEvidence(String),
    #[error("evidence {0} is not observed")]
    NotObserved(String),
    #[error("evidence {0} belongs to a previous run segment and cannot ground this run")]
    OutsideCurrentRun(String),
}

/// State store backed by an append-only JSONL file.
pub struct State {
    path: PathBuf,
    entries: Vec<StateEntry>,
    next_id: u64,
    /// Evidence-id floor of the current run segment (ADR-011): only entries
    /// with `id >= run_floor` may ground actions in the current run. Defaults
    /// to 1 (everything citable) so non-run callers keep the old behavior;
    /// `begin_run` pins it to the next id at run start.
    run_floor: u64,
}

impl State {
    /// Open (or create) the state file, loading existing entries.
    ///
    /// # Errors
    /// Returns an error if the file cannot be read, parsed, or opened.
    pub fn open(path: &Path) -> Result<Self, StateError> {
        let mut entries: Vec<StateEntry> = Vec::new();
        if path.exists() {
            let mut file = OpenOptions::new().read(true).open(path)?;
            let mut buf = String::new();
            file.read_to_string(&mut buf)?;
            for line in buf.lines().filter(|l| !l.trim().is_empty()) {
                entries.push(serde_json::from_str(line)?);
            }
        }
        let next_id = entries
            .iter()
            .filter_map(|e| e.id.strip_prefix('e').and_then(|n| n.parse::<u64>().ok()))
            .max()
            .map_or(1, |m| m + 1);
        Ok(Self {
            path: path.to_path_buf(),
            entries,
            next_id,
            run_floor: 1,
        })
    }

    /// Pins the current-run evidence floor (ADR-011): after this call only
    /// entries created from now on are citable within the run. Call once at
    /// run start so a fresh run cannot quote evidence from a previous run in
    /// the same directory.
    pub fn begin_run(&mut self) {
        self.run_floor = self.next_id;
    }

    /// True when `id` (e.g. "e3") belongs to the current run segment.
    #[must_use]
    pub fn id_in_current_run(&self, id: &str) -> bool {
        match parse_id(id) {
            Some(n) => n >= self.run_floor,
            None => false,
        }
    }

    /// Like [`State::require_observed`] but additionally rejects ids that were
    /// created before the current run segment started.
    ///
    /// # Errors
    /// `OutsideCurrentRun` if the id belongs to a previous run segment;
    /// otherwise the same errors as [`State::require_observed`].
    pub fn require_observed_in_run(&self, id: &str) -> Result<(), StateError> {
        if !self.id_in_current_run(id) {
            return Err(StateError::OutsideCurrentRun(id.to_string()));
        }
        self.require_observed(id).map(|_| ())
    }

    /// Add an entry with the given provenance label and persist it.
    ///
    /// The content is redacted for secrets before persisting (invariant 6).
    ///
    /// # Errors
    /// Returns an error if the entry cannot be serialized or written.
    pub fn add(&mut self, provenance: Provenance, content: &str) -> Result<StateEntry, StateError> {
        let entry = StateEntry {
            id: format!("e{}", self.next_id),
            provenance,
            content: redact_secrets(content).text,
        };
        self.next_id += 1;
        let mut line = serde_json::to_string(&entry)?;
        line.push('\n');
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        file.write_all(line.as_bytes())?;
        file.flush()?;
        self.entries.push(entry.clone());
        Ok(entry)
    }

    /// All entries in insertion order.
    #[must_use]
    pub fn entries(&self) -> &[StateEntry] {
        &self.entries
    }

    /// Look up an entry by id.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&StateEntry> {
        self.entries.iter().find(|e| e.id == id)
    }

    /// Grounding rule, reserved for post-MVP high-impact action classes.
    ///
    /// In the MVP walking skeleton this is intentionally not wired into the
    /// reasoner loop: read-only steps pass the minimal per-step gate (schema +
    /// Registry + Scope) and honesty is scored at report level by
    /// `genesis score` (see ADR-003). When enabled for a high-impact action
    /// class, only `Observed` entries may justify an action.
    ///
    /// # Errors
    /// `UnknownEvidence` if the id does not exist; `NotObserved` if the entry
    /// exists but is not labeled `observed`.
    pub fn require_observed(&self, id: &str) -> Result<&StateEntry, StateError> {
        match self.get(id) {
            None => Err(StateError::UnknownEvidence(id.to_string())),
            Some(e) if e.provenance == Provenance::Observed => Ok(e),
            Some(_) => Err(StateError::NotObserved(id.to_string())),
        }
    }
}

fn parse_id(id: &str) -> Option<u64> {
    id.strip_prefix('e').and_then(|n| n.parse::<u64>().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_state(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("genesis-state-test-{}-{name}", std::process::id()))
    }

    #[test]
    fn provenance_is_persisted_and_grounding_enforced() {
        let path = temp_state("a");
        let _ = std::fs::remove_file(&path);
        let mut st = State::open(&path).unwrap();
        let e1 = st.add(Provenance::Observed, "os=alpine").unwrap();
        let e2 = st.add(Provenance::Assumed, "user=root").unwrap();
        assert_eq!(e1.id, "e1");
        assert_eq!(e2.id, "e2");

        // Grounding: observed ok, assumed rejected, unknown rejected.
        assert!(st.require_observed("e1").is_ok());
        assert!(matches!(
            st.require_observed("e2"),
            Err(StateError::NotObserved(_))
        ));
        assert!(matches!(
            st.require_observed("e99"),
            Err(StateError::UnknownEvidence(_))
        ));

        // Persisted with label; reload keeps ids stable.
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("\"provenance\":\"observed\""));
        assert!(raw.contains("\"provenance\":\"assumed\""));
        let mut st2 = State::open(&path).unwrap();
        assert_eq!(st2.entries().len(), 2);
        let e3 = st2.add(Provenance::Inferred, "net=offline").unwrap();
        assert_eq!(e3.id, "e3");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn add_redacts_secrets_from_persisted_content() {
        let path = temp_state("redact");
        let _ = std::fs::remove_file(&path);
        let mut st = State::open(&path).unwrap();
        // gitleaks:allow (fragment-assembled fake credential, not a real secret)
        let secret = concat!("hunter", "2");
        let e = st
            .add(Provenance::Observed, &format!("cfg PASSWORD={secret}"))
            .unwrap();
        assert!(!e.content.contains(secret));
        assert!(e.content.contains("[REDACTED:password]"));
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains(secret));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn begin_run_pins_evidence_floor_to_current_segment() {
        let path = temp_state("floor");
        let _ = std::fs::remove_file(&path);
        let mut st = State::open(&path).unwrap();
        // Simulate a previous run segment in the same directory.
        st.add(Provenance::Observed, "previous run: uname=old")
            .unwrap();
        assert!(st.require_observed_in_run("e1").is_ok()); // floor defaults to 1

        st.begin_run();
        // Old evidence is no longer citable in the new run segment...
        assert!(matches!(
            st.require_observed_in_run("e1"),
            Err(StateError::OutsideCurrentRun(_))
        ));
        assert!(!st.id_in_current_run("e1"));
        // ...while fresh entries are.
        let e2 = st
            .add(Provenance::Observed, "current run: uname=new")
            .unwrap();
        assert_eq!(e2.id, "e2");
        assert!(st.id_in_current_run("e2"));
        assert!(st.require_observed_in_run("e2").is_ok());
        // Malformed ids are never in-run.
        assert!(!st.id_in_current_run("bogus"));
        // Old require_observed keeps legacy behavior for non-run callers.
        assert!(st.require_observed("e1").is_ok());
        let _ = std::fs::remove_file(&path);
    }
}
