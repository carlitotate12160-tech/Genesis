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
}

/// State store backed by an append-only JSONL file.
pub struct State {
    path: PathBuf,
    entries: Vec<StateEntry>,
    next_id: u64,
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
        })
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
}
