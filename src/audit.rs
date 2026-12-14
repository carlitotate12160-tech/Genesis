//! Append-only audit log stored as JSONL.
//!
//! Every proposal, decision, action, effect, and refusal is recorded here.
//! Audit entries are never mutated or deleted; the file only grows.

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Kind of audit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditKind {
    Proposal,
    Decision,
    Action,
    Effect,
    Refusal,
    Report,
}

/// One audit event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub seq: u64,
    pub ts_unix: u64,
    pub kind: AuditKind,
    pub detail: String,
}

/// Errors for audit log operations.
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

/// Append-only audit log.
pub struct AuditLog {
    path: PathBuf,
    seq: u64,
}

impl AuditLog {
    /// Open (or create) the log; the sequence continues from existing lines.
    ///
    /// # Errors
    /// Returns an error if the file cannot be read or opened.
    pub fn open(path: &Path) -> Result<Self, AuditError> {
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(path)?;
        let mut buf = Vec::new();
        file.read_to_end(&mut buf)?;
        let count = buf.split(|&b| b == b'\n').count().saturating_sub(1);
        let seq = u64::try_from(count).unwrap_or(u64::MAX);
        Ok(Self {
            path: path.to_path_buf(),
            seq,
        })
    }

    /// Append one event and return it.
    ///
    /// # Errors
    /// Returns an error if the event cannot be serialized or written.
    pub fn append(&mut self, kind: AuditKind, detail: &str) -> Result<AuditEvent, AuditError> {
        self.seq += 1;
        let event = AuditEvent {
            seq: self.seq,
            ts_unix: unix_now(),
            kind,
            detail: detail.to_string(),
        };
        let mut line = serde_json::to_string(&event)?;
        line.push('\n');
        let mut file = OpenOptions::new().append(true).open(&self.path)?;
        file.write_all(line.as_bytes())?;
        file.flush()?;
        Ok(event)
    }

    /// Path of the underlying log file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_log(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("genesis-audit-test-{}-{name}", std::process::id()))
    }

    #[test]
    fn append_is_jsonl_and_sequence_continues() {
        let path = temp_log("a");
        let _ = std::fs::remove_file(&path);
        let mut log = AuditLog::open(&path).unwrap();
        let e1 = log.append(AuditKind::Decision, "init").unwrap();
        let e2 = log.append(AuditKind::Refusal, "out of scope").unwrap();
        assert_eq!(e1.seq, 1);
        assert_eq!(e2.seq, 2);
        assert_eq!(e2.kind, AuditKind::Refusal);

        let content = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("\"kind\":\"decision\""));
        assert!(lines[1].contains("\"kind\":\"refusal\""));

        // Reopening continues the sequence: the file is append-only, never rewritten.
        let mut log2 = AuditLog::open(&path).unwrap();
        let e3 = log2.append(AuditKind::Action, "again").unwrap();
        assert_eq!(e3.seq, 3);
        let _ = std::fs::remove_file(&path);
    }
}
