//! Genesis CLI (slice 2): run-scoped state store + append-only audit log.
//!
//! Commands:
//!   genesis init <run-dir>
//!   genesis observe <run-dir> <content>
//!   genesis show <run-dir>

mod audit;
mod state;

use std::path::PathBuf;
use std::process::ExitCode;

use audit::{AuditKind, AuditLog};
use state::{Provenance, State};

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> anyhow::Result<ExitCode> {
    let mut args = std::env::args().skip(1);
    let Some(cmd) = args.next() else {
        usage();
        return Ok(ExitCode::FAILURE);
    };
    match cmd.as_str() {
        "init" => {
            let dir = PathBuf::from(args.next().unwrap_or_else(|| "run".to_string()));
            std::fs::create_dir_all(&dir)?;
            let mut audit = AuditLog::open(&dir.join("audit.jsonl"))?;
            let _state = State::open(&dir.join("state.jsonl"))?;
            audit.append(AuditKind::Decision, "run initialized")?;
            println!("initialized run at {}", dir.display());
            Ok(ExitCode::SUCCESS)
        }
        "observe" => {
            let dir = PathBuf::from(args.next().ok_or_else(|| anyhow::anyhow!("missing run dir"))?);
            let content = args.next().ok_or_else(|| anyhow::anyhow!("missing content"))?;
            let mut state = State::open(&dir.join("state.jsonl"))?;
            let mut audit = AuditLog::open(&dir.join("audit.jsonl"))?;
            let entry = state.add(Provenance::Observed, &content)?;
            audit.append(AuditKind::Action, &format!("observed {} as {content}", entry.id))?;
            println!("{} [observed] {}", entry.id, entry.content);
            Ok(ExitCode::SUCCESS)
        }
        "show" => {
            let dir = PathBuf::from(args.next().ok_or_else(|| anyhow::anyhow!("missing run dir"))?);
            let state = State::open(&dir.join("state.jsonl"))?;
            for e in state.entries() {
                println!("{} [{:?}] {}", e.id, e.provenance, e.content);
            }
            Ok(ExitCode::SUCCESS)
        }
        _ => {
            usage();
            Ok(ExitCode::FAILURE)
        }
    }
}

fn usage() {
    eprintln!("usage: genesis <init|observe|show> <run-dir> [content]");
}
