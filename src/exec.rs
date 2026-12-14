//! Bounded executor: runs allowlisted native commands inside the lab
//! container via `docker exec` (no shell), with a hard timeout.

use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// Outcome of one execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOutcome {
    pub command: String,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub dry_run: bool,
    pub timed_out: bool,
}

/// Errors for execution.
#[derive(Debug, thiserror::Error)]
pub enum ExecError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("execution timed out after {0}s and was killed")]
    Timeout(u64),
}

/// Bounded executor bound to one target.
pub struct Executor {
    target: String,
    timeout: Duration,
}

impl Executor {
    /// Create an executor bound to `target` with a hard timeout.
    #[must_use]
    pub fn new(target: &str, timeout_secs: u64) -> Self {
        Self {
            target: target.to_string(),
            timeout: Duration::from_secs(timeout_secs),
        }
    }

    /// Run one command with args. When `dry_run` is true, nothing is spawned.
    ///
    /// # Errors
    /// `Io` on spawn/read failure; `Timeout` when the command exceeds the limit.
    pub fn run(
        &self,
        command: &str,
        args: &[String],
        dry_run: bool,
    ) -> Result<ExecOutcome, ExecError> {
        let display = format!("{command} {}", args.join(" "));
        if dry_run {
            return Ok(ExecOutcome {
                command: display,
                exit_code: -1,
                stdout: String::new(),
                stderr: String::new(),
                dry_run: true,
                timed_out: false,
            });
        }
        let mut cmd = Command::new("docker");
        cmd.arg("exec")
            .arg(&self.target)
            .arg(command)
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = Arc::new(Mutex::new(cmd.spawn()?));
        let (tx, rx) = mpsc::channel();
        {
            let child = Arc::clone(&child);
            thread::spawn(move || {
                let out = {
                    let mut guard = child.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.wait_with_output()
                };
                let _ = tx.send(out);
            });
        }
        match rx.recv_timeout(self.timeout) {
            Ok(out) => {
                let out = out?;
                Ok(ExecOutcome {
                    command: display,
                    exit_code: out.status.code().unwrap_or(-1),
                    stdout: String::from_utf8_lossy(&out.stdout).to_string(),
                    stderr: String::from_utf8_lossy(&out.stderr).to_string(),
                    dry_run: false,
                    timed_out: false,
                })
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let mut guard = child.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                let _ = guard.kill();
                Err(ExecError::Timeout(self.timeout.as_secs()))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(ExecError::Io(std::io::Error::other(
                "executor thread disconnected",
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dry_run_never_spawns() {
        // No docker needed: dry-run must not spawn anything.
        let ex = Executor::new("genesis-target", 1);
        let out = ex.run("uname", &["-a".to_string()], true).unwrap();
        assert!(out.dry_run);
        assert_eq!(out.exit_code, -1);
        assert_eq!(out.command, "uname -a");
    }
}
