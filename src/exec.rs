//! Bounded executor: runs allowlisted native commands inside the lab
//! container via `docker exec` (no shell), with a hard timeout.

use std::io::Read;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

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
        let mut child = cmd.spawn()?;
        let start = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if start.elapsed() >= self.timeout {
                let _ = child.kill();
                let _ = child.wait();
                return Err(ExecError::Timeout(self.timeout.as_secs()));
            }
            thread::sleep(Duration::from_millis(25));
        };
        let mut stdout = String::new();
        let mut stderr = String::new();
        if let Some(mut pipe) = child.stdout.take() {
            pipe.read_to_string(&mut stdout)?;
        }
        if let Some(mut pipe) = child.stderr.take() {
            pipe.read_to_string(&mut stderr)?;
        }
        Ok(ExecOutcome {
            command: display,
            exit_code: status.code().unwrap_or(-1),
            stdout,
            stderr,
            dry_run: false,
            timed_out: false,
        })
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
