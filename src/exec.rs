//! Bounded transport-decoupled executor.
//!
//! Runs one non-destructive native command on the scoped target with:
//! - hard per-command timeout (kills child on expiration),
//! - safe POSIX single-quoting over SSH (preventing remote shell injection),
//! - deterministic stdout/stderr truncation so large outputs never flood LLM context.

use std::fmt::Write as _;
use std::io::Read;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::proc;
use crate::scope::TransportConfig;

const SSH_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    // SSH agent socket for operators who authenticate via ssh-agent.
    "SSH_AUTH_SOCK",
    #[cfg(windows)]
    "SYSTEMROOT",
    // Windows OpenSSH uses the machine-wide configuration directory.
    #[cfg(windows)]
    "PROGRAMDATA",
];
const DOCKER_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    // Docker daemon selection: operators may target a non-default daemon.
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    #[cfg(windows)]
    "SYSTEMROOT",
];
// SshLab chains spawn ssh whose ProxyCommand is `docker exec`. The ProxyCommand
// inherits the ssh process environment, so the ssh client needs the Docker-
// selection variables too. Direct SSH must not receive them (owner amendment 3).
// MSYS_NO_PATHCONV prevents Git Bash SSH from converting POSIX paths in the
// ProxyCommand (e.g. /usr/sbin/sshd) to Windows paths before passing them to
// the native docker binary (owner-approved 2026-12-18).
const SSH_LAB_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "SSH_AUTH_SOCK",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "MSYS_NO_PATHCONV",
    #[cfg(windows)]
    "SYSTEMROOT",
    #[cfg(windows)]
    "PROGRAMDATA",
];

/// Outcome of one bounded command execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOutcome {
    pub command: String,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub dry_run: bool,
    pub timed_out: bool,
    pub truncated: bool,
}

/// Errors for command execution.
#[derive(Debug, thiserror::Error)]
pub enum ExecError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("execution timed out after {0}s and was killed")]
    Timeout(u64),
    #[error("transport does not support this operation: {0}")]
    UnsupportedTransport(String),
}

/// Bounded executor bound to a single scope transport.
pub struct Executor {
    transport: TransportConfig,
    timeout: Duration,
    max_output_bytes: usize,
}

impl Executor {
    /// Create an executor bound to `transport` with hard timeout and output cap.
    #[must_use]
    pub fn from_transport(
        transport: TransportConfig,
        timeout_secs: u64,
        max_output_bytes: usize,
    ) -> Self {
        Self {
            transport,
            timeout: Duration::from_secs(timeout_secs),
            max_output_bytes,
        }
    }

    /// Convenience constructor for direct `docker exec` transport (isolated tests).
    #[must_use]
    pub fn new(target: &str, timeout_secs: u64) -> Self {
        Self::from_transport(
            TransportConfig::DockerExec {
                container: target.to_string(),
            },
            timeout_secs,
            4096,
        )
    }

    /// Run one program with args. When `dry_run` is true, no process is spawned.
    ///
    /// # Errors
    /// Returns `Io` on spawn/read failure or `Timeout` when the command exceeds the limit.
    pub fn run(
        &self,
        program: &str,
        args: &[String],
        dry_run: bool,
    ) -> Result<ExecOutcome, ExecError> {
        let display = if args.is_empty() {
            program.to_string()
        } else {
            format!("{program} {}", args.join(" "))
        };
        if matches!(self.transport, TransportConfig::Direct) {
            // Refused even in dry-run: the outside position has no foothold, so
            // exec must never appear available on this transport.
            return Err(ExecError::UnsupportedTransport(
                "direct egress transport has no remote shell (outside position, no foothold); only connect_bounded is available"
                    .to_string(),
            ));
        }
        if dry_run {
            return Ok(ExecOutcome {
                command: display,
                exit_code: -1,
                stdout: String::new(),
                stderr: String::new(),
                dry_run: true,
                timed_out: false,
                truncated: false,
            });
        }

        let mut cmd = self.build_command(program, args);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn()?;
        let stdout_handle = spawn_pipe_reader(child.stdout.take());
        let stderr_handle = spawn_pipe_reader(child.stderr.take());

        let deadline = Instant::now() + self.timeout;
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(ExecError::Timeout(self.timeout.as_secs()));
            }
            thread::sleep(Duration::from_millis(25));
        };

        let raw_stdout = stdout_handle.join().unwrap_or_default();
        let raw_stderr = stderr_handle.join().unwrap_or_default();
        let (stdout, out_trunc) = truncate_utf8(&raw_stdout, self.max_output_bytes);
        let (stderr, err_trunc) = truncate_utf8(&raw_stderr, self.max_output_bytes);
        Ok(ExecOutcome {
            command: display,
            exit_code: status.code().unwrap_or(-1),
            stdout,
            stderr,
            dry_run: false,
            timed_out: false,
            truncated: out_trunc || err_trunc,
        })
    }

    fn build_command(&self, program: &str, args: &[String]) -> Command {
        match &self.transport {
            TransportConfig::SshLab {
                container,
                user,
                key_path,
                sshd_config,
            } => {
                let remote = build_remote_command(program, args);
                let proxy =
                    format!("docker exec -i {container} /usr/sbin/sshd -i -f {sshd_config}");
                let mut cmd = proc::isolated_command("ssh", SSH_LAB_ALLOWLIST);
                cmd.args([
                    "-i",
                    key_path,
                    "-o",
                    "StrictHostKeyChecking=no",
                    "-o",
                    &format!("UserKnownHostsFile={}", null_device()),
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "LogLevel=ERROR",
                    "-o",
                    &format!("ProxyCommand={proxy}"),
                    &format!("{user}@{container}"),
                    &remote,
                ]);
                cmd
            }
            TransportConfig::Ssh {
                host,
                port,
                user,
                key_path,
            } => {
                let remote = build_remote_command(program, args);
                let mut cmd = proc::isolated_command("ssh", SSH_ALLOWLIST);
                cmd.args([
                    "-i",
                    key_path,
                    "-p",
                    &port.to_string(),
                    "-o",
                    "StrictHostKeyChecking=accept-new",
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "LogLevel=ERROR",
                    &format!("{user}@{host}"),
                    &remote,
                ]);
                cmd
            }
            TransportConfig::DockerExec { container } => {
                let mut cmd = proc::isolated_command("docker", DOCKER_ALLOWLIST);
                cmd.arg("exec").arg(container).arg(program).args(args);
                cmd
            }
            // Guarded: `run()` refuses `Direct` before ever reaching `build_command`.
            TransportConfig::Direct => unreachable!("Direct transport has no remote shell"),
        }
    }
}

/// Build an SSH command that opens a raw direct-tcpip stream (`ssh -W dest_host:dest_port`)
/// from the scoped remote's network position. Used by `connect_bounded` (ADR-006).
///
/// # Errors
/// Returns `ExecError::UnsupportedTransport` for `DockerExec` (no such stream).
pub fn direct_tcpip_command(
    transport: &TransportConfig,
    dest_host: &str,
    dest_port: u16,
) -> Result<Command, ExecError> {
    let dest = format!("{dest_host}:{dest_port}");
    match transport {
        TransportConfig::SshLab {
            container,
            user,
            key_path,
            sshd_config,
        } => {
            let proxy = format!("docker exec -i {container} /usr/sbin/sshd -i -f {sshd_config}");
            let mut cmd = proc::isolated_command("ssh", SSH_LAB_ALLOWLIST);
            cmd.args([
                "-i",
                key_path,
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                &format!("UserKnownHostsFile={}", null_device()),
                "-o",
                "BatchMode=yes",
                "-o",
                "LogLevel=ERROR",
                "-o",
                &format!("ProxyCommand={proxy}"),
                "-W",
                &dest,
                &format!("{user}@{container}"),
            ]);
            Ok(cmd)
        }
        TransportConfig::Ssh {
            host,
            port,
            user,
            key_path,
        } => {
            let mut cmd = proc::isolated_command("ssh", SSH_ALLOWLIST);
            cmd.args([
                "-i",
                key_path,
                "-p",
                &port.to_string(),
                "-o",
                "StrictHostKeyChecking=accept-new",
                "-o",
                "BatchMode=yes",
                "-o",
                "LogLevel=ERROR",
                "-W",
                &dest,
                &format!("{user}@{host}"),
            ]);
            Ok(cmd)
        }
        TransportConfig::DockerExec { container } => Err(ExecError::UnsupportedTransport(format!(
            "docker exec into '{container}' has no direct-tcpip stream; connect_bounded requires an SSH or direct transport"
        ))),
        TransportConfig::Direct => Err(ExecError::UnsupportedTransport(
            "direct egress transport opens host-side TCP streams; connect_bounded handles it itself".to_string(),
        )),
    }
}

/// Safely quote a single token for POSIX `/bin/sh` so metacharacters stay literal.
#[must_use]
pub fn posix_shell_quote(token: &str) -> String {
    let mut quoted = String::with_capacity(token.len() + 2);
    quoted.push('\'');
    for ch in token.chars() {
        if ch == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(ch);
        }
    }
    quoted.push('\'');
    quoted
}

/// Join a program and its arguments as safely POSIX-quoted tokens for SSH execution.
#[must_use]
pub fn build_remote_command(program: &str, args: &[String]) -> String {
    let mut parts = Vec::with_capacity(args.len() + 1);
    parts.push(posix_shell_quote(program));
    for arg in args {
        parts.push(posix_shell_quote(arg));
    }
    parts.join(" ")
}

fn spawn_pipe_reader<R: Read + Send + 'static>(pipe: Option<R>) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut reader) = pipe {
            let _ = reader.read_to_end(&mut buf);
        }
        buf
    })
}

fn null_device() -> &'static str {
    if cfg!(windows) { "NUL" } else { "/dev/null" }
}

/// Lossy UTF-8 decode + deterministic byte-bounded truncation on a UTF-8 char boundary.
#[must_use]
pub fn truncate_utf8(bytes: &[u8], max_bytes: usize) -> (String, bool) {
    let text = String::from_utf8_lossy(bytes);
    if text.len() <= max_bytes {
        return (text.into_owned(), false);
    }
    let mut cut = max_bytes;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    let dropped = text.len().saturating_sub(cut);
    let mut out = text[..cut].to_string();
    let _ = write!(out, "\n... [truncated {dropped} bytes]");
    (out, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dry_run_never_spawns() {
        let ex = Executor::new("genesis-target", 1);
        let out = ex.run("uname", &["-a".to_string()], true).unwrap();
        assert!(out.dry_run);
        assert_eq!(out.exit_code, -1);
        assert_eq!(out.command, "uname -a");
        assert!(!out.truncated);
    }

    #[test]
    fn direct_transport_refuses_exec_deterministically() {
        let ex = Executor::from_transport(TransportConfig::Direct, 1, 4096);
        // Even in dry-run mode the transport itself is refused: the outside
        // position has no foothold, so exec must never be silently "dry".
        let err = ex.run("id", &[], true).unwrap_err();
        assert!(matches!(err, ExecError::UnsupportedTransport(_)));
        assert!(err.to_string().contains("no remote shell"));
        let err = ex.run("id", &[], false).unwrap_err();
        assert!(matches!(err, ExecError::UnsupportedTransport(_)));
    }

    #[test]
    fn posix_quoting_neutralizes_metacharacters() {
        let cmd = build_remote_command("grep", &["foo; rm -rf /".to_string(), "it's".to_string()]);
        assert_eq!(cmd, "'grep' 'foo; rm -rf /' 'it'\\''s'");
    }

    #[test]
    fn truncate_utf8_respects_char_boundaries() {
        let sample = "hello café world".as_bytes();
        let (out, truncated) = truncate_utf8(sample, 10);
        assert!(truncated);
        assert!(out.contains("[truncated"));
        assert!(out.starts_with("hello caf"));
    }

    #[test]
    fn ssh_allowlist_includes_agent_socket() {
        assert!(SSH_ALLOWLIST.contains(&"SSH_AUTH_SOCK"));
    }

    #[test]
    fn docker_allowlist_includes_daemon_selection() {
        assert!(DOCKER_ALLOWLIST.contains(&"DOCKER_HOST"));
        assert!(DOCKER_ALLOWLIST.contains(&"DOCKER_CONTEXT"));
    }

    #[test]
    fn ssh_lab_allowlist_includes_docker_selection_for_proxycommand() {
        // SshLab ProxyCommand (docker exec) inherits the ssh environment,
        // so the ssh client needs DOCKER_HOST/DOCKER_CONTEXT (owner amendment 3).
        assert!(SSH_LAB_ALLOWLIST.contains(&"DOCKER_HOST"));
        assert!(SSH_LAB_ALLOWLIST.contains(&"DOCKER_CONTEXT"));
        assert!(SSH_LAB_ALLOWLIST.contains(&"SSH_AUTH_SOCK"));
    }

    #[test]
    fn direct_ssh_allowlist_excludes_docker_selection() {
        // Owner amendment 3: direct SSH must not receive Docker-selection vars.
        assert!(!SSH_ALLOWLIST.contains(&"DOCKER_HOST"));
        assert!(!SSH_ALLOWLIST.contains(&"DOCKER_CONTEXT"));
    }

    #[test]
    fn msys_no_pathconv_only_in_ssh_lab_allowlist() {
        // Owner-approved 2026-12-18: MSYS_NO_PATHCONV only in SSH_LAB_ALLOWLIST.
        // The curl-chain assertion moved to llm.rs when CURL_ALLOWLIST became
        // private; this test no longer reaches across modules.
        assert!(SSH_LAB_ALLOWLIST.contains(&"MSYS_NO_PATHCONV"));
        assert!(!SSH_ALLOWLIST.contains(&"MSYS_NO_PATHCONV"));
        assert!(!DOCKER_ALLOWLIST.contains(&"MSYS_NO_PATHCONV"));
    }
}
