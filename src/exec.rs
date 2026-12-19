//! Bounded transport-decoupled executor.
//!
//! Runs one non-destructive native command on the scoped target with:
//! - hard per-command timeout (kills child on expiration),
//! - safe POSIX single-quoting over SSH (preventing remote shell injection),
//! - deterministic stdout/stderr truncation so large outputs never flood LLM context.

use std::fmt::Write as _;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::proc;
use crate::scope::{TransportConfig, validate_direct_ssh_fields};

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
    /// Returns `Io` on spawn/read failure, `Timeout` for a slow child,
    /// or `UnsupportedTransport` when exec is unavailable or the SSH fields or pin file are invalid.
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
        let operation_cwd = if let TransportConfig::Ssh {
            key_path,
            known_hosts_path,
            ..
        } = &self.transport
        {
            preflight_direct_ssh(&self.transport, key_path, known_hosts_path)?
        } else {
            None
        };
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

        let mut cmd = self.build_command(program, args, operation_cwd.as_deref());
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

    fn build_command(
        &self,
        program: &str,
        args: &[String],
        operation_cwd: Option<&Path>,
    ) -> Command {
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
                known_hosts_path,
            } => {
                let remote = build_remote_command(program, args);
                let mut cmd = proc::isolated_command("ssh", SSH_ALLOWLIST);
                cmd.args(["-i", key_path, "-p", &port.to_string()]);
                add_ssh_pin_options(&mut cmd, known_hosts_path);
                cmd.args([
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "LogLevel=ERROR",
                    "-l",
                    user,
                    "--",
                    host,
                    &remote,
                ]);
                if let Some(cwd) = operation_cwd {
                    cmd.current_dir(cwd);
                }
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
/// Do not replace the command's working directory. For relative Windows SSH
/// paths it is the resolution root selected during preflight.
///
/// # Errors
/// Returns `ExecError::UnsupportedTransport` for transports without a tunnel
/// or direct SSH with invalid fields or an unusable pin file, or `ExecError::Io`
/// if the required working directory cannot be read.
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
            known_hosts_path,
        } => {
            let operation_cwd = preflight_direct_ssh(transport, key_path, known_hosts_path)?;
            let mut cmd = proc::isolated_command("ssh", SSH_ALLOWLIST);
            cmd.args([
                "-i",
                key_path,
                "-p",
                &port.to_string(),
            ]);
            add_ssh_pin_options(&mut cmd, known_hosts_path);
            cmd.args([
                "-o",
                "BatchMode=yes",
                "-o",
                "LogLevel=ERROR",
                "-W",
                &dest,
                "-l",
                user,
                "--",
                host,
            ]);
            if let Some(cwd) = operation_cwd {
                cmd.current_dir(cwd);
            }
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

fn preflight_direct_ssh(
    transport: &TransportConfig,
    key_path: &str,
    known_hosts_path: &str,
) -> Result<Option<PathBuf>, ExecError> {
    validate_direct_ssh_fields(transport)
        .map_err(|error| ExecError::UnsupportedTransport(error.to_string()))?;
    let needs_cwd_pin = cfg!(windows)
        && (!windows_drive_absolute(key_path) || !windows_drive_absolute(known_hosts_path));
    let operation_cwd = needs_cwd_pin.then(std::env::current_dir).transpose()?;
    let pin = Path::new(known_hosts_path);
    match &operation_cwd {
        Some(cwd) if !windows_drive_absolute(known_hosts_path) => {
            check_ssh_pin_file(&cwd.join(pin))?;
        }
        _ => check_ssh_pin_file(pin)?,
    }
    Ok(operation_cwd)
}

// Classify only fields that have passed the Windows lexical grammar.
fn windows_drive_absolute(path: &str) -> bool {
    matches!(path.as_bytes(), [drive, b':', b'/', ..] if drive.is_ascii_alphabetic())
}

fn check_ssh_pin_file(path: &Path) -> Result<(), ExecError> {
    if !std::fs::metadata(path).is_ok_and(|file| file.is_file() && file.len() > 0) {
        return Err(ExecError::UnsupportedTransport(
            "ssh known_hosts_path must be an existing nonempty file".into(),
        ));
    }
    Ok(())
}

fn add_ssh_pin_options(command: &mut Command, path: &str) {
    command.args([
        "-F",
        "none",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        &format!("UserKnownHostsFile={path}"),
        "-o",
        "GlobalKnownHostsFile=none",
        "-o",
        "VerifyHostKeyDNS=no",
        "-o",
        "UpdateHostKeys=no",
    ]);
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

    fn direct_ssh_fixture(key: &str, pin: &str) -> TransportConfig {
        TransportConfig::Ssh {
            host: "127.0.0.1".into(),
            port: 2222,
            user: "operator".into(),
            key_path: key.into(),
            known_hosts_path: pin.into(),
        }
    }

    fn ssh_pin_test_directory(tag: &str) -> PathBuf {
        let name = format!("genesis-{tag}-{}", std::process::id());
        let first_root = std::env::temp_dir();
        let artifact_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let has_valid_pin_path = |root: &Path| {
            let pin = root.join(&name).join("known-hosts");
            pin.is_absolute()
                && pin.to_str().is_some_and(|path| {
                    let pin_arg = path.replace(std::path::MAIN_SEPARATOR, "/");
                    validate_direct_ssh_fields(&direct_ssh_fixture(&pin_arg, &pin_arg)).is_ok()
                })
        };
        let dir = [&first_root, &artifact_dir]
            .into_iter()
            .filter(|parent| has_valid_pin_path(parent))
            .find_map(|parent| {
                let dir = parent.join(&name);
                std::fs::create_dir_all(parent).ok()?;
                std::fs::create_dir(&dir).ok()?;
                Some(dir)
            })
            .expect(
                "FIXTURE_UNREACHABLE: no writable fixture directory with a valid absolute SSH path",
            );
        if first_root.to_string_lossy().contains(char::is_whitespace) {
            assert!(
                dir.parent() == Some(artifact_dir.as_path()),
                "FIXTURE_UNREACHABLE: exec missed the artifact fallback"
            );
            eprintln!("F1A_SPACED_ROOT exec=fallback");
        } else if has_valid_pin_path(&first_root) {
            assert!(
                dir.parent() == Some(first_root.as_path()),
                "FIXTURE_UNREACHABLE: exec missed the valid first root"
            );
        }
        dir
    }

    #[test]
    fn ssh_builders_emit_identical_pinned_host_key_options() {
        let dir = ssh_pin_test_directory("pin-options");
        let pin = dir.join("known-hosts");
        std::fs::write(&pin, b"fixture").unwrap();
        let pin_arg = pin
            .to_str()
            .unwrap()
            .replace(std::path::MAIN_SEPARATOR, "/");
        let absolute_key = pin.with_file_name("operator-key");
        let key_arg = absolute_key
            .to_str()
            .unwrap()
            .replace(std::path::MAIN_SEPARATOR, "/");
        assert_direct_ssh_builder_args(&key_arg, &pin_arg, None);
        #[cfg(windows)]
        assert_direct_ssh_builder_args(
            "keys/operator-key",
            &pin_arg,
            Some(&std::env::current_dir().unwrap()),
        );
        std::fs::remove_file(pin).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    fn assert_direct_ssh_builder_args(key: &str, pin: &str, cwd: Option<&Path>) {
        let transport = direct_ssh_fixture(key, pin);
        let exec = Executor::from_transport(transport.clone(), 1, 4096);
        let remote = exec.build_command("id", &["-u".into()], cwd);
        let tunnel = direct_tcpip_command(&transport, "127.0.0.1", 22).unwrap();
        let pin_value = format!("UserKnownHostsFile={pin}");
        let expected = [
            "-i",
            key,
            "-p",
            "2222",
            "-F",
            "none",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            &pin_value,
            "-o",
            "GlobalKnownHostsFile=none",
            "-o",
            "VerifyHostKeyDNS=no",
            "-o",
            "UpdateHostKeys=no",
            "-o",
            "BatchMode=yes",
            "-o",
            "LogLevel=ERROR",
        ];
        for (command, suffix) in [
            (
                remote,
                &["-l", "operator", "--", "127.0.0.1", "'id' '-u'"][..],
            ),
            (
                tunnel,
                &["-W", "127.0.0.1:22", "-l", "operator", "--", "127.0.0.1"][..],
            ),
        ] {
            let args: Vec<_> = command.get_args().collect();
            assert_eq!(args[..expected.len()], expected);
            assert_eq!(&args[expected.len()..], suffix);
            assert_eq!(command.get_current_dir(), cwd);
        }
    }

    #[test]
    fn ssh_known_hosts_preflight_refuses_missing_and_empty_before_spawn() {
        let dir = ssh_pin_test_directory("pin-preflight");
        let missing = dir.join("missing");
        let empty = dir.join("empty");
        std::fs::write(&empty, b"").unwrap();
        for pin in [&missing, &empty] {
            let transport = direct_ssh_fixture(
                "keys/operator-key",
                &pin.to_str()
                    .unwrap()
                    .replace(std::path::MAIN_SEPARATOR, "/"),
            );
            let exec = Executor::from_transport(transport.clone(), 1, 4096);
            for dry_run in [false, true] {
                let error = exec.run("id", &[], dry_run).unwrap_err();
                assert!(matches!(error, ExecError::UnsupportedTransport(ref reason)
                    if reason == "ssh known_hosts_path must be an existing nonempty file"));
            }
            let error = direct_tcpip_command(&transport, "127.0.0.1", 22).unwrap_err();
            assert!(matches!(error, ExecError::UnsupportedTransport(ref reason)
                if reason == "ssh known_hosts_path must be an existing nonempty file"));
        }
        std::fs::write(&empty, b"fixture").unwrap();
        let pin = empty
            .to_str()
            .unwrap()
            .replace(std::path::MAIN_SEPARATOR, "/");
        let exec = Executor::from_transport(direct_ssh_fixture("keys/operator-key", &pin), 1, 4096);
        let outcome = exec.run("id", &[], true).unwrap();
        assert!(outcome.dry_run);
        assert_eq!(outcome.exit_code, -1);
        assert!(outcome.stdout.is_empty() && outcome.stderr.is_empty());
        std::fs::remove_file(empty).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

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
