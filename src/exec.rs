//! Bounded transport-decoupled executor.
//!
//! Runs one non-destructive native command on the scoped target with:
//! - hard per-command timeout (kills child on expiration),
//! - safe POSIX single-quoting over SSH (preventing remote shell injection),
//! - bounded raw pipe retention (draining to EOF) so huge streams cannot
//!   exhaust memory while `CanonicalEffect` applies the single presentation cap.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crate::proc;
use crate::scope::{
    TransportConfig, Window, remaining_window, timeout_secs_ceil, validate_direct_ssh_fields,
};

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

#[derive(Clone, Copy)]
struct ExecDeadline {
    cutoff: Instant,
    budget: Duration,
}

impl ExecDeadline {
    fn accept<T>(self, result: Result<T, ExecError>, now: Instant) -> Result<T, ExecError> {
        if now >= self.cutoff {
            Err(ExecError::Timeout(timeout_secs_ceil(self.budget)))
        } else {
            result
        }
    }
}

/// Bounded executor bound to a single scope transport.
pub struct Executor {
    transport: TransportConfig,
    timeout: Duration,
    max_output_bytes: usize,
    window: Option<Window>,
}

impl Executor {
    /// Create an executor bound to `transport` with hard timeout and output cap.
    #[must_use]
    pub fn from_transport(
        transport: TransportConfig,
        timeout_secs: u64,
        max_output_bytes: usize,
        window: Option<Window>,
    ) -> Self {
        Self {
            transport,
            timeout: Duration::from_secs(timeout_secs),
            max_output_bytes,
            window,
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
            None,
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
        let deadline = if dry_run || self.window.is_none() {
            None
        } else {
            self.deadline_at(Instant::now(), SystemTime::now())?
        };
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
        let operation_cwd = self.preflight(deadline, Instant::now)?;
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

        self.run_child(&mut cmd, display, deadline)
    }

    fn preflight(
        &self,
        deadline: Option<ExecDeadline>,
        now: impl FnOnce() -> Instant,
    ) -> Result<Option<PathBuf>, ExecError> {
        let TransportConfig::Ssh {
            key_path,
            known_hosts_path,
            ..
        } = &self.transport
        else {
            return Ok(None);
        };
        let setup = preflight_direct_ssh(&self.transport, key_path, known_hosts_path);
        // Check before propagating either outcome of the filesystem lookup.
        if deadline.is_some_and(|d| now() >= d.cutoff) {
            return Err(ExecError::Timeout(0));
        }
        setup
    }

    fn deadline_at(
        &self,
        start: Instant,
        now: SystemTime,
    ) -> Result<Option<ExecDeadline>, ExecError> {
        let Some(remaining) = remaining_window(self.window, now) else {
            return Ok(None);
        };
        let budget = self.timeout.min(remaining);
        let cutoff = start
            .checked_add(budget)
            .filter(|t| *t > start)
            .ok_or(ExecError::Timeout(0))?;
        Ok(Some(ExecDeadline { cutoff, budget }))
    }

    fn run_child(
        &self,
        cmd: &mut Command,
        display: String,
        deadline: Option<ExecDeadline>,
    ) -> Result<ExecOutcome, ExecError> {
        if deadline.is_some_and(|d| Instant::now() >= d.cutoff) {
            return Err(ExecError::Timeout(0));
        }
        let mut child = cmd.spawn().map_err(|e| match deadline {
            Some(d) if Instant::now() >= d.cutoff => {
                ExecError::Timeout(timeout_secs_ceil(d.budget))
            }
            _ => ExecError::Io(e),
        })?;
        let raw_cap = raw_pipe_cap(self.max_output_bytes);
        let stdout_handle = spawn_pipe_reader(child.stdout.take(), raw_cap);
        let stderr_handle = spawn_pipe_reader(child.stderr.take(), raw_cap);

        let cutoff = deadline.map_or_else(|| Instant::now() + self.timeout, |d| d.cutoff);
        let status = loop {
            let polled = child.try_wait().map_err(ExecError::Io);
            let status = if let Some(d) = deadline {
                match d.accept(polled, Instant::now()) {
                    Ok(status) => status,
                    Err(error) => {
                        // Reap only the local client. SSH cannot guarantee remote cancellation.
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = stdout_handle.join();
                        let _ = stderr_handle.join();
                        return Err(error);
                    }
                }
            } else {
                polled?
            };
            if let Some(status) = status {
                break status;
            }
            let remaining = cutoff.saturating_duration_since(Instant::now());
            let poll = Duration::from_millis(25);
            if deadline.is_some() {
                thread::sleep(poll.min(remaining));
            } else if remaining.is_zero() {
                let _ = child.kill();
                let _ = child.wait();
                return Err(ExecError::Timeout(self.timeout.as_secs()));
            } else {
                thread::sleep(poll);
            }
        };

        let (raw_stdout, out_trunc) = stdout_handle.join().unwrap_or_default();
        let (raw_stderr, err_trunc) = stderr_handle.join().unwrap_or_default();
        let stdout = decode_raw_prefix(&raw_stdout, out_trunc);
        let stderr = decode_raw_prefix(&raw_stderr, err_trunc);
        let result = Ok(ExecOutcome {
            command: display,
            exit_code: status.code().unwrap_or(-1),
            stdout,
            stderr,
            dry_run: false,
            timed_out: false,
            truncated: out_trunc || err_trunc,
        });
        match deadline {
            Some(d) => d.accept(result, Instant::now()),
            None => result,
        }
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

fn raw_pipe_cap(max_output_bytes: usize) -> usize {
    max_output_bytes.saturating_mul(2).max(8192) + 1024
}

fn read_bounded_and_drain<R: Read>(mut reader: R, raw_cap: usize) -> (Vec<u8>, bool) {
    let mut buf = Vec::new();
    let mut truncated = false;
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Err(_) => {
                truncated = true;
                break;
            }
            Ok(n) => {
                let room = raw_cap.saturating_sub(buf.len());
                if room > 0 {
                    let take = n.min(room);
                    buf.extend_from_slice(&chunk[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
        }
    }
    (buf, truncated)
}

fn spawn_pipe_reader<R: Read + Send + 'static>(
    pipe: Option<R>,
    raw_cap: usize,
) -> thread::JoinHandle<(Vec<u8>, bool)> {
    thread::spawn(move || match pipe {
        Some(reader) => read_bounded_and_drain(reader, raw_cap),
        None => (Vec::new(), false),
    })
}

fn null_device() -> &'static str {
    if cfg!(windows) { "NUL" } else { "/dev/null" }
}

/// Drop an incomplete trailing UTF-8 sequence caused by raw byte capping
/// without masking genuinely invalid bytes earlier in the stream.
fn trim_incomplete_utf8_tail(bytes: &[u8]) -> &[u8] {
    let start = bytes.len().saturating_sub(3);
    for i in (start..bytes.len()).rev() {
        if let Err(err) = std::str::from_utf8(&bytes[i..])
            && err.valid_up_to() == 0
            && err.error_len().is_none()
        {
            return &bytes[..i];
        }
    }
    bytes
}

fn decode_raw_prefix(bytes: &[u8], raw_truncated: bool) -> String {
    let slice = if raw_truncated {
        trim_incomplete_utf8_tail(bytes)
    } else {
        bytes
    };
    String::from_utf8_lossy(slice).into_owned()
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
        let exec = Executor::from_transport(transport.clone(), 1, 4096, None);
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
            let exec = Executor::from_transport(transport.clone(), 1, 4096, None);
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
        let exec =
            Executor::from_transport(direct_ssh_fixture("keys/operator-key", &pin), 1, 4096, None);
        let outcome = exec.run("id", &[], true).unwrap();
        assert!(outcome.dry_run);
        assert_eq!(outcome.exit_code, -1);
        assert!(outcome.stdout.is_empty() && outcome.stderr.is_empty());
        std::fs::remove_file(empty).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    use super::*;

    fn delayed_child(marker: &Path) -> Command {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "--exact",
            "exec::tests::exec_window_budget_recomputed_per_run_and_late_result_rejected",
            "--nocapture",
        ])
        .env("GENESIS_F1B_EXEC_PROBE", marker)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        cmd
    }

    fn check_preflight_cutoff(deadline: ExecDeadline) {
        let dir = ssh_pin_test_directory("window-setup");
        let pin = dir.join("pin");
        let path = pin
            .to_str()
            .unwrap()
            .replace(std::path::MAIN_SEPARATOR, "/");
        let window = Some(Window {
            start_unix: 1,
            end_unix: 10,
        });
        let exec = Executor::from_transport(
            direct_ssh_fixture("keys/operator-key", &path),
            3,
            4096,
            window,
        );
        let before = deadline
            .cutoff
            .checked_sub(Duration::from_nanos(1))
            .unwrap();
        let original = |err| {
            matches!(err, ExecError::UnsupportedTransport(reason)
            if reason == "ssh known_hosts_path must be an existing nonempty file")
        };
        assert!(original(
            exec.preflight(Some(deadline), || before).unwrap_err()
        ));
        assert!(original(exec.run("id", &[], true).unwrap_err()));
        assert!(original(
            exec.preflight(None, || panic!("windowless clock"))
                .unwrap_err()
        ));
        for valid in [false, true] {
            if valid {
                std::fs::write(&pin, b"fixture").unwrap();
                exec.preflight(Some(deadline), || before).unwrap();
            }
            for at in [deadline.cutoff, deadline.cutoff + Duration::from_millis(1)] {
                let result = exec
                    .preflight(Some(deadline), || at)
                    .map(|_| panic!("expired setup reached command construction"));
                assert!(matches!(result, Err(ExecError::Timeout(0))));
            }
        }
        std::fs::remove_file(pin).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn exec_window_budget_recomputed_per_run_and_late_result_rejected() {
        const PROBE: &str = "GENESIS_F1B_EXEC_PROBE";
        if let Some(path) = std::env::var_os(PROBE) {
            std::fs::write(path, "started").unwrap();
            println!("unaccepted output");
            thread::sleep(Duration::from_secs(5));
            return;
        }
        let marker = std::env::temp_dir().join(format!("f1b-exec-{}", std::process::id()));
        let probe = || delayed_child(&marker);
        let mut exec = Executor::new("unused", 3);
        exec.window = Some(Window {
            start_unix: 1,
            end_unix: 10,
        });
        let end = std::time::UNIX_EPOCH + Duration::from_secs(11);
        let start = Instant::now();
        let early = exec
            .deadline_at(start, end - Duration::from_secs(8))
            .unwrap()
            .unwrap();
        assert_eq!(early.budget, Duration::from_secs(3));
        let short = Duration::from_micros(350_123);
        let late = exec.deadline_at(start, end - short).unwrap().unwrap();
        check_preflight_cutoff(late);
        assert_eq!(late.cutoff, start + short);
        let before = late.cutoff.checked_sub(Duration::from_nanos(1)).unwrap();
        assert_eq!(late.accept(Ok("output"), before).unwrap(), "output");
        assert!(matches!(
            late.accept::<()>(Err(std::io::Error::other("early").into()), before),
            Err(ExecError::Io(_))
        ));
        for at in [late.cutoff, late.cutoff + short] {
            assert!(matches!(
                late.accept(Ok(Some(0)), at),
                Err(ExecError::Timeout(1))
            ));
            assert!(matches!(
                late.accept(Ok("output"), at),
                Err(ExecError::Timeout(1))
            ));
            assert!(matches!(
                late.accept::<()>(Err(std::io::Error::other("late").into()), at),
                Err(ExecError::Timeout(1))
            ));
        }
        assert!(matches!(
            exec.run("id", &[], false),
            Err(ExecError::Timeout(0))
        ));
        assert!(matches!(
            exec.run_child(
                &mut probe(),
                String::new(),
                Some(ExecDeadline {
                    cutoff: start,
                    budget: short
                })
            ),
            Err(ExecError::Timeout(0))
        ));
        assert!(!marker.exists());
        let started = Instant::now();
        let deadline = exec.deadline_at(started, end - short).unwrap();
        assert!(matches!(
            exec.run_child(&mut probe(), String::new(), deadline),
            Err(ExecError::Timeout(1))
        ));
        assert!((short..Duration::from_secs(3)).contains(&started.elapsed()));
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), "started");
        std::fs::remove_file(&marker).unwrap();

        let mut legacy = Executor::new("unused", 3);
        let mut success = Command::new(std::env::current_exe().unwrap());
        success.arg("--list").stdout(Stdio::piped());
        assert_eq!(
            legacy
                .run_child(&mut success, String::new(), None)
                .unwrap()
                .exit_code,
            0
        );
        assert!(matches!(
            legacy.run_child(&mut Command::new(&marker), String::new(), None),
            Err(ExecError::Io(_))
        ));
        legacy.timeout = short;
        let started = Instant::now();
        assert!(matches!(
            legacy.run_child(&mut probe(), String::new(), None),
            Err(ExecError::Timeout(0))
        ));
        assert!(started.elapsed() >= short);
        std::fs::remove_file(marker).unwrap();
    }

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
        let ex = Executor::from_transport(TransportConfig::Direct, 1, 4096, None);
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
    fn contract_ab_bounded_pipe_reader_drains_and_respects_utf8_boundaries() {
        struct CountingReader {
            remaining: usize,
            total_read: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        }
        impl Read for CountingReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.remaining == 0 {
                    return Ok(0);
                }
                let n = buf.len().min(self.remaining);
                buf[..n].fill(b'A');
                self.remaining -= n;
                self.total_read
                    .fetch_add(n, std::sync::atomic::Ordering::SeqCst);
                Ok(n)
            }
        }

        // Raw ceiling matches the connect wire-ceiling idiom.
        assert_eq!(raw_pipe_cap(256), 9216);
        assert_eq!(raw_pipe_cap(4096), 9216);
        assert_eq!(raw_pipe_cap(8192), 17_408);

        // Reader above raw ceiling drains every byte to EOF while retaining only the prefix.
        let total = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let reader = CountingReader {
            remaining: 50_000,
            total_read: std::sync::Arc::clone(&total),
        };
        let (retained, truncated) = read_bounded_and_drain(reader, 9216);
        assert!(truncated);
        assert_eq!(retained.len(), 9216);
        assert_eq!(total.load(std::sync::atomic::Ordering::SeqCst), 50_000);
        let decoded = decode_raw_prefix(&retained, truncated);
        assert_eq!(decoded.len(), 9216);
        assert!(!decoded.contains("[truncated"));

        // Cutting mid-UTF-8 multi-byte character trims the incomplete tail cleanly without U+FFFD.
        let sample = "hello café world".as_bytes(); // 'é' is bytes 9..11 (0xC3, 0xA9)
        let (retained, truncated) = read_bounded_and_drain(sample, 10);
        assert!(truncated);
        assert_eq!(retained.len(), 10);
        let decoded = decode_raw_prefix(&retained, truncated);
        assert_eq!(decoded, "hello caf");
        assert!(!decoded.contains('\u{FFFD}'));
        assert!(!decoded.contains("[truncated"));

        // Cutting at an exact UTF-8 char boundary preserves the full codepoint.
        let (retained, truncated) = read_bounded_and_drain(sample, 11);
        assert!(truncated);
        assert_eq!(decode_raw_prefix(&retained, truncated), "hello café");

        // Below raw ceiling: no truncation and full bytes preserved.
        let (retained, truncated) = read_bounded_and_drain(sample, 64);
        assert!(!truncated);
        assert_eq!(decode_raw_prefix(&retained, truncated), "hello café world");
    }

    #[test]
    fn contract_ab_fix_b10_pipe_read_errors_mark_truncated() {
        struct ScriptedReader {
            steps: std::collections::VecDeque<std::io::Result<Vec<u8>>>,
        }
        impl Read for ScriptedReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                match self.steps.pop_front() {
                    None => Ok(0),
                    Some(Err(e)) => Err(e),
                    Some(Ok(bytes)) => {
                        let n = bytes.len().min(buf.len());
                        buf[..n].copy_from_slice(&bytes[..n]);
                        Ok(n)
                    }
                }
            }
        }

        // Positive: Ok(0) clean EOF after complete valid JSON -> truncated=false.
        let clean = ScriptedReader {
            steps: std::collections::VecDeque::from([Ok(b"{\"count\":0}".to_vec())]),
        };
        let (buf, trunc) = read_bounded_and_drain(clean, 256);
        assert!(!trunc);
        assert_eq!(buf, b"{\"count\":0}");

        // Negative 1: Err before any bytes -> truncated=true, no panic/hang.
        let err_before = ScriptedReader {
            steps: std::collections::VecDeque::from([Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "broken before bytes",
            ))]),
        };
        let (buf, trunc) = read_bounded_and_drain(err_before, 256);
        assert!(trunc, "read error before bytes must set truncated=true");
        assert_eq!(buf, Vec::<u8>::new());

        // Negative 2: Err after valid partial JSON -> truncated=true (never silent clean EOF).
        let err_after_json = ScriptedReader {
            steps: std::collections::VecDeque::from([
                Ok(b"{\"count\":0}".to_vec()),
                Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "read error after partial json",
                )),
            ]),
        };
        let (buf, trunc) = read_bounded_and_drain(err_after_json, 256);
        assert!(
            trunc,
            "read error after partial JSON must set truncated=true"
        );
        assert_eq!(buf, b"{\"count\":0}");

        // Negative 3: Err after reaching raw cap -> truncated=true, prefix retained.
        let err_after_cap = ScriptedReader {
            steps: std::collections::VecDeque::from([
                Ok(vec![b'x'; 32]),
                Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "err after cap",
                )),
            ]),
        };
        let (buf, trunc) = read_bounded_and_drain(err_after_cap, 16);
        assert!(trunc);
        assert_eq!(buf.len(), 16);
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
