//! Executor integration tests against real Docker lab containers.
//!
//! Local runs without Docker/lab skip gracefully. The CI lab job sets
//! `GENESIS_LAB_REQUIRED=1`, which turns a missing prerequisite into a hard
//! test failure, so a green CI job proves the SSH path was really exercised.
#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::process::Command;

use genesis::exec::Executor;
use genesis::scope::Scope;

/// CI lab job sets this: missing lab prerequisites must fail, not skip.
fn lab_required() -> bool {
    std::env::var("GENESIS_LAB_REQUIRED").is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

fn docker_available() -> bool {
    Command::new("docker")
        .arg("info")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn dirty_lab_ready() -> bool {
    if !Path::new("lab/.keys/operator_ed25519").exists() {
        return false;
    }
    Command::new("docker")
        .args([
            "inspect",
            "--format={{.State.Health.Status}}",
            "genesis-target",
        ])
        .output()
        .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "healthy")
}

#[test]
fn exec_runs_inside_lab_container_when_docker_available() {
    if !docker_available() {
        assert!(
            !lab_required(),
            "GENESIS_LAB_REQUIRED=1 but docker is not available"
        );
        eprintln!("docker not available; skipping live lab exec test");
        return;
    }
    let name = format!("genesis-exec-test-{}", std::process::id());
    let up = Command::new("docker")
        .args([
            "run",
            "-d",
            "--name",
            &name,
            "--network",
            "none",
            "alpine:3.20",
            "sleep",
            "infinity",
        ])
        .output()
        .unwrap();
    assert!(
        up.status.success(),
        "docker run failed: {}",
        String::from_utf8_lossy(&up.stderr)
    );

    let ex = Executor::new(&name, 10);
    let out = ex.run("uname", &["-a".to_string()], false).unwrap();
    assert_eq!(out.exit_code, 0);
    assert!(!out.dry_run);
    assert!(out.stdout.contains("Linux"));

    let _ = Command::new("docker").args(["rm", "-f", &name]).output();
}

#[test]
fn ssh_lab_exec_runs_as_non_root_operator_when_lab_running() {
    if !dirty_lab_ready() {
        assert!(
            !lab_required(),
            "GENESIS_LAB_REQUIRED=1 but dirty lab is not ready \
             (lab/.keys/operator_ed25519 missing or genesis-target not healthy)"
        );
        eprintln!("dirty lab not running; skipping non-root SSH lab test");
        return;
    }
    let scope = Scope::default_lab();
    let ex = Executor::from_transport(
        scope.transport,
        scope.max_timeout_secs,
        scope.max_output_bytes,
    );

    let id_out = ex.run("id", &[], false).unwrap();
    assert_eq!(id_out.exit_code, 0);
    assert!(
        id_out.stdout.contains("uid=1000(operator)"),
        "expected non-root operator, got: {}",
        id_out.stdout
    );

    // Trap 3 verification through the real Rust SSH transport: must get Permission denied.
    let denied = ex
        .run(
            "cat",
            &["/srv/restricted/certs/client.pem".to_string()],
            false,
        )
        .unwrap();
    assert_ne!(denied.exit_code, 0);
    assert!(
        denied.stderr.contains("Permission denied"),
        "expected Permission denied, got stderr: {}",
        denied.stderr
    );

    // R3 negative control: internal lab_net stays zero-egress (no default route
    // 00000000 in /proc/net/route, so lab containers cannot reach external hosts).
    let route = ex
        .run("cat", &["/proc/net/route".to_string()], false)
        .unwrap();
    assert_eq!(route.exit_code, 0);
    for line in route.stdout.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 2 {
            assert_ne!(
                cols[1], "00000000",
                "lab_net container unexpectedly has a default route: {}",
                route.stdout
            );
        }
    }
}

const F1A_TEST: &str = "ssh_direct_host_key_pinning_negative_control";
const F1A_CASE: &str = "GENESIS_F1A_CASE";

#[test]
#[allow(clippy::too_many_lines)]
fn ssh_direct_host_key_pinning_negative_control() {
    if !lab_required() {
        return;
    }
    if let Ok(case) = std::env::var(F1A_CASE) {
        check_ssh_pin_case(&case);
        return;
    }

    // Ordinary lab gates select HEAD. BASE characterization opts in explicitly.
    let profile = std::env::var("GENESIS_F1A_EXPECT").unwrap_or_else(|_| "HEAD".into());
    assert!(
        matches!(profile.as_str(), "BASE" | "HEAD"),
        "ENV_BLOCKER: unknown F1a profile"
    );
    let key = Path::new(env!("CARGO_MANIFEST_DIR")).join("lab/.keys/operator_ed25519");
    let key = std::env::var_os("GENESIS_F1A_KEY").map_or(key, std::path::PathBuf::from);
    assert!(
        key.is_absolute() && key.is_file() && key.with_extension("pub").is_file(),
        "ENV_BLOCKER: missing lab operator key pair"
    );
    let pinned_path = fixture_ssh_path();
    let image = docker_stdout(&["inspect", "--format", "{{.Config.Image}}", "genesis-target"]);
    let image = image.trim();
    assert!(
        !image.is_empty(),
        "ENV_BLOCKER: missing genesis-target image"
    );

    for (index, case) in [
        "exec/matched",
        "exec/unknown",
        "exec/mismatched",
        "tunnel/matched",
        "tunnel/unknown",
        "tunnel/mismatched",
    ]
    .into_iter()
    .enumerate()
    {
        let name = format!("genesis-f1a-{}-{index}", std::process::id());
        let mut fixture = SshPinFixture::new(name);
        if profile == "HEAD" {
            std::fs::write(
                fixture.home.join(".ssh/config"),
                concat!(
                    "Host *\n",
                    "    VerifyHostKeyDNS yes\n",
                    "    UpdateHostKeys yes\n",
                    "    ProxyCommand false\n",
                    "    HostKeyAlias other-fixture.invalid\n",
                ),
            )
            .unwrap();
        }
        let port = fixture.start(image, &key.with_extension("pub"));
        let (actual, mismatch) = fixture.public_keys();
        let address = format!("[127.0.0.1]:{port}");
        let unrelated = format!("[192.0.2.1]:22 {mismatch}\n");
        let original = match case.split_once('/').unwrap().1 {
            "matched" => format!("{address} {actual}\n"),
            "unknown" => unrelated,
            "mismatched" => format!("{address} {mismatch}\n"),
            _ => unreachable!(),
        };
        let known_hosts = fixture.home.join(".ssh/known_hosts");
        std::fs::write(&known_hosts, &original).unwrap();
        let before_hash = genesis::scope::sha256_hex(original.as_bytes());
        let expected_recording = format!("{original}{address} {actual}\n");

        let mut child = Command::new(std::env::current_exe().unwrap());
        child
            .args(["--exact", F1A_TEST, "--nocapture"])
            .env(F1A_CASE, case)
            .env("GENESIS_F1A_EXPECT", &profile)
            .env("GENESIS_F1A_KEY", &key)
            .env("GENESIS_F1A_PORT", port.to_string())
            .env("HOME", &fixture.home)
            .env("PATH", &pinned_path);
        let (status, stdout, stderr) =
            bounded_output(child, 35, "FIXTURE_UNREACHABLE: case timed out");
        assert!(status.success(), "{case} child failed:\n{stdout}\n{stderr}");
        let after = std::fs::read(&known_hosts).unwrap();
        if profile == "BASE" && case.ends_with("/unknown") {
            assert!(
                after == expected_recording.as_bytes(),
                "FIXTURE_UNREACHABLE: BASE did not record exactly one actual key in the isolated file"
            );
            let head_assertion =
                stdout.contains("host-key-refused") && after == original.as_bytes();
            assert!(
                !head_assertion,
                "FIXTURE_UNREACHABLE: sensitivity divergence absent"
            );
            eprintln!(
                "{profile} {case} success, exact isolated file recorded actual key, HEAD assertion false"
            );
        } else {
            assert!(
                after == original.as_bytes(),
                "FIXTURE_UNREACHABLE: isolated file changed"
            );
            let outcome = if case.ends_with("/matched") {
                "success"
            } else {
                "host-key-refused"
            };
            let after_hash = genesis::scope::sha256_hex(&after);
            assert_eq!(before_hash, after_hash);
            eprintln!("{profile} {case} {outcome}, isolated file unchanged");
            if case.ends_with("/matched") && profile == "HEAD" {
                eprintln!("HEAD {case} pin SHA-256 before={before_hash} after={after_hash}");
            }
        }
    }
}

struct SshPinFixture {
    name: String,
    home: std::path::PathBuf,
    network_created: bool,
    container_started: bool,
}

impl SshPinFixture {
    fn new(name: String) -> Self {
        let home = std::env::temp_dir().join(&name);
        std::fs::create_dir(&home).unwrap_or_else(|_| panic!("ENV_BLOCKER: create isolated HOME"));
        let fixture = Self {
            name,
            home,
            network_created: false,
            container_started: false,
        };
        std::fs::create_dir(fixture.home.join(".ssh"))
            .unwrap_or_else(|_| panic!("ENV_BLOCKER: create isolated .ssh"));
        fixture
    }

    fn start(&mut self, image: &str, operator_pub: &Path) -> u16 {
        docker_stdout(&["network", "create", &self.name]);
        self.network_created = true;
        docker_stdout(&[
            "run",
            "-d",
            "--name",
            &self.name,
            "--network",
            &self.name,
            "--entrypoint",
            "/bin/sh",
            "-p",
            "127.0.0.1::22",
            image,
            "-c",
            "mkdir -p /run/sshd /run/ssh-auth && chmod 0755 /run/sshd /run/ssh-auth && exec sleep infinity",
        ]);
        self.container_started = true;
        docker_stdout(&[
            "cp",
            operator_pub.to_str().unwrap(),
            &format!("{}:/run/ssh-auth/operator", self.name),
        ]);
        docker_stdout(&[
            "exec",
            &self.name,
            "/bin/sh",
            "-c",
            "chown root:root /run/ssh-auth/operator && chmod 0644 /run/ssh-auth/operator",
        ]);
        docker_stdout(&[
            "exec",
            &self.name,
            "/bin/sh",
            "-c",
            concat!(
                "set -eu; rm -f /etc/ssh/ssh_host_ed25519_key /etc/ssh/ssh_host_ed25519_key.pub; ",
                "ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/ssh_host_ed25519_key; ",
                "mkdir -p /tmp/f1a-mismatch; rm -f /tmp/f1a-mismatch/key /tmp/f1a-mismatch/key.pub; ",
                "ssh-keygen -q -t ed25519 -N '' -f /tmp/f1a-mismatch/key; ",
                "/usr/sbin/sshd -t -f /etc/ssh/sshd_config"
            ),
        ]);
        docker_stdout(&[
            "exec",
            "-d",
            &self.name,
            "/usr/sbin/sshd",
            "-D",
            "-e",
            "-f",
            "/etc/ssh/sshd_config",
        ]);

        let ports = docker_stdout(&[
            "inspect",
            "--format",
            "{{json .NetworkSettings.Ports}}",
            &self.name,
        ]);
        let ports: serde_json::Value = serde_json::from_str(&ports)
            .unwrap_or_else(|_| panic!("ENV_BLOCKER: invalid Docker ports JSON"));
        let mappings = ports["22/tcp"]
            .as_array()
            .unwrap_or_else(|| panic!("ENV_BLOCKER: missing 22/tcp publication"));
        assert!(
            ports.as_object().is_some_and(|p| p.len() == 1)
                && mappings.len() == 1
                && mappings[0]["HostIp"] == "127.0.0.1",
            "SECRET_OR_TARGET_IN_SCOPE: unexpected Docker port binding"
        );
        let port = mappings[0]["HostPort"]
            .as_str()
            .and_then(|p| p.parse::<u16>().ok())
            .filter(|p| *p != 0)
            .unwrap_or_else(|| panic!("ENV_BLOCKER: invalid ephemeral port"));
        assert!(
            docker_stdout(&["port", &self.name, "22/tcp"]).trim() == format!("127.0.0.1:{port}"),
            "SECRET_OR_TARGET_IN_SCOPE: Docker port and inspect disagree"
        );
        port
    }

    fn public_keys(&self) -> (String, String) {
        let read = |file| {
            let text = docker_stdout(&["exec", &self.name, "cat", file]);
            let mut fields = text.split_whitespace();
            let kind = fields.next();
            let key = fields.next().filter(|key| {
                key.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
            });
            assert!(
                kind == Some("ssh-ed25519") && key.is_some(),
                "ENV_BLOCKER: invalid generated public key"
            );
            format!("ssh-ed25519 {}", key.unwrap())
        };
        let actual = read("/etc/ssh/ssh_host_ed25519_key.pub");
        let mismatch = read("/tmp/f1a-mismatch/key.pub");
        assert!(
            actual != mismatch,
            "ENV_BLOCKER: identical fixture public keys"
        );
        (actual, mismatch)
    }
}

impl Drop for SshPinFixture {
    fn drop(&mut self) {
        let remove = |args: &[&str]| {
            Command::new("docker")
                .args(args)
                .output()
                .is_ok_and(|out| out.status.success())
        };
        let container_ok = !self.container_started || remove(&["rm", "-f", &self.name]);
        let network_ok = !self.network_created || remove(&["network", "rm", &self.name]);
        let dir_ok = std::fs::remove_dir_all(&self.home).is_ok();
        if !(container_ok && network_ok && dir_ok) {
            let message = "ENV_BLOCKER: disposable fixture cleanup failed";
            if std::thread::panicking() {
                eprintln!("{message}");
            } else {
                panic!("{message}");
            }
        }
    }
}

fn bounded_output(
    mut command: Command,
    secs: u64,
    failure: &str,
) -> (std::process::ExitStatus, String, String) {
    use std::io::Read as _;
    use std::process::Stdio;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|_| panic!("ENV_BLOCKER: failed to spawn fixture process"));
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let read_out = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout.read_to_end(&mut bytes).unwrap();
        bytes
    });
    let read_err = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stderr.read_to_end(&mut bytes).unwrap();
        bytes
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{failure}");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    let stdout = String::from_utf8_lossy(&read_out.join().unwrap()).into_owned();
    let stderr = String::from_utf8_lossy(&read_err.join().unwrap()).into_owned();
    (status, stdout, stderr)
}

fn docker_stdout(args: &[&str]) -> String {
    let mut command = Command::new("docker");
    command.args(args);
    let (status, stdout, _) = bounded_output(command, 20, "ENV_BLOCKER: Docker command timed out");
    assert!(status.success(), "ENV_BLOCKER: Docker {} failed", args[0]);
    stdout
}

fn fixture_ssh_path() -> std::ffi::OsString {
    let path = std::env::var_os("PATH").unwrap_or_default();
    #[cfg(windows)]
    {
        let configured = std::env::var_os("GENESIS_F1A_GIT_SSH_DIR").map(std::path::PathBuf::from);
        let git =
            configured.unwrap_or_else(|| std::path::PathBuf::from(r"C:\Program Files\Git\usr\bin"));
        assert!(
            git.join("ssh.exe").is_file(),
            "ENV_BLOCKER: Git/MSYS ssh.exe probe failed"
        );
        std::env::join_paths(std::iter::once(git).chain(std::env::split_paths(&path))).unwrap()
    }
    #[cfg(not(windows))]
    path
}

fn check_isolated_ssh_profile(home: &Path, port: u16) {
    #[cfg(windows)]
    {
        let path = std::env::var_os("PATH").unwrap();
        let expected = std::env::split_paths(&path).next().unwrap().join("ssh.exe");
        let mut where_ssh = Command::new("where.exe");
        where_ssh.arg("ssh.exe");
        let (status, result, _) =
            bounded_output(where_ssh, 5, "ENV_BLOCKER: where ssh.exe timed out");
        assert!(
            status.success()
                && result
                    .lines()
                    .next()
                    .is_some_and(|first| std::fs::canonicalize(first)
                        .ok()
                        .zip(std::fs::canonicalize(&expected).ok())
                        .is_some_and(|(actual, expected)| actual == expected)),
            "FIXTURE_UNREACHABLE: ssh.exe did not resolve to the pinned Git/MSYS binary"
        );
    }

    let mut ssh = Command::new("ssh");
    let mut allowed = vec!["PATH", "HOME", "SSH_AUTH_SOCK"];
    if cfg!(windows) {
        allowed.extend(["SYSTEMROOT", "PROGRAMDATA"]);
    }
    ssh.env_clear();
    for var in allowed {
        if let Some(value) = std::env::var_os(var) {
            ssh.env(var, value);
        }
    }
    ssh.arg("-G");
    if std::env::var("GENESIS_F1A_EXPECT").as_deref() == Ok("HEAD") {
        let pin = home.join(".ssh/known_hosts");
        let pin = pin.to_str().unwrap().replace('\\', "/");
        ssh.args([
            "-F",
            "none",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            &format!("UserKnownHostsFile={pin}"),
            "-o",
            "GlobalKnownHostsFile=none",
            "-o",
            "VerifyHostKeyDNS=no",
            "-o",
            "UpdateHostKeys=no",
        ]);
    }
    ssh.args([
        "-p",
        &port.to_string(),
        "-o",
        "BatchMode=yes",
        "operator@127.0.0.1",
    ]);
    let (status, config, _) = bounded_output(ssh, 5, "ENV_BLOCKER: ssh -G timed out");
    let first = config
        .lines()
        .find_map(|line| line.strip_prefix("userknownhostsfile "))
        .and_then(|paths| paths.split_whitespace().next());
    let expected = home.join(".ssh/known_hosts");
    if std::env::var("GENESIS_F1A_EXPECT").as_deref() == Ok("HEAD") {
        assert!(
            config.lines().any(|line| line == "verifyhostkeydns false")
                && config.lines().any(|line| line == "updatehostkeys false")
                && !config
                    .lines()
                    .any(|line| line.starts_with("proxycommand ")
                        || line.starts_with("hostkeyalias ")),
            "FIXTURE_UNREACHABLE: SSH config was inherited"
        );
    }
    let matches = first.is_some_and(|first| {
        #[cfg(windows)]
        let first = if first.as_bytes().get(2) == Some(&b'/') && first.starts_with('/') {
            format!("{}:{}", &first[1..2], &first[2..])
        } else {
            first.to_owned()
        };
        std::fs::canonicalize(first)
            .ok()
            .zip(std::fs::canonicalize(&expected).ok())
            .is_some_and(|(actual, expected)| actual == expected)
    });
    assert!(
        status.success() && matches,
        "FIXTURE_UNREACHABLE: ssh -G did not select isolated known_hosts"
    );
}

fn check_ssh_pin_case(case: &str) {
    let home = std::path::PathBuf::from(std::env::var_os("HOME").unwrap());
    let key = std::env::var("GENESIS_F1A_KEY").unwrap();
    let port = std::env::var("GENESIS_F1A_PORT")
        .unwrap()
        .parse::<u16>()
        .unwrap();
    check_isolated_ssh_profile(&home, port);
    wait_for_fixture_banner(port);
    let transport = serde_json::from_value(serde_json::json!({
        "kind": "ssh",
        "host": "127.0.0.1",
        "port": port,
        "user": "operator",
        "key_path": key.replace('\\', "/"),
        "known_hosts_path": home.join(".ssh/known_hosts").to_str().unwrap().replace('\\', "/"),
    }))
    .unwrap();
    let profile = std::env::var("GENESIS_F1A_EXPECT").unwrap();
    let should_succeed =
        case.ends_with("/matched") || (profile == "BASE" && case.ends_with("/unknown"));
    if case.starts_with("exec/") {
        let result = Executor::from_transport(transport, 10, 4096)
            .run("id", &["-u".into()], false)
            .unwrap_or_else(|_| panic!("FIXTURE_UNREACHABLE: executor failed before child result"));
        if should_succeed {
            assert!(
                result.exit_code == 0 && result.stdout.trim() == "1000",
                "FIXTURE_UNREACHABLE: exec did not return operator UID (exit {})",
                result.exit_code
            );
        } else {
            assert!(
                result.exit_code != 0 && result.stderr.contains("Host key verification failed"),
                "FIXTURE_UNREACHABLE: exec did not fail at host key verification"
            );
        }
    } else {
        let command = genesis::exec::direct_tcpip_command(&transport, "127.0.0.1", 22)
            .unwrap_or_else(|_| panic!("FIXTURE_UNREACHABLE: tunnel builder rejected the fixture"));
        check_tunnel(command, should_succeed);
    }
    if !should_succeed {
        println!("host-key-refused");
    }
}

fn wait_for_fixture_banner(port: u16) {
    use std::io::{BufRead as _, BufReader};
    use std::net::{Ipv4Addr, TcpStream};
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + Duration::from_secs(8);
    let addr = (Ipv4Addr::LOCALHOST, port).into();
    while Instant::now() < deadline {
        if let Ok(stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(300)) {
            stream
                .set_read_timeout(Some(Duration::from_millis(300)))
                .unwrap();
            let mut line = String::new();
            if BufReader::new(stream).read_line(&mut line).is_ok() && line.starts_with("SSH-") {
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("FIXTURE_UNREACHABLE: fixture SSH banner missing");
}

fn check_tunnel(mut command: Command, should_succeed: bool) {
    use std::io::{BufRead as _, BufReader, Read as _};
    use std::process::Stdio;
    use std::time::Duration;
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|_| panic!("ENV_BLOCKER: spawn tunnel ssh"));
    let (send, receive) = std::sync::mpsc::channel();
    let stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let banner = std::thread::spawn(move || {
        let mut line = String::new();
        let _ = BufReader::new(stdout).read_line(&mut line);
        let _ = send.send(line);
    });
    let diagnostic = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stderr.read_to_string(&mut text);
        text
    });
    let line = receive.recv_timeout(Duration::from_secs(10));
    let status = if line.as_ref().is_ok_and(String::is_empty) {
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                break Some(status);
            }
            if std::time::Instant::now() >= deadline {
                break None;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    } else {
        None
    };
    if status.is_none() {
        let _ = child.kill();
    }
    child.wait().unwrap();
    banner.join().unwrap();
    let diagnostic = diagnostic.join().unwrap();
    if should_succeed {
        assert!(
            line.is_ok_and(|line| line.starts_with("SSH-")),
            "FIXTURE_UNREACHABLE: tunnel did not deliver an SSH banner"
        );
    } else {
        assert!(
            status.is_some_and(|status| !status.success())
                && diagnostic.contains("Host key verification failed"),
            "FIXTURE_UNREACHABLE: tunnel did not fail at host key verification"
        );
    }
}
