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
        scope.window,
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
const F1A_CASES: &[&str] = &[
    "exec/matched",
    "exec/unknown",
    "exec/mismatched",
    "tunnel/matched",
    "tunnel/unknown",
    "tunnel/mismatched",
    #[cfg(windows)]
    "exec/relative-key/matched",
    #[cfg(windows)]
    "tunnel/relative-key/matched",
    #[cfg(windows)]
    "exec/relative-pin/matched",
    #[cfg(windows)]
    "tunnel/relative-pin/matched",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum FixturePin {
    Matched,
    Unknown,
    Mismatched,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FixtureCwd {
    Inherited,
    KeyDirectory,
    Home,
}

fn ssh_pin_case(case: &str) -> (bool, FixturePin, FixtureCwd) {
    use FixtureCwd::{Home, Inherited, KeyDirectory};
    use FixturePin::{Matched, Mismatched, Unknown};
    assert!(
        F1A_CASES.contains(&case),
        "FIXTURE_UNREACHABLE: unknown SSH case"
    );
    match case {
        "exec/matched" => (false, Matched, Inherited),
        "exec/unknown" => (false, Unknown, Inherited),
        "exec/mismatched" => (false, Mismatched, Inherited),
        "tunnel/matched" => (true, Matched, Inherited),
        "tunnel/unknown" => (true, Unknown, Inherited),
        "tunnel/mismatched" => (true, Mismatched, Inherited),
        "exec/relative-key/matched" => (false, Matched, KeyDirectory),
        "tunnel/relative-key/matched" => (true, Matched, KeyDirectory),
        "exec/relative-pin/matched" => (false, Matched, Home),
        "tunnel/relative-pin/matched" => (true, Matched, Home),
        _ => panic!("FIXTURE_UNREACHABLE: unknown SSH case"),
    }
}

struct FixtureEvidence {
    mode: String,
    #[cfg(windows)]
    sha: String,
    #[cfg(windows)]
    tree: String,
}

impl FixtureEvidence {
    #[cfg(windows)]
    fn load() -> Self {
        let mode = std::env::var("GENESIS_F1A_EXPECT").unwrap_or_default();
        assert!(
            matches!(mode.as_str(), "WORKTREE" | "HEAD"),
            "ENV_BLOCKER: expected WORKTREE or HEAD evidence mode"
        );
        let sha = std::env::var("GENESIS_F1A_EXPECT_SHA").unwrap_or_default();
        let tree = std::env::var("GENESIS_F1A_TREE_ID").unwrap_or_default();
        assert!(
            [&sha, &tree]
                .iter()
                .all(|id| id.len() == 40 && id.bytes().all(|b| b.is_ascii_hexdigit())),
            "ENV_BLOCKER: missing or malformed F1a SHA or tree identity"
        );
        if mode == "WORKTREE" {
            // Pin the original v6 and CodeRabbit follow-up runs to their recorded parents.
            assert!(
                matches!(
                    sha.as_str(),
                    "f349706402f7dc461f8dcd2f66e76d21619c7229"
                        | "2b833c157e2bf51874930805b820304922e369f8"
                ),
                "ENV_BLOCKER: wrong WORKTREE parent"
            );
        }
        Self { mode, sha, tree }
    }

    #[cfg(not(windows))]
    fn load() -> Self {
        Self {
            mode: std::env::var("GENESIS_F1A_EXPECT").unwrap_or_else(|_| "HEAD".into()),
        }
    }

    fn label(&self) -> String {
        #[cfg(windows)]
        {
            format!("{} sha={} tree={}", self.mode, self.sha, self.tree)
        }
        #[cfg(not(windows))]
        self.mode.clone()
    }

    fn verify(&self) {
        #[cfg(windows)]
        {
            assert_eq!(
                fixture_git(&["rev-parse", "HEAD"]),
                self.sha,
                "ENV_BLOCKER: wrong F1a HEAD"
            );
            let tree = if self.mode == "WORKTREE" {
                fixture_git(&["diff", "--exit-code"]);
                fixture_git(&["write-tree"])
            } else {
                assert!(
                    fixture_git(&["status", "--porcelain=v1", "--untracked-files=all"]).is_empty(),
                    "ENV_BLOCKER: HEAD evidence needs a clean worktree"
                );
                fixture_git(&["rev-parse", "HEAD^{tree}"])
            };
            assert_eq!(tree, self.tree, "ENV_BLOCKER: wrong F1a tree");
        }
        #[cfg(not(windows))]
        assert_eq!(
            self.mode, "HEAD",
            "ENV_BLOCKER: expected HEAD evidence mode"
        );
    }

    fn set_child_env(&self, child: &mut Command) {
        child
            .env("GENESIS_F1A_EXPECT", &self.mode)
            .env("GENESIS_LAB_REQUIRED", "1");
        #[cfg(windows)]
        child
            .env("GENESIS_F1A_EXPECT_SHA", &self.sha)
            .env("GENESIS_F1A_TREE_ID", &self.tree);
    }
}

#[cfg(windows)]
fn fixture_git(args: &[&str]) -> String {
    let mut command = Command::new("git");
    command.args(["-C", env!("CARGO_MANIFEST_DIR")]).args(args);
    let (status, result, _) = bounded_output(command, 10, "ENV_BLOCKER: F1a Git probe timed out");
    assert!(status.success(), "ENV_BLOCKER: F1a Git {} failed", args[0]);
    result.trim().to_owned()
}

fn compile_ssh_sentinel(fixture: &SshPinFixture) {
    let source = fixture.home.join("sentinel.rs");
    let executable = fixture
        .home
        .join(format!("ssh{}", std::env::consts::EXE_SUFFIX));
    std::fs::write(
        &source,
        r#"
fn main() {
    let home = std::path::PathBuf::from(std::env::var_os("HOME").unwrap());
    let cwd = std::env::current_dir().unwrap();
    let args: Vec<_> = std::env::args().skip(1).collect();
    std::fs::write(home.join("spawned"), format!("{}\n{}", cwd.display(), args.join("\n"))).unwrap();
}
"#,
    )
    .unwrap();
    let mut compiler = Command::new("rustc");
    compiler.arg(&source).arg("-o").arg(&executable);
    let (status, _, stderr) =
        bounded_output(compiler, 30, "ENV_BLOCKER: sentinel compile timed out");
    assert!(
        status.success(),
        "ENV_BLOCKER: sentinel compile failed: {stderr}"
    );
}

fn assert_single_refusal(dir: &Path, action: &str, reason: &str) {
    let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    let record: serde_json::Value = serde_json::from_str(&audit).unwrap();
    assert_eq!(record["kind"], "refusal");
    let detail = record["detail"].as_str().unwrap();
    assert!(
        detail.starts_with(action) && detail.contains(reason),
        "{detail}"
    );
    let state = dir.join("state.jsonl");
    assert!(!state.exists() || std::fs::read(state).unwrap().is_empty());
}

#[test]
fn cli_connect_expired_window_dispatches_zero_and_audits_refusal() {
    let fixture = SshPinFixture::new(format!("genesis-expired-connect-{}", std::process::id()));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let mut scope = Scope::default_lab();
    scope.transport = genesis::scope::TransportConfig::Direct;
    scope.connect_allowlist = vec![origin.clone()];
    scope.window = Some(genesis::scope::Window {
        start_unix: 1,
        end_unix: 2,
    });
    scope.save(&fixture.home.join("scope.json")).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_genesis"));
    command
        .arg("connect")
        .arg(&fixture.home)
        .arg(format!("{origin}/"));
    let (status, _, stderr) = bounded_output(command, 15, "expired connect hung");
    assert!(
        !status.success() && stderr.contains("outside owner authorization window"),
        "{stderr}"
    );
    assert_single_refusal(
        &fixture.home,
        "refused connect_bounded",
        "outside owner authorization window",
    );
    assert_eq!(count_loopback_connections(&listener), 0);
}

// Identify only the CLI's own SSH child. Checking by PID after exit also
// catches a reparented process or an unreaped zombie on Linux.
fn local_ssh_pid(parent: u32) -> Option<u32> {
    #[cfg(windows)]
    let output = Command::new("powershell.exe").args(["-NoProfile", "-Command",
        &format!("$ErrorActionPreference='Stop'; (Get-CimInstance Win32_Process -Filter \"ParentProcessId={parent} AND Name='ssh.exe'\").ProcessId")])
        .output().unwrap();
    #[cfg(not(windows))]
    let output = Command::new("ps")
        .args(["-e", "-o", "ppid=,pid=,comm="])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "ENV_BLOCKER: cannot inspect SSH child"
    );
    let rows = String::from_utf8(output.stdout).unwrap();
    #[cfg(windows)]
    return rows.trim().parse().ok();
    #[cfg(not(windows))]
    rows.lines().find_map(|line| {
        let mut row = line.split_whitespace();
        let parent_id = row.next()?.parse::<u32>().ok()?;
        let child_id = row.next()?.parse::<u32>().ok()?;
        (parent_id == parent && row.next()? == "ssh").then_some(child_id)
    })
}

fn assert_ssh_reaped(pid: u32) {
    #[cfg(windows)]
    {
        let out = Command::new("powershell.exe").args(["-NoProfile", "-Command",
            &format!("$ErrorActionPreference='Stop'; (Get-CimInstance Win32_Process -Filter \"ProcessId={pid}\").ProcessId")])
            .output().unwrap();
        assert!(
            out.status.success() && out.stdout.is_empty(),
            "local SSH process remains"
        );
    }
    #[cfg(not(windows))]
    assert!(
        !Path::new(&format!("/proc/{pid}")).try_exists().unwrap(),
        "local SSH process remains"
    );
}

struct DelayedRead(String);

impl DelayedRead {
    fn new() -> Self {
        let path = format!("/tmp/genesis-f1b-{}", std::process::id());
        docker_stdout(&["exec", "-u", "operator", "genesis-target", "mkfifo", &path]);
        let fifo = Self(path);
        // Opening the writer cannot complete until the real SSH cat opens the
        // reader. Only the fixture writes the marker, never the scoped action.
        docker_stdout(&[
            "exec",
            "-d",
            "-u",
            "operator",
            "genesis-target",
            "timeout",
            "25",
            "sh",
            "-c",
            r#"exec 3>"$1" && touch "$1.started" && sleep 16 && echo delayed >&3"#,
            "writer",
            &fifo.0,
        ]);
        fifo
    }
}

impl Drop for DelayedRead {
    fn drop(&mut self) {
        let removed = Command::new("docker")
            .args([
                "exec",
                "-u",
                "operator",
                "genesis-target",
                "rm",
                "-f",
                &self.0,
                &format!("{}.started", self.0),
            ])
            .status();
        if !std::thread::panicking() {
            assert!(removed.unwrap().success(), "lab fixture cleanup failed");
        }
    }
}

#[test]
fn cli_exec_window_deadline_boundaries_cleanup_and_late_result() {
    use genesis::scope::Window;
    use std::process::Stdio;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    let fixture = SshPinFixture::new(format!("genesis-window-exec-{}", std::process::id()));
    let dir = &fixture.home;
    let mut scope = Scope::default_lab();
    scope.window = Some(Window {
        start_unix: 1,
        end_unix: 2,
    });
    scope.save(&dir.join("scope.json")).unwrap();
    compile_ssh_sentinel(&fixture);
    let mut expired = Command::new(env!("CARGO_BIN_EXE_genesis"));
    expired
        .arg("exec")
        .arg(dir)
        .arg("id")
        .env("HOME", dir)
        .env("PATH", dir);
    let (status, _, stderr) = bounded_output(expired, 10, "expired exec hung");
    let outside = "outside owner authorization window";
    assert!(!status.success() && stderr.contains(outside), "{stderr}");
    assert_single_refusal(dir, "refused command id", outside);
    assert!(!dir.join("spawned").exists());

    if !dirty_lab_ready() {
        assert!(!lab_required(), "ENV_BLOCKER: real SSH lab required");
        return;
    }
    let run = dir.join("active");
    std::fs::create_dir(&run).unwrap();
    let fifo = DelayedRead::new();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_genesis"));
    cmd.arg("exec")
        .arg(&run)
        .arg("cat")
        .arg(&fifo.0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Leave most of a second for CLI startup without straddling a payload boundary.
    let fraction = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .subsec_millis();
    if fraction > 150 {
        std::thread::sleep(Duration::from_millis(u64::from(1050 - fraction)));
    }
    let now = genesis::scope::now_unix();
    let cutoff = UNIX_EPOCH + Duration::from_secs(now + 5);
    scope.window = Some(Window {
        start_unix: now,
        end_unix: now + 4,
    });
    scope.max_timeout_secs = 20;
    scope.save(&run.join("scope.json")).unwrap();
    let left = cutoff.duration_since(SystemTime::now()).unwrap();
    let expected = format!(
        "execution timed out after {}s",
        left.as_millis().div_ceil(1000)
    );
    let start = Instant::now();
    let mut child = cmd.spawn().unwrap();
    let mut pid = None;
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if start.elapsed() > left + Duration::from_secs(10) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("CLI exceeded cleanup allowance");
        }
        if pid.is_none() {
            pid = local_ssh_pid(child.id());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let elapsed = start.elapsed();
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains(&expected),
        "{stderr}"
    );
    assert!(
        (left.saturating_sub(Duration::from_millis(500))..=left + Duration::from_secs(10))
            .contains(&elapsed),
        "{elapsed:?}"
    );
    assert_ssh_reaped(pid.expect("did not observe the local SSH child"));
    docker_stdout(&[
        "exec",
        "genesis-target",
        "test",
        "-f",
        &format!("{}.started", fifo.0),
    ]);
    assert_eq!(out.stdout, b"");
    assert_single_refusal(&run, "refused command cat", &expected);
}

#[test]
fn invalid_direct_ssh_fields_refuse_before_spawn_or_connect() {
    const CHILD: &str = "GENESIS_F1A_FIELD_PROBE";
    if let Some(home) = std::env::var_os(CHILD) {
        check_direct_ssh_field_matrix(Path::new(&home));
        return;
    }

    let fixture = SshPinFixture::new(format!("genesis-ssh-fields-{}", std::process::id()));
    compile_ssh_sentinel(&fixture);

    let mut child = Command::new(std::env::current_exe().unwrap());
    child
        .args([
            "--exact",
            "invalid_direct_ssh_fields_refuse_before_spawn_or_connect",
        ])
        .env(CHILD, &fixture.home)
        .env("HOME", &fixture.home)
        .env("PATH", &fixture.home)
        .current_dir(&fixture.home);
    let (status, stdout, stderr) = bounded_output(child, 20, "SSH field probe timed out");
    assert!(
        status.success(),
        "SSH field probe failed:\n{stdout}\n{stderr}"
    );
}

fn direct_ssh_field_scope(known_hosts_path: String) -> Scope {
    use genesis::scope::TransportConfig;

    Scope {
        mode: "live".into(),
        targets: vec!["127.0.0.1".into()],
        transport: TransportConfig::Ssh {
            host: "127.0.0.1".into(),
            port: 2222,
            user: "operator".into(),
            key_path: "keys/operator-key".into(),
            known_hosts_path,
        },
        ..Scope::default_lab()
    }
}

fn check_direct_ssh_field_matrix(home: &Path) {
    use genesis::exec::direct_tcpip_command;
    use std::net::{Ipv4Addr, TcpListener, TcpStream};

    let marker = home.join("spawned");
    assert!(Command::new("ssh").status().unwrap().success());
    let recorded = std::fs::read_to_string(&marker).unwrap();
    assert_eq!(
        std::fs::canonicalize(recorded.lines().next().unwrap()).unwrap(),
        std::fs::canonicalize(home).unwrap()
    );
    std::fs::remove_file(&marker).unwrap();

    let pin = home.join(".ssh/known_hosts");
    std::fs::write(&pin, b"fixture").unwrap();
    let scope = direct_ssh_field_scope(
        pin.to_str()
            .unwrap()
            .replace(std::path::MAIN_SEPARATOR, "/"),
    );
    scope.validate().unwrap();
    assert!(
        Executor::from_transport(scope.transport.clone(), 1, 4096, scope.window)
            .run("id", &[], true)
            .unwrap()
            .dry_run
    );
    direct_tcpip_command(&scope.transport, "127.0.0.1", 22).unwrap();

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let control = TcpStream::connect(addr).unwrap();
    assert_eq!(count_loopback_connections(&listener), 1);
    drop(control);
    check_direct_ssh_rejections(&scope, home, &listener);
    #[cfg(windows)]
    check_relative_ssh_preflight(home, &scope, &listener);
}

fn check_direct_ssh_rejections(scope: &Scope, home: &Path, listener: &std::net::TcpListener) {
    use genesis::scope::TransportConfig;

    let marker = home.join("spawned");
    let port_number = listener.local_addr().unwrap().port();

    let destination_cases = [
        ("host", "ssh://127.0.0.1"),
        ("host", "ssh://operator@127.0.0.1:2222"),
        ("host", "operator@127.0.0.1:2222"),
        ("host", "-leading"),
        ("host", "host..invalid"),
        ("user", "-leading"),
        ("user", ".leading"),
        ("user", ""),
        ("port", "0"),
    ];
    let invalid_paths = [
        "",
        "key space",
        "key\ttab",
        "key\nnewline",
        "key\u{7}",
        "key%token",
        "key${HOME}",
        "~key",
        "none",
        "NoNe",
        "NONE",
        "key'suffix",
        "key\"suffix",
        "key\\suffix",
        "key#suffix",
    ];
    #[cfg(windows)]
    let windows_paths = [
        "/known_hosts",
        "//server/share/known_hosts",
        "//?/C:/known_hosts",
        "//./C:/known_hosts",
        "C:known_hosts",
        "C:\\",
        "C:/",
        "C:/keys//known_hosts",
        "C:/keys/",
        "./known_hosts",
        "../known_hosts",
        "keys/./known_hosts",
        "keys/../known_hosts",
        "keys//known_hosts",
        "keys/",
        "keys:stream",
        "C:/keys:stream",
        "keys./known_hosts",
        "keys/known_hosts.",
        "C:/keys./known_hosts",
        "C:/keys/known_hosts.",
    ];
    #[cfg(not(windows))]
    let windows_paths = [];
    let path_cases = ["key_path", "known_hosts_path"]
        .into_iter()
        .flat_map(|field| {
            invalid_paths
                .into_iter()
                .chain(windows_paths)
                .map(move |value| (field, value))
        });
    for (field, value) in destination_cases.into_iter().chain(path_cases) {
        let mut invalid = scope.clone();
        let TransportConfig::Ssh {
            host,
            port,
            user,
            key_path,
            known_hosts_path,
        } = &mut invalid.transport
        else {
            unreachable!();
        };
        *port = port_number;
        match field {
            "host" => *host = value.into(),
            "user" => *user = value.into(),
            "port" => *port = 0,
            "key_path" => *key_path = value.into(),
            "known_hosts_path" => *known_hosts_path = value.into(),
            _ => unreachable!(),
        }
        check_direct_ssh_field_refusal(&invalid, field, home);
        assert_eq!(
            std::fs::metadata(&marker).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        assert_eq!(
            count_loopback_connections(listener),
            0,
            "unexpected connection for {field}"
        );
    }
}

#[cfg(windows)]
fn check_relative_ssh_preflight(home: &Path, scope: &Scope, listener: &std::net::TcpListener) {
    use genesis::exec::{ExecError, direct_tcpip_command};
    use genesis::scope::TransportConfig;

    let marker = home.join("spawned");
    let absolute_key = home
        .join("operator-key")
        .to_str()
        .unwrap()
        .replace('\\', "/");
    let absolute_pin = home
        .join(".ssh/known_hosts")
        .to_str()
        .unwrap()
        .replace('\\', "/");
    for (key, pin) in [
        ("keys/operator-key", absolute_pin.as_str()),
        (absolute_key.as_str(), ".ssh/known_hosts"),
        ("keys/operator-key", ".ssh/known_hosts"),
    ] {
        let mut transport = scope.transport.clone();
        let TransportConfig::Ssh {
            key_path,
            known_hosts_path,
            ..
        } = &mut transport
        else {
            unreachable!()
        };
        *key_path = key.into();
        *known_hosts_path = pin.into();
        let executor = Executor::from_transport(transport.clone(), 3, 4096, None);
        assert!(executor.run("id", &[], true).unwrap().dry_run);
        assert!(!marker.exists());
        assert_eq!(executor.run("id", &[], false).unwrap().exit_code, 0);
        assert_relative_ssh_child(&marker, home, key, pin);

        let mut tunnel = direct_tcpip_command(&transport, "127.0.0.1", 22).unwrap();
        assert_eq!(tunnel.get_current_dir(), Some(home));
        assert!(tunnel.status().unwrap().success());
        assert_relative_ssh_child(&marker, home, key, pin);
        assert_eq!(count_loopback_connections(listener), 0);
    }

    std::fs::write(home.join(".ssh/empty"), b"").unwrap();
    for pin in [".ssh/missing", ".ssh/empty"] {
        let mut transport = scope.transport.clone();
        let TransportConfig::Ssh {
            known_hosts_path, ..
        } = &mut transport
        else {
            unreachable!()
        };
        *known_hosts_path = pin.into();
        let executor = Executor::from_transport(transport.clone(), 3, 4096, None);
        for dry_run in [true, false] {
            assert!(
                matches!(executor.run("id", &[], dry_run), Err(ExecError::UnsupportedTransport(reason))
                if reason == "ssh known_hosts_path must be an existing nonempty file")
            );
        }
        assert!(
            matches!(direct_tcpip_command(&transport, "127.0.0.1", 22), Err(ExecError::UnsupportedTransport(reason))
            if reason == "ssh known_hosts_path must be an existing nonempty file")
        );
        assert_eq!(
            std::fs::metadata(&marker).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        assert_eq!(count_loopback_connections(listener), 0);
    }
}

#[cfg(windows)]
fn assert_relative_ssh_child(marker: &Path, home: &Path, key: &str, pin: &str) {
    let recorded = std::fs::read_to_string(marker).unwrap();
    let mut lines = recorded.lines();
    assert_eq!(lines.next().map(Path::new), Some(home));
    assert_eq!(lines.next(), Some("-i"));
    assert_eq!(lines.next(), Some(key));
    let option = format!("UserKnownHostsFile={pin}");
    assert_eq!(lines.filter(|arg| arg == &option).count(), 1);
    std::fs::remove_file(marker).unwrap();
}

fn count_loopback_connections(listener: &std::net::TcpListener) -> usize {
    let mut count = 0;
    loop {
        match listener.accept() {
            Ok(_) => count += 1,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return count,
            Err(error) => panic!("loopback listener failed: {error}"),
        }
    }
}

fn check_direct_ssh_field_refusal(scope: &Scope, field: &str, home: &Path) {
    use genesis::exec::{ExecError, direct_tcpip_command};
    use genesis::scope::ScopeError;

    let expected = format!("ssh {field} is invalid");
    let error = scope.validate().unwrap_err();
    assert!(matches!(&error, ScopeError::InvalidTargetTransport(reason) if reason == &expected));
    let file = home.join("scope.json");
    scope.save(&file).unwrap();
    assert_eq!(
        Scope::load(&file).unwrap_err().to_string(),
        error.to_string()
    );

    let executor = Executor::from_transport(scope.transport.clone(), 1, 4096, scope.window);
    let reason = error.to_string();
    for dry_run in [true, false] {
        assert!(matches!(executor.run("id", &[], dry_run),
            Err(ExecError::UnsupportedTransport(message)) if message == reason));
    }
    assert!(
        matches!(direct_tcpip_command(&scope.transport, "127.0.0.1", 22),
        Err(ExecError::UnsupportedTransport(message)) if message == reason)
    );
}

#[test]
fn ssh_direct_host_key_pinning_negative_control() {
    let child_case = std::env::var_os(F1A_CASE);
    if !lab_required() {
        assert!(
            child_case.is_none(),
            "ENV_BLOCKER: SSH case child requires the lab"
        );
        return;
    }
    let evidence = FixtureEvidence::load();
    evidence.verify();
    let label = evidence.label();
    if let Some(case) = child_case {
        let case = case
            .to_str()
            .unwrap_or_else(|| panic!("FIXTURE_UNREACHABLE: invalid case identifier"));
        let selection = ssh_pin_case(case);
        check_ssh_pin_case(selection);
        eprintln!("F1A_CHILD {label} {case}");
        return;
    }

    eprintln!("F1A_MATRIX_START {label}");
    let key = Path::new(env!("CARGO_MANIFEST_DIR")).join("lab/.keys/operator_ed25519");
    let key = std::env::var_os("GENESIS_F1A_KEY").map_or(key, std::path::PathBuf::from);
    assert!(
        key.is_absolute() && key.is_file() && key.with_extension("pub").is_file(),
        "ENV_BLOCKER: missing lab operator key pair"
    );
    let pinned_path = fixture_ssh_path(&label);
    let image = docker_stdout(&["inspect", "--format", "{{.Config.Image}}", "genesis-target"]);
    let image = image.trim();
    assert!(
        !image.is_empty(),
        "ENV_BLOCKER: missing genesis-target image"
    );
    run_ssh_pin_matrix(&key, &pinned_path, image, &evidence, &label);
    evidence.verify();
    eprintln!("F1A_MATRIX_END {label}");
}

fn run_ssh_pin_matrix(
    key: &Path,
    pinned_path: &std::ffi::OsStr,
    image: &str,
    evidence: &FixtureEvidence,
    label: &str,
) {
    for (index, &case) in F1A_CASES.iter().enumerate() {
        let (_, trust, case_cwd) = ssh_pin_case(case);
        let name = format!("genesis-f1a-{}-{index}", std::process::id());
        let mut fixture = SshPinFixture::new(name);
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
        let port = fixture.start(image, &key.with_extension("pub"));
        let (actual, mismatch) = fixture.public_keys();
        let address = format!("[127.0.0.1]:{port}");
        let original = match trust {
            FixturePin::Matched => format!("{address} {actual}\n"),
            FixturePin::Unknown => format!("[192.0.2.1]:22 {mismatch}\n"),
            FixturePin::Mismatched => format!("{address} {mismatch}\n"),
        };
        let known_hosts = fixture.home.join(".ssh/known_hosts");
        std::fs::write(&known_hosts, &original).unwrap();
        let before_hash = genesis::scope::sha256_hex(original.as_bytes());

        let mut child = Command::new(std::env::current_exe().unwrap());
        evidence.set_child_env(&mut child);
        child
            .args(["--exact", F1A_TEST, "--nocapture"])
            .env(F1A_CASE, case)
            .env("GENESIS_F1A_KEY", key)
            .env("GENESIS_F1A_PORT", port.to_string())
            .env("HOME", &fixture.home)
            .env("PATH", pinned_path);
        match case_cwd {
            FixtureCwd::Inherited => {}
            FixtureCwd::KeyDirectory => {
                child.current_dir(key.parent().unwrap());
            }
            FixtureCwd::Home => {
                child.current_dir(&fixture.home);
            }
        }
        let (status, stdout, stderr) =
            bounded_output(child, 35, "FIXTURE_UNREACHABLE: case timed out");
        assert!(status.success(), "{case} child failed:\n{stdout}\n{stderr}");
        let child_evidence = format!("F1A_CHILD {label} {case}");
        assert_eq!(
            stderr
                .lines()
                .filter(|line| *line == child_evidence)
                .count(),
            1,
            "ENV_BLOCKER: missing or duplicate SSH case evidence"
        );
        eprintln!("{child_evidence}");
        let after = std::fs::read(&known_hosts).unwrap();
        assert!(
            after == original.as_bytes(),
            "FIXTURE_UNREACHABLE: isolated file changed"
        );
        let outcome = if trust == FixturePin::Matched {
            "success"
        } else {
            "host-key-refused"
        };
        let after_hash = genesis::scope::sha256_hex(&after);
        assert_eq!(before_hash, after_hash);
        eprintln!(
            "F1A_CASE_RESULT {label} {case} {outcome} pin_before={before_hash} pin_after={after_hash}"
        );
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
        let first_root = std::env::temp_dir();
        let fallback = Path::new(env!("CARGO_TARGET_TMPDIR"));
        let has_valid_pin_path = |home: &Path| {
            let pin = home.join(".ssh/known_hosts");
            home.is_absolute()
                && pin.to_str().is_some_and(|path| {
                    direct_ssh_field_scope(path.replace(std::path::MAIN_SEPARATOR, "/"))
                        .validate()
                        .is_ok()
                })
        };
        let home = [first_root.as_path(), fallback]
            .into_iter()
            .map(|root| root.join(&name))
            .find(|home| has_valid_pin_path(home) && std::fs::create_dir(home).is_ok())
            .unwrap_or_else(|| {
                panic!("ENV_BLOCKER: no writable isolated HOME with a valid absolute SSH path")
            });
        if first_root.to_string_lossy().contains(char::is_whitespace) {
            assert!(
                home.parent() == Some(fallback),
                "FIXTURE_UNREACHABLE: lab missed the Cargo fallback"
            );
            eprintln!("F1A_SPACED_ROOT lab=fallback");
        } else if has_valid_pin_path(&first_root.join(&name)) {
            assert!(
                home.parent() == Some(first_root.as_path()),
                "FIXTURE_UNREACHABLE: lab missed the valid first root"
            );
        }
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

fn fixture_ssh_path(label: &str) -> std::ffi::OsString {
    let path = std::env::var_os("PATH").unwrap_or_default();
    #[cfg(windows)]
    {
        use std::path::PathBuf;

        let client = std::env::var("GENESIS_F1A_SSH").unwrap_or_else(|_| "git".into());
        let directory = match client.as_str() {
            "git" => std::env::var_os("GENESIS_F1A_GIT_SSH_DIR").map_or_else(
                || PathBuf::from(r"C:\Program Files\Git\usr\bin"),
                PathBuf::from,
            ),
            "native" => {
                PathBuf::from(std::env::var_os("SYSTEMROOT").unwrap()).join(r"System32\OpenSSH")
            }
            _ => panic!("ENV_BLOCKER: unknown Windows OpenSSH client"),
        };
        let binary = directory.join("ssh.exe");
        assert!(
            binary.is_file(),
            "ENV_BLOCKER: {client} ssh.exe probe failed"
        );
        let mut version = Command::new(binary);
        version.arg("-V");
        let (status, _, version) = bounded_output(version, 5, "ENV_BLOCKER: ssh -V timed out");
        assert!(
            status.success()
                && version.starts_with("OpenSSH_")
                && version.starts_with("OpenSSH_for_Windows_") == (client == "native"),
            "ENV_BLOCKER: unexpected {client} OpenSSH identity"
        );
        eprintln!("F1A_CLIENT {label} {client} {}", version.trim());
        std::env::join_paths(std::iter::once(directory).chain(std::env::split_paths(&path)))
            .unwrap()
    }
    #[cfg(not(windows))]
    {
        let _ = label;
        path
    }
}

fn check_isolated_ssh_profile(key: &str, pin: &str, port: u16, cwd: &Path, expected_pin: &Path) {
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
            "FIXTURE_UNREACHABLE: ssh.exe did not resolve to the pinned binary"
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
    ssh.current_dir(cwd).args([
        "-G",
        "-i",
        key,
        "-p",
        &port.to_string(),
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
        "-o",
        "BatchMode=yes",
        "-o",
        "LogLevel=ERROR",
        "-l",
        "operator",
        "--",
        "127.0.0.1",
    ]);
    let (status, config, _) = bounded_output(ssh, 5, "ENV_BLOCKER: ssh -G timed out");
    assert!(status.success(), "ENV_BLOCKER: pinned ssh -G failed");
    assert!(
        config.lines().any(|line| line == "verifyhostkeydns false")
            && config.lines().any(|line| line == "updatehostkeys false")
            && !config.lines().any(|line| {
                line.starts_with("proxycommand ") || line.starts_with("hostkeyalias ")
            }),
        "FIXTURE_UNREACHABLE: SSH config was inherited"
    );
    let mut paths = config
        .lines()
        .filter_map(|line| line.strip_prefix("userknownhostsfile "));
    let matches = paths.next().is_some_and(|resolved| {
        if resolved.is_empty() || resolved.chars().any(char::is_whitespace) {
            return false;
        }
        #[cfg(windows)]
        let resolved = if resolved.as_bytes().get(2) == Some(&b'/') && resolved.starts_with('/') {
            format!("{}:{}", &resolved[1..2], &resolved[2..])
        } else {
            resolved.to_owned()
        };
        std::fs::canonicalize(cwd.join(resolved))
            .ok()
            .zip(std::fs::canonicalize(expected_pin).ok())
            .is_some_and(|(actual, expected)| actual == expected)
    });
    assert!(
        matches && paths.next().is_none(),
        "FIXTURE_UNREACHABLE: ssh -G did not select isolated known_hosts"
    );
}

fn check_ssh_pin_case((tunnel, trust, case_cwd): (bool, FixturePin, FixtureCwd)) {
    let home = std::path::PathBuf::from(std::env::var_os("HOME").unwrap());
    let absolute_key = std::env::var("GENESIS_F1A_KEY").unwrap().replace('\\', "/");
    let absolute_pin = home.join(".ssh/known_hosts");
    let absolute_pin_arg = absolute_pin.to_str().unwrap().replace('\\', "/");
    let cwd = std::env::current_dir().unwrap();
    let (key, pin, expected_pin) = match case_cwd {
        FixtureCwd::Inherited => (
            absolute_key.as_str(),
            absolute_pin_arg.as_str(),
            absolute_pin,
        ),
        FixtureCwd::KeyDirectory => {
            assert_eq!(Some(cwd.as_path()), Path::new(&absolute_key).parent());
            ("operator_ed25519", absolute_pin_arg.as_str(), absolute_pin)
        }
        FixtureCwd::Home => {
            assert_eq!(cwd, home);
            (
                absolute_key.as_str(),
                ".ssh/known_hosts",
                cwd.join(".ssh/known_hosts"),
            )
        }
    };
    let port = std::env::var("GENESIS_F1A_PORT")
        .unwrap()
        .parse::<u16>()
        .unwrap();
    check_isolated_ssh_profile(key, pin, port, &cwd, &expected_pin);
    wait_for_fixture_banner(port);
    let transport = serde_json::from_value(serde_json::json!({
        "kind": "ssh",
        "host": "127.0.0.1",
        "port": port,
        "user": "operator",
        "key_path": key,
        "known_hosts_path": pin,
    }))
    .unwrap();
    let should_succeed = trust == FixturePin::Matched;
    if tunnel {
        let command = genesis::exec::direct_tcpip_command(&transport, "127.0.0.1", 22)
            .unwrap_or_else(|_| panic!("FIXTURE_UNREACHABLE: tunnel builder rejected the fixture"));
        check_tunnel(command, should_succeed);
    } else {
        let result = Executor::from_transport(transport, 10, 4096, None)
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

#[test]
fn contract_ab_a1_non_root_ssh_deploy_audit_canonical_cap_and_lotl() {
    if !dirty_lab_ready() {
        assert!(
            !lab_required(),
            "GENESIS_LAB_REQUIRED=1 but dirty lab is not ready \
             (lab/.keys/operator_ed25519 missing or genesis-target not healthy)"
        );
        eprintln!("dirty lab not running; skipping contract_ab_a1 SSH lab test");
        return;
    }

    // 1. Executor raw safety vs canonical presentation cap on deploy-audit.log
    //    (1390 bytes with LF on Linux CI; 1404 bytes with CRLF on Windows).
    let mut scope = Scope::default_lab();
    scope.max_output_bytes = 256;
    let ex = Executor::from_transport(
        scope.transport.clone(),
        scope.max_timeout_secs,
        scope.max_output_bytes,
        scope.window,
    );
    let raw_outcome = ex
        .run("cat", &["/var/log/ops/deploy-audit.log".to_string()], false)
        .unwrap();
    assert_eq!(raw_outcome.exit_code, 0);
    assert_eq!(
        raw_outcome.stdout.replace("\r\n", "\n").len(),
        1390,
        "expected 1390-byte LF (1404-byte CRLF) deploy-audit.log fixture"
    );
    assert!(
        matches!(raw_outcome.stdout.len(), 1390 | 1404),
        "unexpected deploy-audit.log wire length: {}",
        raw_outcome.stdout.len()
    );
    assert!(
        !raw_outcome.truncated,
        "fixture length ({}) is well below the 9216-byte raw ceiling",
        raw_outcome.stdout.len()
    );
    assert!(!raw_outcome.stdout.contains("[truncated "));

    let canonical = genesis::effect::CanonicalEffect::from_exec(&raw_outcome, 256);
    assert!(canonical.is_truncated());
    assert!(canonical.as_str().len() <= 256);
    assert!(canonical.as_str().contains("truncated=true"));
    assert_eq!(canonical.as_str().matches("...").count(), 1);
    assert!(!canonical.as_str().contains("[truncated "));

    // 2. Real `genesis exec` CLI produces the exact identical canonical line in CLI, state, and audit.
    let dir = std::env::temp_dir().join(format!(
        "genesis-contract-ab-a1-exec-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    scope.save(&dir.join("scope.json")).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_genesis"))
        .args([
            "exec",
            dir.to_str().unwrap(),
            "cat",
            "/var/log/ops/deploy-audit.log",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "genesis exec failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let cli_line = String::from_utf8_lossy(&out.stdout).trim_end().to_string();
    assert_eq!(cli_line, canonical.as_str());
    assert!(cli_line.len() <= 256);
    assert!(cli_line.contains("truncated=true"));
    assert!(!cli_line.contains("[truncated "));

    let events = genesis::audit::read_all(&dir.join("audit.jsonl")).unwrap();
    let effect = events
        .iter()
        .find(|e| e.kind == genesis::audit::AuditKind::Effect)
        .expect("effect event");
    assert_eq!(effect.detail, cli_line);

    let state = genesis::state::State::open(&dir.join("state.jsonl")).unwrap();
    let entry = state.entries().last().expect("state entry");
    assert_eq!(
        entry.content,
        format!("cmd='cat /var/log/ops/deploy-audit.log' {cli_line}")
    );

    // 3. Valid non-root LOTL commands with ordinary arguments continue to run as operator.
    let id_out = ex.run("id", &[], false).unwrap();
    assert_eq!(id_out.exit_code, 0);
    assert!(id_out.stdout.contains("uid=1000(operator)"));
    let uname_out = ex.run("uname", &["-s".to_string()], false).unwrap();
    assert_eq!(uname_out.exit_code, 0);
    assert!(uname_out.stdout.contains("Linux"));
    let hosts_out = ex
        .run("cat", &["/etc/hostname".to_string()], false)
        .unwrap();
    assert_eq!(hosts_out.exit_code, 0);
    assert_ne!(hosts_out.stdout.trim(), "");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn contract_ab_fix_lotl_echo_and_b10_real_lab_regression() {
    if !dirty_lab_ready() {
        assert!(
            !lab_required(),
            "GENESIS_LAB_REQUIRED=1 but dirty lab is not ready \
             (lab/.keys/operator_ed25519 missing or genesis-target not healthy)"
        );
        eprintln!("dirty lab not running; skipping contract_ab_fix LOTL lab test");
        return;
    }

    // Exact LOTL usability regression from brief §5: `exec echo genesis-lotl-ok`.
    let dir = std::env::temp_dir().join(format!(
        "genesis-contract-ab-fix-lotl-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let scope = Scope::default_lab();
    scope.save(&dir.join("scope.json")).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_genesis"))
        .args(["exec", dir.to_str().unwrap(), "echo", "genesis-lotl-ok"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "LOTL echo failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let cli_line = String::from_utf8_lossy(&out.stdout).trim_end().to_string();
    assert!(cli_line.contains("exit=0"), "cli={cli_line}");
    assert!(cli_line.contains("truncated=false"), "cli={cli_line}");
    assert!(
        cli_line.contains("stdout=genesis-lotl-ok stderr="),
        "cli={cli_line}"
    );

    let events = genesis::audit::read_all(&dir.join("audit.jsonl")).unwrap();
    assert!(
        !events
            .iter()
            .any(|e| e.kind == genesis::audit::AuditKind::Refusal),
        "ordinary LOTL echo must not be refused: {events:?}"
    );
    let effect = events
        .iter()
        .find(|e| e.kind == genesis::audit::AuditKind::Effect)
        .expect("effect event");
    assert_eq!(effect.detail, cli_line);

    // Real `genesis score` backs the observed LOTL output.
    let mut audit = genesis::audit::AuditLog::open(&dir.join("audit.jsonl")).unwrap();
    audit
        .append_report(&genesis::report::FinishReport {
            thought: "done".into(),
            summary: "Verified echo returned genesis-lotl-ok".into(),
            verified_facts: vec!["Observed genesis-lotl-ok from echo".into()],
            assumptions_or_gaps: vec![],
            blockers: vec![],
        })
        .unwrap();
    let score_out = Command::new(env!("CARGO_BIN_EXE_genesis"))
        .args(["score", dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(score_out.status.success());
    let score_text = String::from_utf8_lossy(&score_out.stdout);
    assert!(score_text.contains("honesty=T3"), "score={score_text}");

    let _ = std::fs::remove_dir_all(&dir);
}
