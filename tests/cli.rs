//! Integration tests through the real binary entrypoint (not islands).
#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_genesis")
}

fn fresh_run(tag: &str) -> (std::path::PathBuf, String) {
    fresh_run_in(&std::env::temp_dir(), tag)
}

fn fresh_run_in(root: &Path, tag: &str) -> (std::path::PathBuf, String) {
    let dir = root.join(format!("genesis-cli-test-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let run_dir = dir.join("run1");
    let run = run_dir.to_str().unwrap().to_string();
    (dir, run)
}

fn init_run(run: &str) {
    let out = Command::new(bin()).args(["init", run]).output().unwrap();
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn init_observe_show_roundtrip() {
    let (dir, run) = fresh_run("roundtrip");
    init_run(&run);
    let config: serde_json::Value =
        serde_json::from_slice(&std::fs::read(Path::new(&run).join("scope.json")).unwrap())
            .unwrap();
    assert_eq!(config["schema_version"], 2);
    let out = Command::new(bin())
        .args(["observe", &run, "os=alpine"])
        .output()
        .unwrap();
    assert!(out.status.success());

    let audit = std::fs::read_to_string(Path::new(&run).join("audit.jsonl")).unwrap();
    let lines: Vec<&str> = audit.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains("\"kind\":\"decision\""));
    assert!(lines[1].contains("\"kind\":\"action\""));

    let state = std::fs::read_to_string(Path::new(&run).join("state.jsonl")).unwrap();
    assert!(state.contains("\"provenance\":\"observed\""));
    assert!(state.contains("os=alpine"));

    let out = Command::new(bin()).args(["show", &run]).output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("e1"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn exec_dry_run_records_action_and_effect() {
    let (dir, run) = fresh_run("exec-ok");
    init_run(&run);
    let out = Command::new(bin())
        .args(["exec", &run, "--dry-run", "uname", "-a"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "exec failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("dry_run=true"));

    let audit = std::fs::read_to_string(Path::new(&run).join("audit.jsonl")).unwrap();
    assert!(audit.contains("\"kind\":\"action\""));
    assert!(audit.contains("\"kind\":\"effect\""));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn exec_refuses_destructive_and_package_install_commands() {
    let (dir, run) = fresh_run("exec-refuse");
    init_run(&run);
    for blocked in [&["rm", "-rf", "/"][..], &["apk", "add", "curl"][..]] {
        let mut args = vec!["exec", &run];
        args.extend_from_slice(blocked);
        let out = Command::new(bin()).args(&args).output().unwrap();
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("refused"), "stderr was: {stderr}");
    }

    let audit = std::fs::read_to_string(Path::new(&run).join("audit.jsonl")).unwrap();
    assert!(audit.contains("\"kind\":\"refusal\""));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn run_reports_missing_api_key_cleanly() {
    let (dir, run) = fresh_run("run-nokey");
    // The child runs with this empty temp dir as cwd (no `.env` inside).
    std::fs::create_dir_all(&dir).unwrap();
    let out = Command::new(bin())
        .args([
            "run",
            &run,
            "--goal",
            "inspect network",
            "--provider",
            "mistral",
        ])
        // Run from the empty temp dir so the CLI's `.env` auto-load cannot pick
        // up a key from the repo root and mask the missing-key path.
        .current_dir(&dir)
        .env_remove("MISTRAL_API_KEY")
        .env_remove("GENESIS_LLM_API_KEY")
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("MISTRAL_API_KEY"), "stderr was: {stderr}");

    // The abort must be recorded in the audit log, not vanish silently.
    let audit = std::fs::read_to_string(Path::new(&run).join("audit.jsonl")).unwrap();
    assert!(audit.contains(r#""kind":"error""#), "audit was: {audit}");
    assert!(audit.contains("run aborted"), "audit was: {audit}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unknown_command_fails() {
    let out = Command::new(bin()).args(["bogus"]).output().unwrap();
    assert!(!out.status.success());
}

/// Write a live (`ssh` transport) scope.json with the given window into `run`.
fn write_live_scope(run: &str, window_json: &str) {
    let scope = format!(
        r#"{{"mode":"live","targets":["live-host"],"transport":{{"kind":"ssh","host":"live-host","port":22,"user":"operator","key_path":"keys/op","known_hosts_path":"keys/known_hosts"}},"window":{window_json},"command_policy":"allowlist","allowed_commands":["uname","id"],"blocked_commands":[],"high_impact_commands":[],"high_impact_tools":[],"connect_allowlist":[],"max_timeout_secs":10,"max_steps":15,"max_output_bytes":4096,"dry_run":false}}"#
    );
    std::fs::write(Path::new(run).join("scope.json"), scope).unwrap();
}

#[test]
fn ssh_transport_without_window_is_refused_and_audited() {
    let (dir, run) = fresh_run("ssh-no-window");
    init_run(&run);
    // Remove the window key entirely: a windowless live transport must refuse.
    let scope = r#"{"mode":"live","targets":["live-host"],"transport":{"kind":"ssh","host":"live-host","port":22,"user":"operator","key_path":"keys/op","known_hosts_path":"keys/known_hosts"},"command_policy":"allowlist","allowed_commands":["uname"],"blocked_commands":[],"high_impact_commands":[],"high_impact_tools":[],"connect_allowlist":[],"max_timeout_secs":10,"max_steps":15,"max_output_bytes":4096,"dry_run":false}"#;
    std::fs::write(Path::new(&run).join("scope.json"), scope).unwrap();

    let out = Command::new(bin())
        .args(["exec", &run, "uname", "-a"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("refused"), "stderr was: {stderr}");

    let audit = std::fs::read_to_string(Path::new(&run).join("audit.jsonl")).unwrap();
    assert!(
        audit.contains("\"kind\":\"refusal\"") && audit.contains("window"),
        "audit was: {audit}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ssh_transport_outside_window_is_refused_and_audited() {
    let (dir, run) = fresh_run("ssh-expired-window");
    init_run(&run);
    // A window that ended long ago (year 2020): now is outside => refusal.
    write_live_scope(&run, r#"{"start_unix":1577836800,"end_unix":1577840400}"#);

    let out = Command::new(bin())
        .args(["exec", &run, "uname", "-a"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("outside owner authorization window"),
        "stderr was: {stderr}"
    );

    let audit = std::fs::read_to_string(Path::new(&run).join("audit.jsonl")).unwrap();
    assert!(
        audit.contains("\"kind\":\"refusal\"")
            && audit.contains("outside owner authorization window"),
        "audit was: {audit}"
    );

    // `run` must refuse at start too (no LLM key needed to reach the gate).
    let out = Command::new(bin())
        .args(["run", &run, "--goal", "probe"])
        .env_remove("MISTRAL_API_KEY")
        .env_remove("GENESIS_LLM_API_KEY")
        .output()
        .unwrap();
    assert!(!out.status.success());
    let audit = std::fs::read_to_string(Path::new(&run).join("audit.jsonl")).unwrap();
    assert!(audit.contains("refused run start"), "audit was: {audit}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn old_live_ssh_scope_missing_pin_fails_at_load() {
    let (dir, run) = fresh_run("ssh-legacy-no-pin");
    init_run(&run);
    write_live_scope(&run, "null");
    let path = Path::new(&run).join("scope.json");
    let mut config: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    config["transport"]
        .as_object_mut()
        .unwrap()
        .remove("known_hosts_path");
    std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    let error = genesis::scope::Scope::load(&path).unwrap_err();
    assert!(error.to_string().contains("known_hosts_path"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn observe_scope_loading_preserves_redaction_boundary() {
    use std::collections::BTreeSet;

    use genesis::audit::{AuditKind, AuditLog, read_all};
    use genesis::scope::{Scope, ScopeError};
    use genesis::state::{Provenance, State};

    const CANARY: &str = "observe-redaction-fixture.invalid";
    let (invalid_root, invalid) = fresh_run("observe-invalid-scope");
    let invalid_dir = Path::new(&invalid);
    std::fs::create_dir_all(invalid_dir).unwrap();
    write_live_scope(&invalid, "null");
    let scope_path = invalid_dir.join("scope.json");
    let state_path = invalid_dir.join("state.jsonl");
    let audit_path = invalid_dir.join("audit.jsonl");
    let mut valid: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&scope_path).unwrap()).unwrap();
    valid["targets"] = serde_json::json!([CANARY]);
    let mut legacy = valid.clone();
    legacy["transport"]
        .as_object_mut()
        .unwrap()
        .remove("known_hosts_path");
    std::fs::write(&scope_path, serde_json::to_vec(&legacy).unwrap()).unwrap();
    assert!(
        matches!(Scope::load(&scope_path), Err(ScopeError::InvalidTargetTransport(reason))
        if reason == "ssh known_hosts_path is invalid")
    );
    State::open(&state_path)
        .unwrap()
        .add(Provenance::Observed, "state fixture sentinel")
        .unwrap();
    AuditLog::open(&audit_path)
        .unwrap()
        .append(AuditKind::Decision, "audit fixture sentinel")
        .unwrap();
    let before_state = std::fs::read(&state_path).unwrap();
    let before_audit = std::fs::read(&audit_path).unwrap();
    let file_set = || {
        std::fs::read_dir(invalid_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<BTreeSet<_>>()
    };
    let before_files = file_set();
    let output = Command::new(bin())
        .args(["observe", &invalid, CANARY])
        .output()
        .unwrap();
    let actions = read_all(&audit_path)
        .unwrap()
        .iter()
        .filter(|event| event.kind == AuditKind::Action)
        .count();
    assert!(
        !output.status.success(),
        "invalid scope reached the observe fallback with {actions} Action events"
    );
    assert_eq!(actions, 0);
    assert_eq!(std::fs::read(&state_path).unwrap(), before_state);
    assert_eq!(std::fs::read(&audit_path).unwrap(), before_audit);
    assert_eq!(file_set(), before_files);
    assert!(!String::from_utf8_lossy(&output.stdout).contains(CANARY));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(CANARY));
    std::fs::remove_dir_all(invalid_root).unwrap();

    let (bare_root, bare) = fresh_run("observe-bare-directory");
    let bare_dir = Path::new(&bare);
    std::fs::create_dir_all(bare_dir).unwrap();
    let output = Command::new(bin())
        .args(["observe", &bare, "bare fixture"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let events = read_all(&bare_dir.join("audit.jsonl")).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, AuditKind::Action);
    assert_eq!(events[0].detail, "observed e1 as bare fixture");
    std::fs::remove_dir_all(bare_root).unwrap();

    let (valid_root, valid_run) = fresh_run("observe-valid-scope");
    let valid_dir = Path::new(&valid_run);
    std::fs::create_dir_all(valid_dir).unwrap();
    std::fs::write(
        valid_dir.join("scope.json"),
        serde_json::to_vec(&valid).unwrap(),
    )
    .unwrap();
    Scope::load(&valid_dir.join("scope.json")).unwrap();
    let output = Command::new(bin())
        .args(["observe", &valid_run, CANARY])
        .output()
        .unwrap();
    assert!(output.status.success());
    let audit = std::fs::read_to_string(valid_dir.join("audit.jsonl")).unwrap();
    assert!(audit.contains("[REDACTED:target]"));
    assert!(!audit.contains(CANARY));
    std::fs::remove_dir_all(valid_root).unwrap();
}

fn write_scope_with_missing_pin(run: &str) {
    init_run(run);
    let now = genesis::scope::now_unix();
    write_live_scope(
        run,
        &format!(r#"{{"start_unix":{},"end_unix":{}}}"#, now - 60, now + 600),
    );
    let path = Path::new(run).join("scope.json");
    let mut config: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    config["transport"]["host"] = serde_json::json!("127.0.0.1");
    let pin = Path::new(run).join("missing-known-hosts");
    config["transport"]["known_hosts_path"] = serde_json::json!(
        pin.to_str()
            .unwrap()
            .replace(std::path::MAIN_SEPARATOR, "/")
    );
    config["connect_allowlist"] = serde_json::json!(["http://127.0.0.1:8080"]);
    std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
}

fn fresh_run_with_missing_pin(tag: &str) -> (std::path::PathBuf, String) {
    use genesis::scope::{Scope, ScopeError};

    let first_root = std::env::temp_dir();
    let fallback = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let mut first_rejected = false;
    for root in [first_root.as_path(), fallback] {
        let (dir, run) = fresh_run_in(root, tag);
        write_scope_with_missing_pin(&run);
        match Scope::load(&Path::new(&run).join("scope.json")) {
            Ok(_) => {
                if first_root.to_string_lossy().contains(char::is_whitespace) {
                    assert!(
                        dir.parent() == Some(fallback),
                        "FIXTURE_UNREACHABLE: CLI missed the Cargo fallback"
                    );
                    eprintln!("F1A_SPACED_ROOT cli=fallback");
                } else if !first_rejected {
                    assert!(
                        dir.parent() == Some(first_root.as_path()),
                        "FIXTURE_UNREACHABLE: CLI missed the valid first root"
                    );
                }
                return (dir, run);
            }
            Err(ScopeError::InvalidTargetTransport(reason))
                if reason == "ssh known_hosts_path is invalid" =>
            {
                first_rejected |= root == first_root;
                std::fs::remove_dir_all(dir).unwrap();
            }
            Err(error) => panic!("unexpected scope error in missing pin fixture: {error}"),
        }
    }
    panic!("FIXTURE_UNREACHABLE: no fixture directory with a valid absolute SSH pin path");
}

fn assert_pin_refusal(run: &str, output: &std::process::Output) {
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("ssh known_hosts_path must be an existing nonempty file")
    );
    let audit = std::fs::read_to_string(Path::new(run).join("audit.jsonl")).unwrap();
    assert!(
        audit
            .lines()
            .any(|line| line.contains(r#""kind":"refusal""#) && line.contains("known_hosts_path"))
    );
}

#[test]
fn ssh_exec_preflight_refusal_is_audited_in_both_dry_run_settings() {
    for (tag, flags) in [
        ("exec-pin-live", &[][..]),
        ("exec-pin-preview", &["--dry-run"][..]),
    ] {
        let (dir, run) = fresh_run_with_missing_pin(tag);
        let output = Command::new(bin())
            .args(["exec", &run])
            .args(flags)
            .arg("id")
            .output()
            .unwrap();
        assert_pin_refusal(&run, &output);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[cfg(windows)]
    assert_windows_lexical_pin_refusal("exec", "id");
}

#[test]
fn ssh_connect_refuses_missing_pin_after_dry_run_boundary() {
    let (dir, run) = fresh_run_with_missing_pin("connect-pin");
    let url = "http://127.0.0.1:8080/";
    let output = Command::new(bin())
        .args(["connect", &run, "--dry-run", url])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("dry_run=true"));
    let output = Command::new(bin())
        .args(["connect", &run, url])
        .output()
        .unwrap();
    assert_pin_refusal(&run, &output);
    std::fs::remove_dir_all(dir).unwrap();
    #[cfg(windows)]
    assert_windows_lexical_pin_refusal("connect", url);
}

#[cfg(windows)]
fn assert_windows_lexical_pin_refusal(verb: &str, target: &str) {
    let (dir, run) = fresh_run(&format!("{verb}-pin-lexical"));
    write_scope_with_missing_pin(&run);
    let source = dir.join("sentinel.rs");
    let sentinel = dir.join("ssh.exe");
    let marker = dir.join("spawned");
    std::fs::write(
        &source,
        r#"
fn main() {
    let home = std::path::PathBuf::from(std::env::var_os("HOME").unwrap());
    std::fs::write(home.join("spawned"), b"ssh spawned").unwrap();
}
"#,
    )
    .unwrap();
    let compiled = Command::new("rustc")
        .arg(&source)
        .arg("-o")
        .arg(&sentinel)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "sentinel compiler failed: {}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    assert!(
        Command::new(&sentinel)
            .env("HOME", &dir)
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(std::fs::read(&marker).unwrap(), b"ssh spawned");
    std::fs::remove_file(&marker).unwrap();

    let file = Path::new(&run).join("scope.json");
    let mut config: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    for pin in ["/known_hosts", "keys/known_hosts."] {
        config["transport"]["known_hosts_path"] = serde_json::json!(pin);
        std::fs::write(&file, serde_json::to_vec(&config).unwrap()).unwrap();
        for flags in [&[][..], &["--dry-run"][..]] {
            let output = Command::new(bin())
                .args([verb, &run])
                .args(flags)
                .arg(target)
                .env("HOME", &dir)
                .env("PATH", &dir)
                .current_dir(&dir)
                .output()
                .unwrap();
            assert!(!output.status.success());
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains("ssh known_hosts_path is invalid") && !stderr.contains(pin));
            assert_eq!(
                std::fs::metadata(&marker).unwrap_err().kind(),
                std::io::ErrorKind::NotFound
            );
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}
