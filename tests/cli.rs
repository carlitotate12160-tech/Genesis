//! Integration tests through the real binary entrypoint (not islands).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_genesis")
}

fn fresh_run(tag: &str) -> (std::path::PathBuf, String) {
    let dir = std::env::temp_dir().join(format!("genesis-cli-test-{}-{tag}", std::process::id()));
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
        .args(["exec", &run, "uname", "-a"])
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
fn exec_refuses_command_outside_allowlist() {
    let (dir, run) = fresh_run("exec-refuse");
    init_run(&run);
    let out = Command::new(bin())
        .args(["exec", &run, "rm", "-rf", "/"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("refused"));

    let audit = std::fs::read_to_string(Path::new(&run).join("audit.jsonl")).unwrap();
    assert!(audit.contains("\"kind\":\"refusal\""));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unknown_command_fails() {
    let out = Command::new(bin()).args(["bogus"]).output().unwrap();
    assert!(!out.status.success());
}
