//! Integration test through the real binary entrypoint (not an island):
//! init -> observe -> show, checking the append-only audit and state logs.

use std::process::Command;

#[test]
fn init_observe_show_roundtrip() {
    let dir = std::env::temp_dir().join(format!("genesis-cli-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let bin = env!("CARGO_BIN_EXE_genesis");
    let run_dir = dir.join("run1");
    let run_dir_str = run_dir.to_str().unwrap().to_string();

    let out = Command::new(bin)
        .args(["init", &run_dir_str])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = Command::new(bin)
        .args(["observe", &run_dir_str, "os=alpine"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "observe failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Audit log: append-only JSONL, decision then action.
    let audit = std::fs::read_to_string(run_dir.join("audit.jsonl")).unwrap();
    let lines: Vec<&str> = audit.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains("\"kind\":\"decision\""));
    assert!(lines[1].contains("\"kind\":\"action\""));

    // State log: observed entry with provenance label.
    let state = std::fs::read_to_string(run_dir.join("state.jsonl")).unwrap();
    assert!(state.contains("\"provenance\":\"observed\""));
    assert!(state.contains("os=alpine"));

    // show prints the entry id through the real binary.
    let out = Command::new(bin)
        .args(["show", &run_dir_str])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("e1"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unknown_command_fails() {
    let bin = env!("CARGO_BIN_EXE_genesis");
    let out = Command::new(bin).args(["bogus"]).output().unwrap();
    assert!(!out.status.success());
}
