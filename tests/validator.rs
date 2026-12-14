//! Integration tests for the validator through real run directories
//! created by the actual binary entrypoint.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::Command;

use genesis::registry::Registry;
use genesis::scope::Scope;
use genesis::state::{Provenance, State};
use genesis::validator::{Action, ValidationError, validate};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_genesis")
}

fn fresh_run(tag: &str) -> (PathBuf, PathBuf) {
    let dir =
        std::env::temp_dir().join(format!("genesis-validator-it-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let run_dir = dir.join("run1");
    let out = Command::new(bin())
        .args(["init", run_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    (dir, run_dir)
}

fn observe(run_dir: &Path, content: &str) -> String {
    let out = Command::new(bin())
        .args(["observe", run_dir.to_str().unwrap(), content])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    stdout.split_whitespace().next().unwrap().to_string()
}

fn exec_proposal(refs: &[String], tool: &str, command: &str, args: &[&str]) -> String {
    let refs_json = refs
        .iter()
        .map(|r| format!("\"{r}\""))
        .collect::<Vec<_>>()
        .join(",");
    let args_json = args
        .iter()
        .map(|a| format!("\"{a}\""))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{{\"hypothesis\":\"h\",\"evidence_refs\":[{refs_json}],\"action\":{{\"action\":\"exec\",\"tool\":\"{tool}\",\"command\":\"{command}\",\"args\":[{args_json}]}},\"expected_effect\":\"e\",\"confidence\":0.9}}"
    )
}

#[test]
fn validator_gates_real_run_dir() {
    let (dir, run_dir) = fresh_run("gate");
    let e1 = observe(&run_dir, "os=alpine");
    let state = State::open(&run_dir.join("state.jsonl")).unwrap();
    let scope = Scope::load(&run_dir.join("scope.json")).unwrap();
    let registry = Registry::lab();

    // A grounded, allowlisted, registered proposal passes.
    let raw = exec_proposal(std::slice::from_ref(&e1), "lab_exec", "uname", &["-a"]);
    let validated = validate(&raw, &state, &registry, &scope).unwrap();
    assert!(matches!(validated.action, Action::Exec { .. }));

    // Unregistered tool is uncallable.
    let raw = exec_proposal(std::slice::from_ref(&e1), "nmap", "uname", &[]);
    assert!(matches!(
        validate(&raw, &state, &registry, &scope),
        Err(ValidationError::UnknownTool(_))
    ));

    // Command outside the allowlist is rejected.
    let raw = exec_proposal(std::slice::from_ref(&e1), "lab_exec", "rm", &["-rf", "/"]);
    assert!(matches!(
        validate(&raw, &state, &registry, &scope),
        Err(ValidationError::Scope(_))
    ));

    // Shell metacharacter in an argument is rejected.
    let raw = exec_proposal(std::slice::from_ref(&e1), "lab_exec", "cat", &["a;id"]);
    assert!(matches!(
        validate(&raw, &state, &registry, &scope),
        Err(ValidationError::Scope(_))
    ));

    // Non-observed evidence cannot ground an action.
    let mut state = State::open(&run_dir.join("state.jsonl")).unwrap();
    let e2 = state.add(Provenance::Assumed, "user=root").unwrap();
    let raw = exec_proposal(&[e2.id], "lab_exec", "uname", &[]);
    assert!(matches!(
        validate(&raw, &state, &registry, &scope),
        Err(ValidationError::NotObserved(_))
    ));

    // stop/ask never execute and need no evidence.
    let stop = "{\"hypothesis\":\"done\",\"evidence_refs\":[],\"action\":{\"action\":\"stop\",\"reason\":\"ok\"},\"expected_effect\":\"report\",\"confidence\":1.0}";
    assert!(validate(stop, &state, &registry, &scope).is_ok());

    let _ = std::fs::remove_dir_all(&dir);
}
