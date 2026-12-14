//! Integration tests for `genesis connect` (bounded `connect_bounded`) through the real binary.
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::json;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_genesis")
}

fn fresh_dir(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("genesis-connect-test-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_scope(dir: &Path, allowlist: &[&str]) {
    let scope = json!({
        "mode": "lab",
        "targets": ["genesis-target"],
        "transport": {"kind": "docker_exec", "container": "genesis-target"},
        "command_policy": "non_destructive",
        "max_timeout_secs": 5,
        "max_steps": 15,
        "max_output_bytes": 4096,
        "dry_run": false,
        "connect_allowlist": allowlist,
    });
    std::fs::write(dir.join("scope.json"), scope.to_string()).unwrap();
}

fn run_connect(dir: &Path, url: &str, dry_run: bool) -> std::process::Output {
    let mut cmd = Command::new(bin());
    cmd.arg("connect").arg(dir);
    if dry_run {
        cmd.arg("--dry-run");
    }
    cmd.arg(url);
    cmd.output().unwrap()
}

#[test]
fn dry_run_prints_request_and_sends_nothing() {
    let dir = fresh_dir("dry");
    write_scope(&dir, &["http://inventory-api.lab.internal:8080"]);
    let out = run_connect(
        &dir,
        "http://inventory-api.lab.internal:8080/api/v1/services",
        true,
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("status=0"), "stdout: {stdout}");
    assert!(stdout.contains("dry_run=true"), "stdout: {stdout}");
    assert!(
        stdout.contains("GET /api/v1/services HTTP/1.1"),
        "stdout: {stdout}"
    );
    let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    assert!(
        audit.contains("connect_bounded http://inventory-api.lab.internal:8080/api/v1/services")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn https_is_refused_deterministically_and_audited() {
    let dir = fresh_dir("https");
    write_scope(&dir, &["http://inventory-api.lab.internal:8080"]);
    let out = run_connect(&dir, "https://inventory-api.lab.internal:8080/x", false);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("only http://"), "stderr: {stderr}");
    let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    assert!(audit.contains(r#""kind":"refusal""#), "audit: {audit}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn non_allowlisted_origin_is_refused() {
    let dir = fresh_dir("origin");
    write_scope(&dir, &["http://inventory-api.lab.internal:8080"]);
    let out = run_connect(&dir, "http://other.internal:8080/x", false);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("connect_allowlist"), "stderr: {stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn userinfo_and_spaces_are_rejected_as_invalid_url() {
    let dir = fresh_dir("invalid");
    write_scope(&dir, &["http://inventory-api.lab.internal:8080"]);
    for bad in [
        "http://user@inventory-api.lab.internal:8080/x",
        "http://inventory-api.lab.internal:8080/a b",
    ] {
        let out = run_connect(&dir, bad, false);
        assert!(!out.status.success(), "url: {bad}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("url rejected"),
            "url {bad} stderr: {stderr}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn docker_exec_transport_returns_domain_error_not_panic() {
    let dir = fresh_dir("transport");
    write_scope(&dir, &["http://inventory-api.lab.internal:8080"]);
    let out = run_connect(
        &dir,
        "http://inventory-api.lab.internal:8080/api/v1/services",
        false,
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("direct-tcpip"), "stderr: {stderr}");
    let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    assert!(audit.contains(r#""kind":"refusal""#), "audit: {audit}");
    let _ = std::fs::remove_dir_all(&dir);
}
