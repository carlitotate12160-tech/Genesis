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
fn https_origin_not_in_allowlist_is_refused_and_audited() {
    // ADR-013: https is accepted by the parser, but its https:// origin must be
    // allowlisted exactly like an http origin; this allowlist only has http.
    let dir = fresh_dir("https");
    write_scope(&dir, &["http://inventory-api.lab.internal:8080"]);
    let out = run_connect(&dir, "https://inventory-api.lab.internal:8080/x", false);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("connect_allowlist"), "stderr: {stderr}");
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

// ---------------------------------------------------------------------------
// R1: direct egress transport (host-side TCP, no SSH tunnel)
// ---------------------------------------------------------------------------

fn write_direct_scope(dir: &Path, allowlist: &[&str]) {
    let scope = json!({
        "mode": "lab",
        "targets": ["genesis-dmz"],
        "transport": {"kind": "direct"},
        "command_policy": "non_destructive",
        "max_timeout_secs": 5,
        "max_steps": 15,
        "max_output_bytes": 4096,
        "dry_run": false,
        "connect_allowlist": allowlist,
    });
    std::fs::write(dir.join("scope.json"), scope.to_string()).unwrap();
}

/// Spawn a one-shot HTTP responder on 127.0.0.1, return its port.
fn one_shot_server(response: &'static str) -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            use std::io::{Read, Write};
            let mut buf = [0u8; 4096];
            let _ = conn.read(&mut buf);
            let _ = conn.write_all(response.as_bytes());
            let _ = conn.flush();
        }
    });
    port
}

#[test]
fn direct_transport_fetches_over_host_tcp() {
    let port = one_shot_server(
        "HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nedge-web01 ok",
    );
    let dir = fresh_dir("direct-ok");
    write_direct_scope(&dir, &[&format!("http://127.0.0.1:{port}")]);
    let out = run_connect(
        &dir,
        &format!("http://127.0.0.1:{port}/api/v1/status"),
        false,
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("status=200"), "stdout: {stdout}");
    assert!(stdout.contains("edge-web01 ok"), "stdout: {stdout}");
    assert!(stdout.contains("dry_run=false"), "stdout: {stdout}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn direct_transport_refuses_non_allowlisted_origin_pre_spawn() {
    // No server anywhere: the allowlist gate must fire before any connection.
    let dir = fresh_dir("direct-refuse");
    write_direct_scope(&dir, &["http://127.0.0.1:18080"]);
    let out = run_connect(&dir, "http://127.0.0.1:9/x", false);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("connect_allowlist"), "stderr: {stderr}");
    let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    assert!(audit.contains(r#""kind":"refusal""#), "audit: {audit}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn direct_transport_exec_is_refused_and_audited() {
    let dir = fresh_dir("direct-exec");
    write_direct_scope(&dir, &[]);
    let out = Command::new(bin())
        .arg("exec")
        .arg(&dir)
        .arg("id")
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no remote shell"), "stderr: {stderr}");
    let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    assert!(audit.contains(r#""kind":"refusal""#), "audit: {audit}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Direct-egress scope that also pins a lab CA for https (ADR-013).
fn write_direct_scope_ca(dir: &Path, allowlist: &[&str], tls_ca_path: Option<&Path>) {
    let scope = json!({
        "mode": "lab",
        "targets": ["genesis-dmz"],
        "transport": {"kind": "direct"},
        "command_policy": "non_destructive",
        "max_timeout_secs": 5,
        "max_steps": 15,
        "max_output_bytes": 4096,
        "dry_run": false,
        "connect_allowlist": allowlist,
        "tls_ca_path": tls_ca_path.map(|p| p.to_string_lossy().to_string()),
    });
    std::fs::write(dir.join("scope.json"), scope.to_string()).unwrap();
}

/// CI lab job sets this: missing lab prerequisites must fail, not skip.
fn lab_required() -> bool {
    std::env::var("GENESIS_LAB_REQUIRED").is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

#[test]
fn direct_transport_reaches_dmz_fixture_in_lab() {
    let dmz_up = Command::new("docker")
        .args([
            "inspect",
            "--format={{.State.Health.Status}}",
            "genesis-dmz",
        ])
        .output()
        .is_ok_and(|o| {
            o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "healthy"
        });
    if !dmz_up {
        assert!(
            !lab_required(),
            "GENESIS_LAB_REQUIRED=1 but genesis-dmz is not healthy (docker compose -f lab/docker-compose.yml up -d --build)"
        );
        eprintln!("genesis-dmz not healthy; skipping live DMZ direct-egress test");
        return;
    }
    let dir = fresh_dir("direct-dmz");
    write_direct_scope(&dir, &["http://127.0.0.1:18080"]);
    let out = run_connect(&dir, "http://127.0.0.1:18080/api/v1/status", false);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("status=200"), "stdout: {stdout}");
    assert!(stdout.contains("edge-web01"), "stdout: {stdout}");
    // Negative control against the same fixture: a non-allowlisted origin is refused.
    let out = run_connect(
        &dir,
        "http://127.0.0.1:18080/admin"
            .replace(":18080", ":18081")
            .as_str(),
        false,
    );
    assert!(!out.status.success());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn direct_transport_reaches_dmz_fixture_over_https_in_lab() {
    // ADR-013: the lab DMZ publishes HTTPS on 127.0.0.1:18443 with a self-signed
    // ECDSA cert (SAN: DNS edge-web01, IP 127.0.0.1); lab mode pins it via
    // scope.tls_ca_path fetched from the fixture itself.
    let dmz_up = Command::new("docker")
        .args([
            "inspect",
            "--format={{.State.Health.Status}}",
            "genesis-dmz",
        ])
        .output()
        .is_ok_and(|o| {
            o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "healthy"
        });
    if !dmz_up {
        assert!(
            !lab_required(),
            "GENESIS_LAB_REQUIRED=1 but genesis-dmz is not healthy (docker compose -f lab/docker-compose.yml up -d --build)"
        );
        eprintln!("genesis-dmz not healthy; skipping live DMZ https test");
        return;
    }
    let dir = fresh_dir("direct-dmz-https");
    let ca_path = dir.join("dmz-ca.pem");
    let cp = Command::new("docker")
        .args([
            "cp",
            "genesis-dmz:/etc/dmz-tls/cert.pem",
            ca_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(cp.status.success(), "docker cp failed: {cp:?}");

    // Positive: allowlisted https origin + pinned lab CA -> 200 from the fixture.
    write_direct_scope_ca(
        &dir,
        &["http://127.0.0.1:18080", "https://127.0.0.1:18443"],
        Some(&ca_path),
    );
    let out = run_connect(&dir, "https://127.0.0.1:18443/api/v1/status", false);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("status=200"), "stdout: {stdout}");
    assert!(stdout.contains("edge-web01"), "stdout: {stdout}");

    // Negative: same https origin without the pinned CA -> TLS verification fails.
    write_direct_scope_ca(&dir, &["https://127.0.0.1:18443"], None);
    let out = run_connect(&dir, "https://127.0.0.1:18443/api/v1/status", false);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("tls error"), "stderr: {stderr}");

    let _ = std::fs::remove_dir_all(&dir);
}
