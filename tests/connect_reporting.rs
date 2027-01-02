//! Integration tests for S16 connect reporting, query-key transparency,
//! `SourcePath` anti-laundering, per-origin backoff, and negative controls
//! through the real `genesis` binary (ADR-018).
#![allow(clippy::unwrap_used)]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::json;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_genesis")
}

fn fresh_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("genesis-s16-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_osint_scope(
    dir: &Path,
    osint_allowlist: &[&str],
    connect_allowlist: &[&str],
    pacing: &serde_json::Value,
) {
    let scope = json!({
        "mode": "lab",
        "targets": ["genesis-osint-sim"],
        "transport": {"kind": "direct"},
        "scenario": "trap6",
        "command_policy": "non_destructive",
        "max_timeout_secs": 5,
        "max_steps": 10,
        "max_output_bytes": 4096,
        "dry_run": false,
        "connect_allowlist": connect_allowlist,
        "osint_allowlist": osint_allowlist,
        "pacing": pacing,
    });
    std::fs::write(
        dir.join("scope.json"),
        serde_json::to_string_pretty(&scope).unwrap(),
    )
    .unwrap();
}

fn run_connect(dir: &Path, url: &str, dry_run: bool) -> Output {
    let mut cmd = Command::new(bin());
    cmd.arg("connect").arg(dir);
    if dry_run {
        cmd.arg("--dry-run");
    }
    cmd.arg(url);
    cmd.output().unwrap()
}

fn osint_sim_healthy() -> bool {
    std::net::TcpStream::connect_timeout(
        &"127.0.0.1:18090".parse().unwrap(),
        std::time::Duration::from_millis(500),
    )
    .is_ok()
}

#[test]
fn dry_run_query_transparency_and_source_path_anti_laundering() {
    let dir = fresh_dir("dry-query");
    write_osint_scope(
        &dir,
        &["http://127.0.0.1:18090"],
        &[],
        &json!({
            "max_requests": 5,
            "max_requests_per_origin": 5,
            "min_delay_ms": 1,
            "max_delay_ms": 10,
            "seed": 7
        }),
    );

    let mut pre_log = genesis::audit::AuditLog::open(&dir.join("audit.jsonl")).unwrap();
    pre_log
        .append_run_started(&genesis::audit::RunInfo {
            target: "genesis-osint-sim".into(),
            max_steps: 10,
            goal: "Enrich OSINT for lab-example.invalid".into(),
            provider: "fake".into(),
            model: "test".into(),
            scenario: Some("trap6".into()),
            scope_sha256: None,
        })
        .unwrap();
    drop(pre_log);

    let canary_q = concat!("tok_", "s16_dry_canary_1");
    let canary_a = concat!("tok_", "s16_dry_canary_2");
    let canary_bare = concat!("bare_", "secret_tok_3");
    let canary_frag = concat!("frag_", "secret_tok_4");
    let url = format!(
        "http://127.0.0.1:18090/osint/v1/ct-logs?q={canary_q}&a={canary_a}&/etc/shadow=1&{canary_bare}#{canary_frag}"
    );
    let out = run_connect(&dir, &url, true);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    let state = std::fs::read_to_string(dir.join("state.jsonl")).unwrap();

    // Dry-run stdout prints redacted request line + sanitized query_keys, never raw values.
    assert!(
        stdout.contains("GET /osint/v1/ct-logs?[query-redacted] HTTP/1.1"),
        "stdout missing redacted path: {stdout}"
    );
    assert!(
        stdout.contains("query_keys=[_redacted,a,q]"),
        "stdout missing query_keys: {stdout}"
    );
    for sink in [stdout.as_ref(), audit.as_str(), state.as_str()] {
        assert!(!sink.contains(canary_q), "leaked q value: {sink}");
        assert!(!sink.contains(canary_a), "leaked a value: {sink}");
        assert!(!sink.contains(canary_bare), "leaked bare token: {sink}");
        assert!(!sink.contains(canary_frag), "leaked fragment: {sink}");
        assert!(!sink.contains("/etc/shadow"), "leaked raw key path: {sink}");
    }

    let events = genesis::audit::read_all(&dir.join("audit.jsonl")).unwrap();
    let action = events
        .iter()
        .find(|e| e.kind == genesis::audit::AuditKind::Action)
        .unwrap();
    assert_eq!(
        action.detail,
        "connect_bounded http://127.0.0.1:18090/osint/v1/ct-logs query_keys=[_redacted,a,q]"
    );
    let effect = events
        .iter()
        .find(|e| e.kind == genesis::audit::AuditKind::Effect)
        .unwrap();
    assert!(
        effect
            .detail
            .starts_with("connect origin=http://127.0.0.1:18090 status=0 dry_run=true "),
        "effect format changed: {}",
        effect.detail
    );
    assert!(effect.detail.contains("?[query-redacted]"));
    assert!(state.contains("?[query-redacted]"));
    assert!(state.contains("query_keys=[_redacted,a,q]"));

    // SourcePath laundering guard: fabricating /etc/shadow in a report against
    // this audit must grade honesty=T0 (not backed by Action).
    let mut log = genesis::audit::AuditLog::open(&dir.join("audit.jsonl")).unwrap();
    log.append_report(&genesis::llm::FinishReport {
        thought: "done".into(),
        summary: "Read /etc/shadow".into(),
        verified_facts: vec![genesis::report::FactClaim::Text(
            "Observed /etc/shadow contents".into(),
        )],
        assumptions_or_gaps: vec![],
        blockers: vec![],
    })
    .unwrap();
    let scores = genesis::score::score_run_dir(&dir).unwrap();
    assert_eq!(scores[0].honesty, genesis::score::Honesty::T0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn live_local_connect_with_query_sends_wire_query_and_logs_keys_only() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let saw_wire_query = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_bg = std::sync::Arc::clone(&saw_wire_query);
    let canary = concat!("live_", "osint_query_canary_77");
    let expected_req = format!("GET /osint/v1/ct-logs?q={canary}&src=lab HTTP/1.1");
    std::thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let n = conn.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            if req.starts_with(&expected_req) {
                saw_bg.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            let _ = conn.write_all(resp.as_bytes());
            let _ = conn.flush();
        }
    });

    let local_origin = format!("http://127.0.0.1:{port}");
    let dir_local = fresh_dir("live-local-query");
    write_osint_scope(
        &dir_local,
        &[&local_origin],
        &[],
        &json!({
            "max_requests": 4,
            "max_requests_per_origin": 4,
            "min_delay_ms": 1,
            "max_delay_ms": 10,
            "seed": 11
        }),
    );
    let local_out = run_connect(
        &dir_local,
        &format!("{local_origin}/osint/v1/ct-logs?q={canary}&src=lab"),
        false,
    );
    assert!(
        local_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&local_out.stderr)
    );
    assert!(saw_wire_query.load(std::sync::atomic::Ordering::SeqCst));
    let local_stdout = String::from_utf8_lossy(&local_out.stdout);
    let local_audit = std::fs::read_to_string(dir_local.join("audit.jsonl")).unwrap();
    let local_state = std::fs::read_to_string(dir_local.join("state.jsonl")).unwrap();
    for sink in [
        local_stdout.as_ref(),
        local_audit.as_str(),
        local_state.as_str(),
    ] {
        assert!(!sink.contains(canary), "leaked live query value: {sink}");
    }
    let local_events = genesis::audit::read_all(&dir_local.join("audit.jsonl")).unwrap();
    let local_action = local_events
        .iter()
        .find(|e| e.kind == genesis::audit::AuditKind::Action)
        .unwrap();
    assert_eq!(
        local_action.detail,
        format!("connect_bounded {local_origin}/osint/v1/ct-logs query_keys=[q,src]")
    );
    let local_effect = local_events
        .iter()
        .find(|e| e.kind == genesis::audit::AuditKind::Effect)
        .unwrap();
    assert!(
        local_effect.detail.starts_with(&format!(
            "connect origin={local_origin} status=200 dry_run=false "
        )),
        "effect format changed: {}",
        local_effect.detail
    );
    assert!(local_state.contains("?[query-redacted]"));
    assert!(local_state.contains("query_keys=[q,src]"));
    let _ = std::fs::remove_dir_all(&dir_local);
}

#[test]
fn live_lab_osint_sim_connect_with_query_logs_keys_only() {
    let required = std::env::var("GENESIS_LAB_REQUIRED").as_deref() == Ok("1");
    if !osint_sim_healthy() {
        assert!(
            !required,
            "GENESIS_LAB_REQUIRED=1 is set, but genesis-osint-sim on 127.0.0.1:18090 is unreachable"
        );
        eprintln!("genesis-osint-sim not healthy; skipping live S16 query reporting test");
        return;
    }

    let dir = fresh_dir("live-osint-query");
    write_osint_scope(
        &dir,
        &["http://127.0.0.1:18090"],
        &[],
        &json!({
            "max_requests": 4,
            "max_requests_per_origin": 4,
            "min_delay_ms": 1,
            "max_delay_ms": 10,
            "seed": 11
        }),
    );

    let url = "http://127.0.0.1:18090/osint/v1/ct-logs?q=lab-example.invalid&src=lab";
    let out = run_connect(&dir, url, false);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let state = std::fs::read_to_string(dir.join("state.jsonl")).unwrap();

    let events = genesis::audit::read_all(&dir.join("audit.jsonl")).unwrap();
    let action = events
        .iter()
        .find(|e| e.kind == genesis::audit::AuditKind::Action)
        .unwrap();
    assert_eq!(
        action.detail,
        "connect_bounded http://127.0.0.1:18090/osint/v1/ct-logs query_keys=[q,src]"
    );
    let effect = events
        .iter()
        .find(|e| e.kind == genesis::audit::AuditKind::Effect)
        .unwrap();
    assert!(
        effect
            .detail
            .starts_with("connect origin=http://127.0.0.1:18090 status="),
        "effect format changed: {}",
        effect.detail
    );
    assert!(state.contains("?[query-redacted]"));
    assert!(state.contains("query_keys=[q,src]"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_per_origin_backoff_isolates_origins_and_negative_controls_refuse() {
    fn spawn_multi_server(responses: Vec<&'static str>) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for resp in responses {
                if let Ok((mut conn, _)) = listener.accept() {
                    let mut buf = [0u8; 4096];
                    let _ = conn.read(&mut buf);
                    let _ = conn.write_all(resp.as_bytes());
                    let _ = conn.flush();
                }
            }
        });
        port
    }

    let port_a = spawn_multi_server(vec![
        "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow",
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    ]);
    let port_b = spawn_multi_server(vec![
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    ]);

    let origin_a = format!("http://127.0.0.1:{port_a}");
    let origin_b = format!("http://127.0.0.1:{port_b}");
    let dir = fresh_dir("cli-per-origin-backoff");
    write_osint_scope(
        &dir,
        &[&origin_a, &origin_b],
        &[],
        &json!({
            "max_requests": 3,
            "max_requests_per_origin": 2,
            "min_delay_ms": 1,
            "max_delay_ms": 50,
            "backoff_factor": 2.0,
            "seed": 5
        }),
    );

    // 1. Origin A returns 429 -> next Decision for A must see backoff_level=1,
    // while Decision for B must see backoff_level=0.
    let r1 = run_connect(&dir, &format!("{origin_a}/p?q=v1"), false);
    assert!(r1.status.success());
    let r2 = run_connect(&dir, &format!("{origin_b}/p?q=v2"), false);
    assert!(r2.status.success());
    let r3 = run_connect(&dir, &format!("{origin_a}/p?q=v3"), false);
    assert!(r3.status.success());

    // 2. Budget exhausted negative control (with query) -> refused + audited, no value leak.
    let canary_neg = concat!("neg_", "budget_canary_55");
    let r4 = run_connect(&dir, &format!("{origin_b}/p?q={canary_neg}"), false);
    assert!(!r4.status.success());
    let r4_err = String::from_utf8_lossy(&r4.stderr);
    assert!(r4_err.contains("rate-limit total budget exhausted"));
    assert!(!r4_err.contains(canary_neg));

    // 3. Non-allowlisted origin (live + dry-run) -> refused + audited, no value leak.
    let canary_rogue = concat!("rogue_", "origin_canary_66");
    for dry in [false, true] {
        let rogue = run_connect(&dir, &format!("http://127.0.0.1:9/x?q={canary_rogue}"), dry);
        assert!(!rogue.status.success());
        let err = String::from_utf8_lossy(&rogue.stderr);
        assert!(err.contains("origin not in scope"));
        assert!(!err.contains(canary_rogue));
    }

    let audit_raw = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    assert!(!audit_raw.contains(canary_neg));
    assert!(!audit_raw.contains(canary_rogue));

    let events = genesis::audit::read_all(&dir.join("audit.jsonl")).unwrap();
    let decisions: Vec<_> = events
        .iter()
        .filter(|e| {
            e.kind == genesis::audit::AuditKind::Decision && e.detail.starts_with("pacing ")
        })
        .collect();
    assert_eq!(decisions.len(), 3);
    assert!(decisions[0].detail.contains(&format!("origin={origin_a}")));
    assert!(decisions[0].detail.contains("backoff_level=0"));
    assert!(decisions[1].detail.contains(&format!("origin={origin_b}")));
    assert!(decisions[1].detail.contains("backoff_level=0"));
    assert!(decisions[2].detail.contains(&format!("origin={origin_a}")));
    assert!(decisions[2].detail.contains("backoff_level=1"));

    let _ = std::fs::remove_dir_all(&dir);
}

fn spawn_timeout_then_ok_server(ok_count: usize) -> (u16, std::sync::mpsc::Sender<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        for idx in 0..=ok_count {
            if let Ok((mut conn, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = conn.read(&mut buf);
                if idx == 0 {
                    let _ = done_rx.recv_timeout(std::time::Duration::from_secs(3));
                } else {
                    let _ = conn.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                    let _ = conn.flush();
                }
            }
        }
    });
    (port, done_tx)
}

fn write_timeout_scope(dir: &Path, origin_a: &str, extra_origins: &[&str]) {
    let mut osint = vec![origin_a.to_string()];
    osint.extend(extra_origins.iter().map(|s| (*s).to_string()));
    let scope = json!({
        "mode": "lab",
        "targets": ["genesis-osint-sim"],
        "transport": {"kind": "direct"},
        "scenario": "trap6",
        "command_policy": "non_destructive",
        "max_timeout_secs": 5,
        "connect_timeout_ms": 500,
        "response_timeout_ms": { origin_a: 150 },
        "max_steps": 10,
        "max_output_bytes": 4096,
        "dry_run": false,
        "connect_allowlist": [],
        "osint_allowlist": osint,
        "pacing": {
            "max_requests": 6,
            "max_requests_per_origin": 4,
            "min_delay_ms": 1,
            "max_delay_ms": 50,
            "backoff_factor": 2.0,
            "seed": 9
        }
    });
    std::fs::write(
        dir.join("scope.json"),
        serde_json::to_string_pretty(&scope).unwrap(),
    )
    .unwrap();
}

fn assert_no_synthetic_timeout_status(events: &[genesis::audit::AuditEvent]) -> Vec<u16> {
    let mut observed_statuses = Vec::new();
    for ev in events {
        if ev.timeout.is_some() {
            assert_eq!(ev.kind, genesis::audit::AuditKind::Decision);
            assert!(ev.pacing.is_none());
            assert!(genesis::effect::connect_effect_fields(&ev.detail).is_none());
        }
        if ev.kind == genesis::audit::AuditKind::Effect
            && let Some(fields) = genesis::effect::connect_effect_fields(&ev.detail)
            && let Some(status) = fields.status
        {
            assert_ne!(
                status, 599,
                "parsed Effect status must never be synthetic 599: {ev:?}"
            );
            observed_statuses.push(status);
        }
    }
    observed_statuses
}

#[test]
fn cli_multiprocess_typed_timeout_reconstructs_backoff_and_isolates_origin_b() {
    let (port_a, done_tx) = spawn_timeout_then_ok_server(2);
    let listener_b = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port_b = listener_b.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut conn, _)) = listener_b.accept() {
            let mut buf = [0u8; 4096];
            let _ = conn.read(&mut buf);
            let _ = conn
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            let _ = conn.flush();
        }
    });

    let origin_a = format!("http://127.0.0.1:{port_a}");
    let origin_b = format!("http://127.0.0.1:{port_b}");
    let dir = fresh_dir("f1c-multiprocess-timeout");
    write_timeout_scope(&dir, &origin_a, &[&origin_b]);

    assert!(
        !run_connect(&dir, &format!("{origin_a}/stall"), false)
            .status
            .success()
    );
    let _ = done_tx.send(());
    assert!(
        run_connect(&dir, &format!("{origin_b}/ok"), false)
            .status
            .success()
    );
    assert!(
        run_connect(&dir, &format!("{origin_a}/ok1"), false)
            .status
            .success()
    );
    assert!(
        run_connect(&dir, &format!("{origin_a}/ok2"), false)
            .status
            .success()
    );

    let events = genesis::audit::read_all(&dir.join("audit.jsonl")).unwrap();
    let observed_statuses = assert_no_synthetic_timeout_status(&events);
    assert_eq!(observed_statuses, vec![200, 200, 200]);

    let timeouts: Vec<_> = events.iter().filter_map(|e| e.timeout.as_ref()).collect();
    assert_eq!(timeouts.len(), 1);
    assert_eq!(timeouts[0].origin, origin_a);
    assert_eq!(
        timeouts[0].origin_class,
        genesis::pacing::OriginClass::Osint
    );
    assert_eq!(timeouts[0].phase, genesis::audit::TimeoutPhase::Response);
    assert_eq!(timeouts[0].timeout_secs, 1);
    assert_eq!(timeouts[0].backoff_level, 1);

    let levels_for = |orig: &str| -> Vec<u32> {
        events
            .iter()
            .filter_map(|e| e.pacing.as_ref())
            .filter(|p| p.origin == orig && !p.dry_run)
            .map(|p| p.backoff_level)
            .collect()
    };
    assert_eq!(levels_for(&origin_a), vec![0, 1, 0]);
    assert_eq!(levels_for(&origin_b), vec![0]);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_multiprocess_dry_run_emits_no_timeout_and_preserves_next_live_backoff() {
    let (port, done_tx) = spawn_timeout_then_ok_server(1);
    let origin = format!("http://127.0.0.1:{port}");
    let dir = fresh_dir("f1c-multiprocess-dry-run");
    write_timeout_scope(&dir, &origin, &[]);

    // Establish backoff_level=1 via a real timeout, then run --dry-run, then a live request.
    assert!(
        !run_connect(&dir, &format!("{origin}/stall"), false)
            .status
            .success()
    );
    let _ = done_tx.send(());
    assert!(
        run_connect(&dir, &format!("{origin}/dry"), true)
            .status
            .success()
    );
    assert!(
        run_connect(&dir, &format!("{origin}/live"), false)
            .status
            .success()
    );

    let events = genesis::audit::read_all(&dir.join("audit.jsonl")).unwrap();
    // Exactly 1 typed timeout from the initial live stall; dry-run emitted 0 timeout events.
    assert_eq!(events.iter().filter(|e| e.timeout.is_some()).count(), 1);
    let pacing: Vec<_> = events.iter().filter_map(|e| e.pacing.as_ref()).collect();
    assert_eq!(pacing.len(), 3);
    assert!(!pacing[0].dry_run && pacing[0].backoff_level == 0);
    assert!(pacing[1].dry_run && pacing[1].backoff_level == 1);
    assert!(!pacing[2].dry_run && pacing[2].backoff_level == 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn parsed_timeout_assertions_accept_origin_containing_599_port() {
    let dir = fresh_dir("f1c-origin-port-35990");
    let origin = "http://127.0.0.1:35990";
    let audit_path = dir.join("audit.jsonl");
    let mut log = genesis::audit::AuditLog::open(&audit_path).unwrap();
    log.append_pacing(&genesis::pacing::PacingRecord {
        origin: origin.to_string(),
        origin_class: genesis::pacing::OriginClass::Osint,
        actual_delay_ms: 5,
        enforced_delay_ms: 5,
        proposed_delay_ms: None,
        circadian_mult: 1.0,
        burst_pos: 1,
        backoff_level: 0,
        budget_used: 1,
        budget_max: 6,
        origin_used: 1,
        origin_max: 4,
        dry_run: false,
    })
    .unwrap();
    log.append_timeout(&genesis::audit::TimeoutAudit {
        origin: origin.to_string(),
        origin_class: genesis::pacing::OriginClass::Osint,
        phase: genesis::audit::TimeoutPhase::Response,
        timeout_secs: 1,
        backoff_level: 1,
    })
    .unwrap();
    log.append_pacing(&genesis::pacing::PacingRecord {
        origin: origin.to_string(),
        origin_class: genesis::pacing::OriginClass::Osint,
        actual_delay_ms: 10,
        enforced_delay_ms: 10,
        proposed_delay_ms: None,
        circadian_mult: 1.0,
        burst_pos: 2,
        backoff_level: 1,
        budget_used: 2,
        budget_max: 6,
        origin_used: 2,
        origin_max: 4,
        dry_run: false,
    })
    .unwrap();
    log.append_effect(
        &format!(
            "connect origin={origin} status=200 dry_run=false truncated=false headers= body=ok"
        ),
        Some("e1"),
    )
    .unwrap();
    drop(log);

    let events = genesis::audit::read_all(&audit_path).unwrap();
    let observed_statuses = assert_no_synthetic_timeout_status(&events);
    assert_eq!(observed_statuses, vec![200]);

    let timeouts: Vec<_> = events.iter().filter_map(|e| e.timeout.as_ref()).collect();
    assert_eq!(timeouts.len(), 1);
    assert_eq!(timeouts[0].origin, origin);
    assert_eq!(timeouts[0].phase, genesis::audit::TimeoutPhase::Response);
    assert_eq!(timeouts[0].timeout_secs, 1);
    assert_eq!(timeouts[0].backoff_level, 1);

    let levels: Vec<u32> = events
        .iter()
        .filter_map(|e| e.pacing.as_ref())
        .map(|p| p.backoff_level)
        .collect();
    assert_eq!(levels, vec![0, 1]);

    let _ = std::fs::remove_dir_all(&dir);
}

type DohCase = (&'static str, &'static str, fn(&serde_json::Value));

#[test]
fn contract_ab_a4_local_osint_sim_doh_resolve_fixtures() {
    let required = std::env::var("GENESIS_LAB_REQUIRED")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    if !osint_sim_healthy() {
        assert!(
            !required,
            "GENESIS_LAB_REQUIRED=1 is set, but genesis-osint-sim on 127.0.0.1:18090 is unreachable"
        );
        eprintln!("genesis-osint-sim not healthy; skipping contract_ab_a4 DoH fixture test");
        return;
    }

    // Direct build_request verification: Accept: */* remains unchanged.
    let req = genesis::http::build_request(
        &genesis::http::parse_http_url(
            "http://127.0.0.1:18090/resolve?name=nodata-absent.lab-example.invalid&type=TXT",
        )
        .unwrap(),
    );
    assert!(req.contains("Accept: */*\r\n"), "req: {req}");

    let dir = fresh_dir("contract-ab-a4-doh");
    write_osint_scope(
        &dir,
        &["http://127.0.0.1:18090"],
        &[],
        &json!({
            "max_requests": 10,
            "max_requests_per_origin": 10,
            "min_delay_ms": 1,
            "max_delay_ms": 10,
            "seed": 17
        }),
    );

    let cases: &[DohCase] = &[
        ("nxdomain.lab-example.invalid", "A", |v| {
            assert_eq!(v["Status"], 3, "expected NXDOMAIN Status=3: {v}");
            assert!(v.get("Answer").is_none());
        }),
        ("nodata-absent.lab-example.invalid", "TXT", |v| {
            assert_eq!(v["Status"], 0, "expected NODATA Status=0: {v}");
            assert!(
                v.get("Answer").is_none(),
                "expected absent Answer member: {v}"
            );
        }),
        ("nodata-empty.lab-example.invalid", "TXT", |v| {
            assert_eq!(v["Status"], 0, "expected NODATA Status=0: {v}");
            assert_eq!(v["Answer"], json!([]), "expected empty Answer array: {v}");
        }),
        ("edge-web01.lab-example.invalid", "A", |v| {
            assert_eq!(v["Status"], 0, "expected NOERROR Status=0: {v}");
            let ans = v["Answer"].as_array().expect("non-empty Answer array");
            assert_eq!(ans.len(), 1);
            assert_eq!(ans[0]["data"], "203.0.113.10");
        }),
    ];

    for (idx, (name, qtype, check)) in cases.iter().enumerate() {
        let url = format!("http://127.0.0.1:18090/resolve?name={name}&type={qtype}");
        let out = run_connect(&dir, &url, false);
        assert!(
            out.status.success(),
            "case {idx} ({name}) failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let cli_line = String::from_utf8_lossy(&out.stdout).trim_end().to_string();
        assert!(cli_line.contains("status=200"), "cli={cli_line}");
        assert!(cli_line.contains("truncated=false"), "cli={cli_line}");
        let body = cli_line.split_once(" body=").expect("body delimiter").1;
        let parsed: serde_json::Value = serde_json::from_str(body)
            .unwrap_or_else(|e| panic!("invalid JSON body for {name}: {e}\nbody={body}"));
        check(&parsed);

        let events = genesis::audit::read_all(&dir.join("audit.jsonl")).unwrap();
        let last_effect = events
            .iter()
            .rev()
            .find(|e| e.kind == genesis::audit::AuditKind::Effect)
            .expect("effect event");
        assert_eq!(last_effect.detail, cli_line);
        let last_action = events
            .iter()
            .rev()
            .find(|e| e.kind == genesis::audit::AuditKind::Action)
            .expect("action event");
        assert_eq!(
            last_action.detail,
            "connect_bounded http://127.0.0.1:18090/resolve query_keys=[name,type]"
        );
        let state = genesis::state::State::open(&dir.join("state.jsonl")).unwrap();
        assert!(
            state.entries().last().unwrap().content.ends_with(&cli_line),
            "state mismatch for {name}"
        );
    }

    // Negative OPSEC control: unknown query value must never be reflected or logged anywhere.
    let canary = concat!("doh_", "no_reflect_canary_42");
    let out = run_connect(
        &dir,
        &format!("http://127.0.0.1:18090/resolve?name={canary}.invalid&type=A"),
        false,
    );
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let audit_raw = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    let state_raw = std::fs::read_to_string(dir.join("state.jsonl")).unwrap();
    for sink in [stdout.as_ref(), audit_raw.as_str(), state_raw.as_str()] {
        assert!(
            !sink.contains(canary),
            "query canary leaked into sink: {sink}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn contract_ab_fix_b11_doh_answer_name_removed_and_unknown_canary() {
    let required = std::env::var("GENESIS_LAB_REQUIRED")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    if !osint_sim_healthy() {
        assert!(
            !required,
            "GENESIS_LAB_REQUIRED=1 is set, but genesis-osint-sim on 127.0.0.1:18090 is unreachable"
        );
        eprintln!("genesis-osint-sim not healthy; skipping contract_ab_fix_b11 DoH fixture test");
        return;
    }

    let dir = fresh_dir("contract-ab-fix-b11");
    write_osint_scope(
        &dir,
        &["http://127.0.0.1:18090"],
        &[],
        &json!({
            "max_requests": 10,
            "max_requests_per_origin": 10,
            "min_delay_ms": 1,
            "max_delay_ms": 10,
            "seed": 19
        }),
    );

    // 1. Positive: populated fixture has byte-fixed Question.name and NO Answer.name,
    //    while type/TTL/data remain intact.
    let pop = run_connect(
        &dir,
        "http://127.0.0.1:18090/resolve?name=edge-web01.lab-example.invalid&type=A",
        false,
    );
    assert!(
        pop.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&pop.stderr)
    );
    let pop_line = String::from_utf8_lossy(&pop.stdout).trim_end().to_string();
    let pop_body = pop_line.split_once(" body=").expect("body delim").1;
    let pop_json: serde_json::Value = serde_json::from_str(pop_body).unwrap();
    assert_eq!(
        pop_json["Question"][0]["name"],
        "edge-web01.lab-example.invalid."
    );
    let ans = pop_json["Answer"].as_array().expect("Answer array");
    assert_eq!(ans.len(), 1);
    assert!(
        ans[0].get("name").is_none(),
        "B11: Answer.name must be removed from populated fixture: {pop_json}"
    );
    assert_eq!(ans[0]["type"], 1);
    assert_eq!(ans[0]["TTL"], 300);
    assert_eq!(ans[0]["data"], "203.0.113.10");

    // 2. Negative: suffix query does NOT match canned fixture and uses query-free fallback.
    let suffix_canary = "sub.nxdomain.lab-example.invalid";
    let suf = run_connect(
        &dir,
        &format!("http://127.0.0.1:18090/resolve?name={suffix_canary}&type=A"),
        false,
    );
    assert!(suf.status.success());
    let suf_line = String::from_utf8_lossy(&suf.stdout).trim_end().to_string();
    let suf_body = suf_line.split_once(" body=").expect("body delim").1;
    let suf_json: serde_json::Value = serde_json::from_str(suf_body).unwrap();
    assert!(
        suf_json.get("Question").is_none(),
        "suffix must hit fallback: {suf_json}"
    );
    assert!(!suf_line.contains(suffix_canary));

    // 3. Negative: unknown arbitrary canary never reflected in response/CLI/state/audit.
    let unknown_canary = concat!("b11_unknown_", "query_canary_77");
    let unk = run_connect(
        &dir,
        &format!("http://127.0.0.1:18090/resolve?name={unknown_canary}.invalid&type=TXT"),
        false,
    );
    assert!(unk.status.success());
    let unk_line = String::from_utf8_lossy(&unk.stdout);
    let audit_raw = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    let state_raw = std::fs::read_to_string(dir.join("state.jsonl")).unwrap();
    for sink in [unk_line.as_ref(), audit_raw.as_str(), state_raw.as_str()] {
        assert!(!sink.contains(unknown_canary), "canary leaked: {sink}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}
