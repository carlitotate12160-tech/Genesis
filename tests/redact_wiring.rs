//! Integration test: invariant 6 wiring — secrets are redacted before they
//! reach audit.jsonl, state.jsonl, or the LLM wire context (ADR-007).
#![allow(clippy::unwrap_used)]

use std::cell::RefCell;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;

use genesis::audit::{AuditKind, AuditLog, read_all as read_audit_all};
use genesis::connect::{ConnectError, ConnectOutcome, ConnectRunner};
use genesis::exec::{ExecError, ExecOutcome};
use genesis::llm::{ChatMessage, FinishReport, LlmClient, LlmError};
use genesis::origin::OriginBindingTable;
use genesis::reasoner::{CommandRunner, RunContext, RunMeta, run_loop};
use genesis::redact::RedactingLlm;
use genesis::registry::Registry;
use genesis::scope::Scope;
use genesis::state::{Provenance, State};

// Test-only fake credentials, assembled from fragments at compile time so the
// full literal never appears in source (gitleaks CI gate). NOT real secrets.
fn fake_password() -> String {
    concat!("hunter", "2").to_string() // gitleaks:allow
}

fn fake_jwt() -> String {
    concat!(
        "eyJhbGciOiJIUzI1NiJ9.",        // gitleaks:allow
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0.", // gitleaks:allow
        "SflKxwRJSMeKKF2QT4"            // gitleaks:allow
    )
    .to_string()
}

fn fake_aws_key_id() -> String {
    concat!("AKIA", "IOSFODNN7EXAMPLE").to_string() // gitleaks:allow
}

fn fake_cookie_val() -> String {
    concat!("0123456789abcdef", "0123456789abcdef").to_string()
}

#[test]
fn state_and_audit_redact_secrets_before_persisting() {
    let dir = std::env::temp_dir().join(format!("genesis-redact-audit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let password = fake_password();
    let aws = fake_aws_key_id();
    let jwt = fake_jwt();

    let mut state = State::open(&dir.join("state.jsonl")).unwrap();
    let e = state
        .add(
            Provenance::Observed,
            &format!("config: PASSWORD={password}"),
        )
        .unwrap();
    assert!(!e.content.contains(&password));
    assert!(e.content.contains("[REDACTED:password]"));

    let mut audit = AuditLog::open(&dir.join("audit.jsonl")).unwrap();
    audit
        .append(
            AuditKind::Effect,
            &format!("stdout=PASSWORD={password}\nkey={aws}"),
        )
        .unwrap();
    let report = FinishReport {
        thought: "t".into(),
        summary: format!("found jwt {jwt}"),
        verified_facts: vec![
            format!("password={password} observed").into(),
            // Structured claim: a secret-shaped string inside evidence_refs
            // must be redacted too, while a valid id like "e2" passes through
            // (CodeRabbit PR #36).
            genesis::report::FactClaim::Refs(genesis::report::RefFact {
                claim: "ops-jump01 observed".into(),
                evidence_refs: vec!["e2".to_string(), format!("PASSWORD={password}")],
            }),
        ],
        assumptions_or_gaps: vec![],
        blockers: vec![],
    };
    audit.append_report(&report).unwrap();

    let raw = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    assert!(!raw.contains(&password), "raw={raw}");
    assert!(!raw.contains(&aws));
    assert!(!raw.contains(&jwt));
    assert!(raw.contains("[REDACTED:password]"));
    assert!(raw.contains("[REDACTED:aws-access-key-id]"));
    assert!(raw.contains("[REDACTED:jwt]"));
    assert!(raw.contains("[redacted x"));

    // Structured evidence_refs are redacted per-entry; valid ids survive.
    let report_line = raw
        .lines()
        .find(|l| l.contains("\"kind\":\"report\""))
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(report_line).unwrap();
    let refs = v["report"]["verified_facts"][1]["evidence_refs"]
        .as_array()
        .unwrap();
    assert_eq!(refs[0].as_str().unwrap(), "e2");
    assert_eq!(refs[1].as_str().unwrap(), "PASSWORD=[REDACTED:password]");

    let state_raw = std::fs::read_to_string(dir.join("state.jsonl")).unwrap();
    assert!(!state_raw.contains(&password));
    let _ = std::fs::remove_dir_all(&dir);
}

struct SecretRunner;

impl CommandRunner for SecretRunner {
    fn run(
        &self,
        program: &str,
        _args: &[String],
        dry_run: bool,
    ) -> Result<ExecOutcome, ExecError> {
        Ok(ExecOutcome {
            command: program.to_string(),
            exit_code: 0,
            stdout: format!("PASSWORD={}\n", fake_password()),
            stderr: String::new(),
            dry_run,
            timed_out: false,
            truncated: false,
        })
    }
}

struct FakeConnector;

impl ConnectRunner for FakeConnector {
    fn origin_policy(&self) -> Option<&genesis::origin::OriginPolicy> {
        None
    }

    fn connect(
        &self,
        url: &str,
        dry_run: bool,
        _origin_bindings: &mut OriginBindingTable,
    ) -> Result<ConnectOutcome, ConnectError> {
        Ok(ConnectOutcome {
            url: url.to_string(),
            final_url: url.to_string(),
            origin: "http://fake.internal:80".to_string(),
            hops: Vec::new(),
            status: 200,
            status_line: "HTTP/1.1 200 OK".to_string(),
            headers: "Content-Type: text/plain".to_string(),
            body: "ok".to_string(),
            truncated: false,
            dry_run,
            peer_addr: None,
            binding_evidence_ids: Vec::new(),
        })
    }
}

struct CapturingLlm {
    replies: RefCell<Vec<String>>,
    seen: RefCell<Vec<String>>,
}

impl LlmClient for CapturingLlm {
    fn complete(&self, messages: &[ChatMessage]) -> Result<String, LlmError> {
        for m in messages {
            self.seen
                .borrow_mut()
                .push(format!("{}:{}", m.role, m.content));
        }
        let mut replies = self.replies.borrow_mut();
        if replies.is_empty() {
            return Err(LlmError::EmptyResponse);
        }
        Ok(replies.remove(0))
    }
}

#[test]
fn run_loop_never_sends_secrets_to_llm_or_audit() {
    let dir = std::env::temp_dir().join(format!("genesis-redact-loop-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let password = fake_password();
    let scope = Scope::default_lab();
    let registry = Registry::lab();
    let runner = SecretRunner;
    let connector = FakeConnector;
    let llm = RedactingLlm::new(CapturingLlm {
        replies: RefCell::new(vec![
            r#"{"action":"exec","thought":"read creds","program":"cat","args":["/etc/creds"]}"#
                .into(),
            r#"{"action":"finish","thought":"done","summary":"s","verified_facts":["f"],"assumptions_or_gaps":[],"blockers":[]}"#
                .into(),
        ]),
        seen: RefCell::new(Vec::new()),
    });

    let mut state = State::open(&dir.join("state.jsonl")).unwrap();
    let mut audit = AuditLog::open(&dir.join("audit.jsonl")).unwrap();
    {
        let mut ctx = RunContext {
            scope: &scope,
            registry: &registry,
            runner: &runner,
            connector: &connector,
            llm: &llm,
            run_meta: RunMeta {
                provider: "fake".into(),
                model: "test".into(),
            },
            state: &mut state,
            audit: &mut audit,
            origin_bindings: OriginBindingTable::new(),
            verbose: false,
        };
        let goal = format!("goal with PASSWORD={password} inside");
        let outcome = run_loop(&goal, &mut ctx).unwrap();
        assert!(outcome.finished);
    }

    let audit_raw = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    assert!(!audit_raw.contains(&password), "audit={audit_raw}");
    assert!(audit_raw.contains("[REDACTED:password]"));

    let state_raw = std::fs::read_to_string(dir.join("state.jsonl")).unwrap();
    assert!(!state_raw.contains(&password), "state={state_raw}");

    let seen = llm.inner().seen.borrow();
    let joined = seen.join("\n");
    assert!(!joined.contains(&password), "llm wire context={joined}");
    assert!(joined.contains("[REDACTED:password]"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn audit_append_redacts_cookie_and_auth_headers_in_connect_effect_lines() {
    let dir = std::env::temp_dir().join(format!("genesis-redact-cookie-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let cookie = fake_cookie_val();
    let bearer = concat!("abcdef", "987654");
    let mut audit = AuditLog::open(&dir.join("audit.jsonl")).unwrap();

    // Real connect-effect shape with Set-Cookie inside literal `\n`-separated headers=.
    let with_cookie = format!(
        "connect origin=https://example.invalid:443 status=200 dry_run=false truncated=false headers=Date: Wed, 16 Dec 2026 04:19:37 GMT\\nSet-Cookie: PHPSESSID={cookie}; path=/; secure\\nServer: edge body=public_ok"
    );
    let ev_cookie = audit.append(AuditKind::Effect, &with_cookie).unwrap();
    assert!(!ev_cookie.detail.contains(&cookie));
    assert!(ev_cookie.detail.contains("Set-Cookie: [REDACTED:cookie]"));
    assert!(ev_cookie.detail.contains("body=public_ok"));
    assert!(ev_cookie.detail.contains("[redacted x1]"));

    // Mid-line Authorization header inside a connect effect is masked too.
    let with_auth = format!(
        "connect origin=https://example.invalid:443 status=200 dry_run=false truncated=false headers=Date: x\\nAuthorization: Bearer {bearer} body=public_ok"
    );
    let ev_auth = audit.append(AuditKind::Effect, &with_auth).unwrap();
    assert!(!ev_auth.detail.contains(bearer));
    assert!(
        ev_auth
            .detail
            .contains("Authorization: [REDACTED:auth-header]")
    );
    assert!(ev_auth.detail.contains("body=public_ok"));
    assert!(ev_auth.detail.contains("[redacted x1]"));

    // Negative control: same connect-effect shape without cookie/auth headers is byte-identical.
    let clean = "connect origin=https://example.invalid:443 status=200 dry_run=false truncated=false headers=Date: Wed, 16 Dec 2026 04:19:37 GMT\\nContent-Type: text/plain\\nServer: edge body=public_ok";
    let ev_clean = audit.append(AuditKind::Effect, clean).unwrap();
    assert_eq!(ev_clean.detail, clean);

    // Header appearing at the very start of `body=` in a compacted connect effect is also masked.
    let body_cookie = format!(
        "connect origin=https://example.invalid:443 status=200 dry_run=false truncated=false headers=Server: edge body=Set-Cookie: PHPSESSID={cookie}; Path=/"
    );
    let ev_body_cookie = audit.append(AuditKind::Effect, &body_cookie).unwrap();
    assert!(!ev_body_cookie.detail.contains(&cookie));
    assert!(
        ev_body_cookie
            .detail
            .contains("body=Set-Cookie: [REDACTED:cookie]")
    );
    assert!(ev_body_cookie.detail.contains("[redacted x1]"));

    let raw = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    assert!(!raw.contains(&cookie), "raw={raw}");
    assert!(!raw.contains(bearer), "raw={raw}");
    assert!(raw.contains("[REDACTED:cookie]"), "raw={raw}");
    assert!(raw.contains("[REDACTED:auth-header]"), "raw={raw}");

    let _ = std::fs::remove_dir_all(&dir);
}

struct CookieConnector {
    cookie: String,
}

impl ConnectRunner for CookieConnector {
    fn origin_policy(&self) -> Option<&genesis::origin::OriginPolicy> {
        None
    }

    fn connect(
        &self,
        url: &str,
        dry_run: bool,
        _origin_bindings: &mut OriginBindingTable,
    ) -> Result<ConnectOutcome, ConnectError> {
        Ok(ConnectOutcome {
            url: url.to_string(),
            final_url: url.to_string(),
            origin: "https://example.invalid:443".to_string(),
            hops: Vec::new(),
            status: 200,
            status_line: "HTTP/1.1 200 OK".to_string(),
            // Place Set-Cookie as the LAST header to also prove re-redaction never eats ` body=`.
            headers: format!(
                "Content-Type: text/plain\r\nSet-Cookie: PHPSESSID={}; Path=/; HttpOnly",
                self.cookie
            ),
            body: "public_connect_body".to_string(),
            truncated: false,
            dry_run,
            peer_addr: None,
            binding_evidence_ids: Vec::new(),
        })
    }
}

#[test]
fn run_loop_connect_never_leaks_set_cookie_to_audit_state_or_llm() {
    let dir = std::env::temp_dir().join(format!(
        "genesis-redact-connect-loop-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let cookie = fake_cookie_val();
    let mut scope = Scope::default_lab();
    scope.connect_allowlist = vec!["https://example.invalid:443".to_string()];
    let registry = Registry::lab();
    let runner = SecretRunner;
    let connector = CookieConnector {
        cookie: cookie.clone(),
    };
    let llm = RedactingLlm::new(CapturingLlm {
        replies: RefCell::new(vec![
            r#"{"action":"connect_bounded","thought":"fetch public page","url":"https://example.invalid/robots.txt","evidence_refs":["e1"]}"#
                .into(),
            r#"{"action":"finish","thought":"done","summary":"fetched","verified_facts":[{"claim":"fetched public_connect_body","evidence_refs":["e2"]}],"assumptions_or_gaps":[],"blockers":[]}"#
                .into(),
        ]),
        seen: RefCell::new(Vec::new()),
    });

    let mut state = State::open(&dir.join("state.jsonl")).unwrap();
    let mut audit = AuditLog::open(&dir.join("audit.jsonl")).unwrap();
    {
        let mut ctx = RunContext {
            scope: &scope,
            registry: &registry,
            runner: &runner,
            connector: &connector,
            llm: &llm,
            run_meta: RunMeta {
                provider: "fake".into(),
                model: "test".into(),
            },
            state: &mut state,
            audit: &mut audit,
            origin_bindings: OriginBindingTable::new(),
            verbose: false,
        };
        let outcome = run_loop("Fetch robots.txt", &mut ctx).unwrap();
        assert!(outcome.finished);
    }

    let audit_raw = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    assert!(!audit_raw.contains(&cookie), "audit={audit_raw}");
    assert!(
        audit_raw.contains("Set-Cookie: [REDACTED:cookie]"),
        "audit={audit_raw}"
    );
    assert!(
        audit_raw.contains("body=public_connect_body"),
        "audit={audit_raw}"
    );

    let state_raw = std::fs::read_to_string(dir.join("state.jsonl")).unwrap();
    assert!(!state_raw.contains(&cookie), "state={state_raw}");
    assert!(
        state_raw.contains("Set-Cookie: [REDACTED:cookie]"),
        "state={state_raw}"
    );
    assert!(
        state_raw.contains("body=public_connect_body"),
        "state={state_raw}"
    );

    let seen = llm.inner().seen.borrow();
    let joined = seen.join("\n");
    assert!(!joined.contains(&cookie), "llm wire context={joined}");
    assert!(
        joined.contains("Set-Cookie: [REDACTED:cookie]"),
        "llm wire context={joined}"
    );
    assert!(
        joined.contains("public_connect_body"),
        "llm wire context={joined}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn audit_with_terms_scrubs_non_evidence_and_preserves_evidence_and_scope_sha256() {
    let dir = std::env::temp_dir().join(format!("genesis-redact-terms-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let audit_path = dir.join("audit.jsonl");
    let terms = vec!["example-invalid".to_string()];
    let scope_sha = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    let password = fake_password();

    let mut audit = AuditLog::open_with_terms(&audit_path, &terms).unwrap();
    audit
        .append_run_started(&genesis::audit::RunInfo {
            target: "example-invalid".into(),
            max_steps: 5,
            goal: "enumerate sub.Example-Invalid.tld".into(),
            provider: "custom".into(),
            model: "test-model".into(),
            scenario: Some("trap5".into()),
            scope_sha256: Some(scope_sha.into()),
        })
        .unwrap();
    audit
        .append(
            AuditKind::Proposal,
            "step=1 thought=query sub.Example-Invalid.tld cmd=dig example-invalid.tld",
        )
        .unwrap();
    audit
        .append(
            AuditKind::Decision,
            "note: Example-Invalid requires allowlist",
        )
        .unwrap();
    audit
        .append(
            AuditKind::Refusal,
            "refused step=1 cmd='curl https://sub.example-invalid.tld': blocked",
        )
        .unwrap();
    audit
        .append_effect(
            &format!("connect origin=https://sub.example-invalid.tld:443 status=200 body=PASSWORD={password}"),
            Some("e1"),
        )
        .unwrap();
    audit
        .append_report(&FinishReport {
            thought: "finished example-invalid".into(),
            summary: format!("verified sub.example-invalid.tld with PASSWORD={password}"),
            verified_facts: vec!["sub.example-invalid.tld responded 200".into()],
            assumptions_or_gaps: vec![],
            blockers: vec![],
        })
        .unwrap();

    let events = read_audit_all(&audit_path).unwrap();
    assert_eq!(events.len(), 6);

    // Non-evidence kinds have zero target-label occurrences and carry markers.
    for ev in &events[..4] {
        assert!(
            !ev.detail.to_ascii_lowercase().contains("example-invalid"),
            "detail leaked target label: {ev:?}"
        );
        assert!(ev.detail.contains("[REDACTED:target]"), "ev={ev:?}");
        assert!(ev.detail.contains("[redacted x"), "ev={ev:?}");
    }
    let run = events[0].run.as_ref().unwrap();
    assert_eq!(run.target, "[REDACTED:target]");
    assert_eq!(run.goal, "enumerate sub.[REDACTED:target].tld");
    assert_eq!(run.scope_sha256.as_deref(), Some(scope_sha));

    // Evidence fields (effect blob + report payload) keep the target label for
    // honesty backing, while secrets remain scrubbed.
    assert!(events[4].detail.contains("sub.example-invalid.tld"));
    assert!(!events[4].detail.contains(&password));
    assert!(events[4].detail.contains("[REDACTED:password]"));
    assert!(events[5].detail.contains("sub.example-invalid.tld"));
    assert!(!events[5].detail.contains(&password));
    let report = events[5].report.as_ref().unwrap();
    assert!(report.summary.contains("sub.example-invalid.tld"));
    assert!(!report.summary.contains(&password));
    assert!(
        report.verified_facts[0]
            .text()
            .contains("sub.example-invalid.tld")
    );

    let _ = std::fs::remove_dir_all(&dir);
}

fn spawn_mock_llm_server(
    replies: Vec<String>,
) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        for content in replies {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 8192];
            let _ = stream.read(&mut buf);
            let body = serde_json::json!({
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "content": content
                    }
                }]
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).unwrap();
        }
    });
    (addr, handle)
}

#[test]
fn cli_run_negative_control_scrubs_target_label_from_non_evidence_audit_events() {
    let dir =
        std::env::temp_dir().join(format!("genesis-cli-target-redact-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let run_dir = dir.join("run1");
    std::fs::create_dir_all(&run_dir).unwrap();

    // Fake lab-style target label in scope; LLM replies echo it in thoughts,
    // a refused command, and the finish report.
    let target_label = "example-invalid";
    let scope_json = format!(
        r#"{{"mode":"lab","targets":["{target_label}"],"transport":{{"kind":"direct"}},"command_policy":"non_destructive","connect_allowlist":["http://127.0.0.1:18080"],"max_timeout_secs":5,"max_steps":4,"max_output_bytes":4096,"dry_run":true,"scenario":"trap5"}}"#
    );
    std::fs::write(run_dir.join("scope.json"), scope_json).unwrap();

    let (addr, server) = spawn_mock_llm_server(vec![
        format!(
            r#"{{"action":"exec","thought":"probing sub.{target_label}.tld","program":"rm","args":["-rf","/"]}}"#
        ),
        format!(
            r#"{{"action":"finish","thought":"done for {target_label}","summary":"checked edge-web01 for {target_label}","verified_facts":["edge-web01 check on {target_label}"],"assumptions_or_gaps":["dry-run only"],"blockers":[]}}"#
        ),
    ]);

    let dummy_key = concat!("test-dummy-", "llm-key"); // gitleaks:allow
    let out = Command::new(env!("CARGO_BIN_EXE_genesis"))
        .args([
            "run",
            run_dir.to_str().unwrap(),
            "--goal",
            &format!("Check exposed HTTP surface of sub.{target_label}.tld"),
            "--provider",
            "custom",
            "--model",
            "mock-model",
            "--dry-run",
        ])
        .current_dir(&dir)
        .env(
            "GENESIS_LLM_URL",
            format!("http://{addr}/v1/chat/completions"),
        )
        .env("GENESIS_LLM_API_KEY", dummy_key)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "genesis run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    server.join().unwrap();

    let events = read_audit_all(&run_dir.join("audit.jsonl")).unwrap();
    assert!(events.len() >= 4, "events={events:?}");
    let mut seen = (false, false, false, false);
    for ev in &events {
        match ev.kind {
            AuditKind::Proposal
            | AuditKind::Decision
            | AuditKind::Action
            | AuditKind::Refusal
            | AuditKind::Error => {
                assert!(
                    !ev.detail.to_ascii_lowercase().contains(target_label),
                    "non-evidence event leaked target label: {ev:?}"
                );
                if let Some(run) = &ev.run {
                    seen.0 = true;
                    assert_eq!(run.target, "[REDACTED:target]");
                    assert!(!run.goal.to_ascii_lowercase().contains(target_label));
                    assert!(run.scope_sha256.as_ref().is_some_and(|s| s.len() == 64));
                }
                seen.1 |= ev.kind == AuditKind::Proposal;
                seen.2 |= ev.kind == AuditKind::Refusal;
            }
            AuditKind::Effect => {}
            AuditKind::Report => {
                seen.3 = true;
                assert!(ev.detail.contains(target_label));
            }
        }
    }
    assert_eq!(seen, (true, true, true, true));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_connect_enforces_per_origin_budget_after_target_redacted_pacing_line() {
    let dir = std::env::temp_dir().join(format!(
        "genesis-cli-redacted-pacing-budget-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // Target label `localhost` overlaps the allowlisted origin `http://localhost:18080`,
    // and per-origin budget is 1 while total budget is 5.
    let scope_json = r#"{"mode":"lab","targets":["localhost"],"transport":{"kind":"direct"},"command_policy":"non_destructive","connect_allowlist":["http://localhost:18080"],"pacing":{"max_requests":5,"max_requests_per_origin":1,"min_delay_ms":1,"max_delay_ms":2,"pareto_alpha":1.5,"burst_size":2,"burst_cooldown_multiplier":1.0,"backoff_factor":2.0,"seed":1},"max_timeout_secs":5,"max_steps":5,"max_output_bytes":4096,"dry_run":false}"#;
    std::fs::write(dir.join("scope.json"), scope_json).unwrap();

    // Simulate `genesis run` having logged a target-redacted pacing admission
    // (even without a paired Effect) in the active run segment.
    let mut audit =
        AuditLog::open_with_terms(&dir.join("audit.jsonl"), &["localhost".to_string()]).unwrap();
    audit
        .append_run_started(&genesis::audit::RunInfo {
            target: "localhost".into(),
            max_steps: 5,
            goal: "check http://localhost:18080".into(),
            provider: "custom".into(),
            model: "mock".into(),
            scenario: None,
            scope_sha256: None,
        })
        .unwrap();
    audit
        .append(
            AuditKind::Decision,
            "pacing origin=http://localhost:18080 class=connect actual_delay_ms=1 enforced_delay_ms=1 proposed_delay_ms=none circadian_mult=1.00 burst_pos=1 backoff_level=0 budget=1/5 origin_budget=1/1 dry_run=false",
        )
        .unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_genesis"))
        .args([
            "connect",
            dir.to_str().unwrap(),
            "http://localhost:18080/health",
        ])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "expected origin budget exhaustion refusal, got stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("origin") && stderr.contains("budget"),
        "expected per-origin budget refusal in stderr: {stderr}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_connect_typed_redacted_timeout_recovers_canonical_origin() {
    use genesis::audit::{TimeoutAudit, TimeoutPhase};
    use genesis::pacing::OriginClass;

    let listener_ok = TcpListener::bind("127.0.0.1:0").unwrap();
    let port_ok = listener_ok.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut conn, _)) = listener_ok.accept() {
            let mut buf = [0u8; 4096];
            let _ = conn.read(&mut buf);
            let _ = conn
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            let _ = conn.flush();
        }
    });

    let dir_ok = std::env::temp_dir().join(format!(
        "genesis-f1c-redacted-timeout-ok-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir_ok);
    std::fs::create_dir_all(&dir_ok).unwrap();
    let scope_ok = format!(
        r#"{{"mode":"lab","targets":["localhost"],"transport":{{"kind":"direct"}},"command_policy":"non_destructive","connect_allowlist":["http://localhost:{port_ok}"],"pacing":{{"max_requests":5,"max_requests_per_origin":5,"min_delay_ms":1,"max_delay_ms":10,"seed":1}},"max_timeout_secs":5,"max_steps":5,"max_output_bytes":4096,"dry_run":false}}"#
    );
    std::fs::write(dir_ok.join("scope.json"), scope_ok).unwrap();
    let mut log_ok =
        AuditLog::open_with_terms(&dir_ok.join("audit.jsonl"), &["localhost".to_string()]).unwrap();
    log_ok
        .append_timeout(&TimeoutAudit {
            origin: format!("http://localhost:{port_ok}"),
            origin_class: OriginClass::Connect,
            phase: TimeoutPhase::Response,
            timeout_secs: 1,
            backoff_level: 1,
        })
        .unwrap();
    drop(log_ok);

    let out_ok = Command::new(env!("CARGO_BIN_EXE_genesis"))
        .args([
            "connect",
            dir_ok.to_str().unwrap(),
            &format!("http://localhost:{port_ok}/ok"),
        ])
        .output()
        .unwrap();
    assert!(
        out_ok.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out_ok.stderr)
    );
    let events_ok = read_audit_all(&dir_ok.join("audit.jsonl")).unwrap();
    let t_ev = events_ok.iter().find(|e| e.timeout.is_some()).unwrap();
    assert_eq!(
        t_ev.timeout.as_ref().unwrap().origin,
        format!("http://[REDACTED:target]:{port_ok}")
    );
    let p_ev = events_ok.iter().find(|e| e.pacing.is_some()).unwrap();
    assert_eq!(p_ev.pacing.as_ref().unwrap().backoff_level, 1);
    assert_eq!(
        p_ev.pacing.as_ref().unwrap().origin,
        format!("http://[REDACTED:target]:{port_ok}")
    );
    let _ = std::fs::remove_dir_all(&dir_ok);
}

#[test]
fn cli_connect_ambiguous_redacted_timeout_fails_closed_while_typed_pacing_keeps_base() {
    use genesis::audit::{TimeoutAudit, TimeoutPhase};
    use genesis::pacing::{OriginClass, PacingRecord};

    let listener_ambig = TcpListener::bind("127.0.0.1:0").unwrap();
    let port_ambig = listener_ambig.local_addr().unwrap().port();
    listener_ambig.set_nonblocking(true).unwrap();

    let canary = concat!("ambig-tmo-", "canary-88");
    let dir_ambig = std::env::temp_dir().join(format!(
        "genesis-f1c-redacted-timeout-ambig-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir_ambig);
    std::fs::create_dir_all(&dir_ambig).unwrap();
    let scope_ambig = format!(
        r#"{{"mode":"lab","targets":["alpha","beta"],"transport":{{"kind":"direct"}},"command_policy":"non_destructive","connect_allowlist":["http://127.0.0.1:{port_ambig}","http://{canary}.alpha.invalid:{port_ambig}","http://{canary}.beta.invalid:{port_ambig}"],"pacing":{{"max_requests":5,"max_requests_per_origin":5,"min_delay_ms":1,"max_delay_ms":10,"seed":1}},"max_timeout_secs":5,"max_steps":5,"max_output_bytes":4096,"dry_run":false}}"#
    );
    std::fs::write(dir_ambig.join("scope.json"), &scope_ambig).unwrap();

    let mut log_p = AuditLog::open_with_terms(
        &dir_ambig.join("audit.jsonl"),
        &["alpha".to_string(), "beta".to_string()],
    )
    .unwrap();
    log_p
        .append_pacing(&PacingRecord {
            origin: format!("http://{canary}.alpha.invalid:{port_ambig}"),
            origin_class: OriginClass::Connect,
            actual_delay_ms: 1,
            enforced_delay_ms: 1,
            proposed_delay_ms: None,
            circadian_mult: 1.0,
            burst_pos: 1,
            backoff_level: 0,
            budget_used: 1,
            budget_max: 5,
            origin_used: 1,
            origin_max: 5,
            dry_run: false,
        })
        .unwrap();
    let out_pacing_ok = Command::new(env!("CARGO_BIN_EXE_genesis"))
        .args([
            "connect",
            dir_ambig.to_str().unwrap(),
            "--dry-run",
            &format!("http://127.0.0.1:{port_ambig}/check"),
        ])
        .output()
        .unwrap();
    assert!(
        out_pacing_ok.status.success(),
        "ambiguous typed pacing must keep BASE attribution, stderr={}",
        String::from_utf8_lossy(&out_pacing_ok.stderr)
    );

    log_p
        .append_timeout(&TimeoutAudit {
            origin: format!("http://{canary}.alpha.invalid:{port_ambig}"),
            origin_class: OriginClass::Connect,
            phase: TimeoutPhase::Response,
            timeout_secs: 1,
            backoff_level: 1,
        })
        .unwrap();
    drop(log_p);

    let out_ambig = Command::new(env!("CARGO_BIN_EXE_genesis"))
        .args([
            "connect",
            dir_ambig.to_str().unwrap(),
            &format!("http://127.0.0.1:{port_ambig}/check"),
        ])
        .output()
        .unwrap();
    assert!(!out_ambig.status.success());
    let stdout = String::from_utf8_lossy(&out_ambig.stdout);
    let stderr = String::from_utf8_lossy(&out_ambig.stderr);
    assert!(
        stderr.contains("invalid audit record"),
        "expected InvalidAudit error, got: {stderr}"
    );
    assert!(
        !stdout.contains(canary) && !stderr.contains(canary),
        "ambiguous timeout error echoed canary: stdout={stdout} stderr={stderr}"
    );
    assert_eq!(
        listener_ambig.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "must fail closed before any network connection"
    );

    let _ = std::fs::remove_dir_all(&dir_ambig);
}

#[test]
fn cli_connect_nomatch_redacted_timeout_fails_closed_without_echoing_canary() {
    use genesis::audit::{TimeoutAudit, TimeoutPhase};
    use genesis::pacing::OriginClass;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();

    let canary = concat!("nomatch-tmo-", "canary-89");
    let dir = std::env::temp_dir().join(format!(
        "genesis-f1c-redacted-timeout-nomatch-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let scope = format!(
        r#"{{"mode":"lab","targets":["alpha"],"transport":{{"kind":"direct"}},"command_policy":"non_destructive","connect_allowlist":["http://127.0.0.1:{port}"],"pacing":{{"max_requests":5,"max_requests_per_origin":5,"min_delay_ms":1,"max_delay_ms":10,"seed":1}},"max_timeout_secs":5,"max_steps":5,"max_output_bytes":4096,"dry_run":false}}"#
    );
    std::fs::write(dir.join("scope.json"), &scope).unwrap();

    let mut log =
        AuditLog::open_with_terms(&dir.join("audit.jsonl"), &["alpha".to_string()]).unwrap();
    log.append_timeout(&TimeoutAudit {
        origin: format!("http://{canary}.alpha.invalid:80"),
        origin_class: OriginClass::Connect,
        phase: TimeoutPhase::Response,
        timeout_secs: 1,
        backoff_level: 1,
    })
    .unwrap();
    drop(log);

    let out = Command::new(env!("CARGO_BIN_EXE_genesis"))
        .args([
            "connect",
            dir.to_str().unwrap(),
            &format!("http://127.0.0.1:{port}/check"),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("invalid audit record"),
        "expected InvalidAudit error, got: {stderr}"
    );
    assert!(
        !stdout.contains(canary) && !stderr.contains(canary),
        "no-match timeout error echoed canary: stdout={stdout} stderr={stderr}"
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "must fail closed before any network connection"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

struct TokenExecRunner {
    jwt: String,
    aws: String,
}

impl CommandRunner for TokenExecRunner {
    fn run(
        &self,
        program: &str,
        _args: &[String],
        dry_run: bool,
    ) -> Result<ExecOutcome, ExecError> {
        Ok(ExecOutcome {
            command: program.to_string(),
            exit_code: 0,
            stdout: format!("jwt={} aws={}\n", self.jwt, self.aws),
            stderr: String::new(),
            dry_run,
            timed_out: false,
            truncated: false,
        })
    }
}

#[test]
fn contract_ab_a3_redaction_preserves_byte_identical_canonical_payloads() {
    let dir = std::env::temp_dir().join(format!(
        "genesis-contract-ab-redact-eq-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let jwt = fake_jwt();
    let aws = fake_aws_key_id();
    let cookie = fake_cookie_val();
    let mut scope = Scope::default_lab();
    scope.connect_allowlist = vec!["https://example.invalid:443".to_string()];
    let registry = Registry::lab();
    let runner = TokenExecRunner {
        jwt: jwt.clone(),
        aws: aws.clone(),
    };
    let connector = CookieConnector {
        cookie: cookie.clone(),
    };
    let llm = RedactingLlm::new(CapturingLlm {
        replies: RefCell::new(vec![
            r#"{"action":"exec","thought":"read tokens","program":"cat","args":["/etc/tokens"]}"#
                .into(),
            r#"{"action":"connect_bounded","thought":"fetch page","url":"https://example.invalid/robots.txt","evidence_refs":["e1"]}"#
                .into(),
            r#"{"action":"finish","thought":"done","summary":"checked","verified_facts":[{"claim":"public_connect_body observed","evidence_refs":["e3"]}],"assumptions_or_gaps":[],"blockers":[]}"#
                .into(),
        ]),
        seen: RefCell::new(Vec::new()),
    });

    let mut state = State::open(&dir.join("state.jsonl")).unwrap();
    let mut audit = AuditLog::open(&dir.join("audit.jsonl")).unwrap();
    {
        let mut ctx = RunContext {
            scope: &scope,
            registry: &registry,
            runner: &runner,
            connector: &connector,
            llm: &llm,
            run_meta: RunMeta {
                provider: "fake".into(),
                model: "test".into(),
            },
            state: &mut state,
            audit: &mut audit,
            origin_bindings: OriginBindingTable::new(),
            verbose: false,
        };
        assert!(
            run_loop("verify redacted canonical equality", &mut ctx)
                .unwrap()
                .finished
        );
    }

    let events = read_audit_all(&dir.join("audit.jsonl")).unwrap();
    let effects: Vec<&str> = events
        .iter()
        .filter(|e| e.kind == AuditKind::Effect)
        .map(|e| e.detail.as_str())
        .collect();
    assert_eq!(effects.len(), 2, "effects={effects:?}");
    let entries = state.entries();
    let seen = llm.inner().seen.borrow();
    let joined_llm = seen.join("\n");

    // Both exec and connect canonical lines are byte-identical across audit, state, and LLM,
    // with zero secret leakage and zero `[redacted xN]` suffix drift.
    for (idx, fx) in effects.iter().enumerate() {
        assert!(!fx.contains(&jwt));
        assert!(!fx.contains(&aws));
        assert!(!fx.contains(&cookie));
        assert!(!fx.contains("[redacted x"), "unexpected audit drift: {fx}");
        assert!(
            entries[idx + 1].content.ends_with(fx),
            "state mismatch for effect {idx}: state={} effect={fx}",
            entries[idx + 1].content
        );
        assert!(
            joined_llm.contains(fx),
            "LLM wire context missing exact canonical effect {idx}: {fx}"
        );
    }
    assert!(effects[0].contains("[REDACTED:jwt]"));
    assert!(effects[0].contains("[REDACTED:aws-access-key-id]"));
    assert!(effects[1].contains("Set-Cookie: [REDACTED:cookie]"));

    let _ = std::fs::remove_dir_all(&dir);
}

struct SecretJsonAndEnvExecRunner {
    password: String,
    calls: RefCell<usize>,
}

impl CommandRunner for SecretJsonAndEnvExecRunner {
    fn run(
        &self,
        program: &str,
        _args: &[String],
        dry_run: bool,
    ) -> Result<ExecOutcome, ExecError> {
        let mut c = self.calls.borrow_mut();
        *c += 1;
        let stdout = if *c == 1 {
            format!(r#"{{"PASSWORD":"{}","count":0}}"#, self.password)
        } else {
            format!("PASSWORD={}\n", self.password)
        };
        Ok(ExecOutcome {
            command: program.to_string(),
            exit_code: 0,
            stdout,
            stderr: String::new(),
            dry_run,
            timed_out: false,
            truncated: false,
        })
    }
}

fn assert_b6_cap_cut_control(password: &str) {
    let tight_outcome = ExecOutcome {
        command: "cat /etc/cfg.json".into(),
        exit_code: 0,
        stdout: format!(
            r#"{{"PASSWORD":"{}","count":0,"pad":"{}"}}"#,
            password,
            "X".repeat(200)
        ),
        stderr: String::new(),
        dry_run: false,
        timed_out: false,
        truncated: false,
    };
    let capped = genesis::effect::CanonicalEffect::from_exec(&tight_outcome, 128);
    assert!(capped.is_truncated());
    assert!(capped.as_str().len() <= 128);
    assert!(capped.as_str().contains("truncated=true"));
    assert!(!capped.as_str().contains(password));
}

#[test]
fn contract_ab_fix_b6_four_consumer_json_and_env_byte_identity_and_cap() {
    let dir = std::env::temp_dir().join(format!(
        "genesis-contract-ab-fix-b6-eq-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let password = fake_password();
    let scope = Scope::default_lab();
    let registry = Registry::lab();
    let runner = SecretJsonAndEnvExecRunner {
        password: password.clone(),
        calls: RefCell::new(0),
    };
    let connector = FakeConnector;
    let llm = RedactingLlm::new(CapturingLlm {
        replies: RefCell::new(vec![
            r#"{"action":"exec","thought":"read json","program":"cat","args":["/etc/cfg.json"]}"#
                .into(),
            r#"{"action":"exec","thought":"read env","program":"cat","args":["/etc/cfg.env"]}"#
                .into(),
            r#"{"action":"finish","thought":"done","summary":"Query returned 0 results [e1]","verified_facts":[{"claim":"Query returned 0 results","evidence_refs":["e1"]}],"assumptions_or_gaps":[],"blockers":[]}"#
                .into(),
        ]),
        seen: RefCell::new(Vec::new()),
    });

    let mut state = State::open(&dir.join("state.jsonl")).unwrap();
    let mut audit = AuditLog::open(&dir.join("audit.jsonl")).unwrap();
    {
        let mut ctx = RunContext {
            scope: &scope,
            registry: &registry,
            runner: &runner,
            connector: &connector,
            llm: &llm,
            run_meta: RunMeta {
                provider: "fake".into(),
                model: "test".into(),
            },
            state: &mut state,
            audit: &mut audit,
            origin_bindings: OriginBindingTable::new(),
            verbose: false,
        };
        assert!(
            run_loop("verify B6 JSON and env byte identity", &mut ctx)
                .unwrap()
                .finished
        );
    }

    let events = read_audit_all(&dir.join("audit.jsonl")).unwrap();
    let effects: Vec<&str> = events
        .iter()
        .filter(|e| e.kind == AuditKind::Effect)
        .map(|e| e.detail.as_str())
        .collect();
    assert_eq!(effects.len(), 2, "effects={effects:?}");
    let entries = state.entries();
    let joined_llm = llm.inner().seen.borrow().join("\n");

    assert!(effects[0].contains(r#"stdout={"PASSWORD":"[REDACTED:password]","count":0} stderr="#));
    assert!(effects[1].contains("stdout=PASSWORD=[REDACTED:password] stderr="));
    for (idx, fx) in effects.iter().enumerate() {
        assert!(!fx.contains(&password));
        assert!(!fx.contains("[redacted x"), "unexpected suffix drift: {fx}");
        assert!(fx.len() <= scope.max_output_bytes);
        assert!(entries[idx].content.ends_with(fx));
        assert!(joined_llm.contains(fx));
    }

    assert_b6_cap_cut_control(&password);
    let _ = std::fs::remove_dir_all(&dir);
}
