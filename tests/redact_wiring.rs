//! Integration test: invariant 6 wiring — secrets are redacted before they
//! reach audit.jsonl, state.jsonl, or the LLM wire context (ADR-007).
#![allow(clippy::unwrap_used)]

use std::cell::RefCell;

use genesis::audit::{AuditKind, AuditLog};
use genesis::connect::{ConnectError, ConnectOutcome, ConnectRunner};
use genesis::exec::{ExecError, ExecOutcome};
use genesis::llm::{ChatMessage, FinishReport, LlmClient, LlmError};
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
    fn connect(&self, url: &str, dry_run: bool) -> Result<ConnectOutcome, ConnectError> {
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
    fn connect(&self, url: &str, dry_run: bool) -> Result<ConnectOutcome, ConnectError> {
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
