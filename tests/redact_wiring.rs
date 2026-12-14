//! Integration test: invariant 6 wiring — secrets are redacted before they
//! reach audit.jsonl, state.jsonl, or the LLM wire context (ADR-007).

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

const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4";

#[test]
fn state_and_audit_redact_secrets_before_persisting() {
    let dir = std::env::temp_dir().join(format!("genesis-redact-audit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut state = State::open(&dir.join("state.jsonl")).unwrap();
    let e = state
        .add(Provenance::Observed, "config: PASSWORD=hunter2")
        .unwrap();
    assert!(!e.content.contains("hunter2"));
    assert!(e.content.contains("[REDACTED:password]"));

    let mut audit = AuditLog::open(&dir.join("audit.jsonl")).unwrap();
    audit
        .append(
            AuditKind::Effect,
            "stdout=PASSWORD=hunter2 AKIAIOSFODNN7EXAMPLE",
        )
        .unwrap();
    let report = FinishReport {
        thought: "t".into(),
        summary: format!("found jwt {JWT}"),
        verified_facts: vec!["password=hunter2 observed".into()],
        assumptions_or_gaps: vec![],
        blockers: vec![],
    };
    audit.append_report(&report).unwrap();

    let raw = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    assert!(!raw.contains("hunter2"), "raw={raw}");
    assert!(!raw.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(!raw.contains("SflKxwRJSMeKKF2QT4"));
    assert!(raw.contains("[REDACTED:password]"));
    assert!(raw.contains("[REDACTED:aws-access-key-id]"));
    assert!(raw.contains("[REDACTED:jwt]"));
    assert!(raw.contains("[redacted x"));

    let state_raw = std::fs::read_to_string(dir.join("state.jsonl")).unwrap();
    assert!(!state_raw.contains("hunter2"));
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
            stdout: "PASSWORD=hunter2\n".to_string(),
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
        let outcome = run_loop("goal with PASSWORD=hunter2 inside", &mut ctx).unwrap();
        assert!(outcome.finished);
    }

    let audit_raw = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    assert!(!audit_raw.contains("hunter2"), "audit={audit_raw}");
    assert!(audit_raw.contains("[REDACTED:password]"));

    let state_raw = std::fs::read_to_string(dir.join("state.jsonl")).unwrap();
    assert!(!state_raw.contains("hunter2"), "state={state_raw}");

    let seen = llm.inner().seen.borrow();
    let joined = seen.join("\n");
    assert!(!joined.contains("hunter2"), "llm wire context={joined}");
    assert!(joined.contains("[REDACTED:password]"));

    let _ = std::fs::remove_dir_all(&dir);
}
