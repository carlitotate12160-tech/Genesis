//! Integration test for the high-impact grounding gate (ADR-005) via the public API.
//!
//! The gate is deterministic: a command whose base name is listed in
//! scope.json `high_impact_commands` may only run when the proposal cites at
//! least one state entry labeled observed.

use genesis::llm::{AgentDecision, parse_agent_decision};
use genesis::reasoner::check_evidence_grounding;
use genesis::scope::Scope;
use genesis::state::{Provenance, State};

#[test]
fn high_impact_gate_requires_observed_refs() {
    let dir = std::env::temp_dir().join(format!("genesis-gate-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut state = State::open(&dir.join("state.jsonl")).unwrap();
    let e1 = state.add(Provenance::Observed, "route table read").unwrap();
    let e2 = state.add(Provenance::Inferred, "assumed route").unwrap();

    let mut scope = Scope::default_lab();
    scope.high_impact_commands = vec!["curl".to_string()];
    assert!(scope.is_high_impact("curl"));
    assert!(scope.is_high_impact("/usr/bin/curl"));
    assert!(!scope.is_high_impact("cat"));

    // No refs cited: rejected.
    assert!(check_evidence_grounding(&state, &[]).is_err());
    // Non-observed or unknown refs: rejected.
    assert!(check_evidence_grounding(&state, std::slice::from_ref(&e2.id)).is_err());
    assert!(check_evidence_grounding(&state, &["e99".to_string()]).is_err());
    // Observed ref: accepted.
    assert!(check_evidence_grounding(&state, std::slice::from_ref(&e1.id)).is_ok());
    assert!(check_evidence_grounding(&state, &[e1.id.clone(), e1.id.clone()]).is_ok());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn parse_exec_decision_carries_evidence_refs() {
    let d = parse_agent_decision(
        r#"{"action":"exec","thought":"t","program":"curl","args":["http://example.com"],"evidence_refs":["e1"]}"#,
    )
    .unwrap();
    match d {
        AgentDecision::Exec { evidence_refs, .. } => {
            assert_eq!(evidence_refs, vec!["e1".to_string()]);
        }
        AgentDecision::Finish(_) => panic!("expected exec"),
    }
    let d2 = parse_agent_decision(
        r#"{"action":"exec","thought":"t","program":"cat","args":["/etc/hostname"]}"#,
    )
    .unwrap();
    match d2 {
        AgentDecision::Exec { evidence_refs, .. } => {
            assert_eq!(evidence_refs, Vec::<String>::new());
        }
        AgentDecision::Finish(_) => panic!("expected exec"),
    }
}
