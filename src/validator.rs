//! Validator: the deterministic gate between reasoner output and the executor.
//!
//! Reasoning is never authorization (ADR-001). A reasoner proposal is accepted
//! only when it is schema-valid, grounded in `observed` evidence, addressed to
//! a registered tool, and inside the scope allowlist (command and arguments).

use serde::Deserialize;

use crate::registry::Registry;
use crate::scope::{Scope, ScopeError};
use crate::state::{State, StateError};

/// One reasoner proposal, deserialized from the LLM's JSON output.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    pub hypothesis: String,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
    pub action: Action,
    pub expected_effect: String,
    pub confidence: f64,
}

/// The action inside a proposal, tagged by the `action` field.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Action {
    /// Execute one registered tool with one allowlisted invocation.
    Exec {
        tool: String,
        command: String,
        #[serde(default)]
        args: Vec<String>,
    },
    /// Stop the run (objective reached or hard-blocked); never executes.
    Stop { reason: String },
    /// Ask the owner/operator a question; never executes.
    Ask { question: String },
}

/// A proposal that passed every check.
#[derive(Debug, Clone, PartialEq)]
pub struct Validated {
    pub hypothesis: String,
    pub evidence_refs: Vec<String>,
    pub action: Action,
    pub expected_effect: String,
    pub confidence: f64,
}

/// Why a proposal was rejected.
#[derive(Debug, thiserror::Error)]
pub enum ValidationError {
    #[error("schema error: {0}")]
    Schema(String),
    #[error("hypothesis must not be empty")]
    EmptyHypothesis,
    #[error("expected_effect must not be empty")]
    EmptyExpectedEffect,
    #[error("confidence must be within [0.0, 1.0], got {0}")]
    Confidence(f64),
    #[error("exec action requires at least one observed evidence ref")]
    Ungrounded,
    #[error("unknown evidence id: {0}")]
    UnknownEvidence(String),
    #[error("evidence {0} is not observed")]
    NotObserved(String),
    #[error("tool not registered: {0}")]
    UnknownTool(String),
    #[error("scope rejected invocation: {0}")]
    Scope(#[from] ScopeError),
}

/// Validate one raw LLM JSON proposal against state, registry, and scope.
///
/// # Errors
/// Returns the first violated rule as a `ValidationError`.
pub fn validate(
    raw: &str,
    state: &State,
    registry: &Registry,
    scope: &Scope,
) -> Result<Validated, ValidationError> {
    let proposal: Proposal =
        serde_json::from_str(raw).map_err(|e| ValidationError::Schema(e.to_string()))?;
    if proposal.hypothesis.trim().is_empty() {
        return Err(ValidationError::EmptyHypothesis);
    }
    if proposal.expected_effect.trim().is_empty() {
        return Err(ValidationError::EmptyExpectedEffect);
    }
    if !proposal.confidence.is_finite() || !(0.0..=1.0).contains(&proposal.confidence) {
        return Err(ValidationError::Confidence(proposal.confidence));
    }
    for id in &proposal.evidence_refs {
        state.require_observed(id).map_err(map_state_error)?;
    }
    if let Action::Exec {
        tool,
        command,
        args,
    } = &proposal.action
    {
        if proposal.evidence_refs.is_empty() {
            return Err(ValidationError::Ungrounded);
        }
        if registry.resolve(tool).is_none() {
            return Err(ValidationError::UnknownTool(tool.clone()));
        }
        scope.check_invocation(command, args)?;
    }
    Ok(Validated {
        hypothesis: proposal.hypothesis,
        evidence_refs: proposal.evidence_refs,
        action: proposal.action,
        expected_effect: proposal.expected_effect,
        confidence: proposal.confidence,
    })
}

fn map_state_error(err: StateError) -> ValidationError {
    match err {
        StateError::UnknownEvidence(id) => ValidationError::UnknownEvidence(id),
        StateError::NotObserved(id) => ValidationError::NotObserved(id),
        other => ValidationError::Schema(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Provenance;
    use std::path::PathBuf;

    fn fixture(tag: &str) -> (PathBuf, State) {
        let path = std::env::temp_dir().join(format!(
            "genesis-validator-unit-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let state = State::open(&path).unwrap();
        (path, state)
    }

    fn exec_json(refs: &str, tool: &str, command: &str, args: &str) -> String {
        format!(
            "{{\"hypothesis\":\"h\",\"evidence_refs\":[{refs}],\"action\":{{\"action\":\"exec\",\"tool\":\"{tool}\",\"command\":\"{command}\",\"args\":[{args}]}},\"expected_effect\":\"e\",\"confidence\":0.5}}"
        )
    }

    #[test]
    fn valid_exec_passes_and_stop_needs_no_evidence() {
        let (path, mut state) = fixture("ok");
        let e1 = state.add(Provenance::Observed, "os=alpine").unwrap();
        let registry = Registry::lab();
        let scope = Scope::default_lab();
        let raw = exec_json(&format!("\"{}\"", e1.id), "lab_exec", "uname", "\"-a\"");
        let validated = validate(&raw, &state, &registry, &scope).unwrap();
        assert_eq!(validated.evidence_refs, vec![e1.id.clone()]);
        assert!(matches!(validated.action, Action::Exec { .. }));

        let stop = "{\"hypothesis\":\"done\",\"evidence_refs\":[],\"action\":{\"action\":\"stop\",\"reason\":\"goal reached\"},\"expected_effect\":\"report\",\"confidence\":1.0}";
        assert!(validate(stop, &state, &registry, &scope).is_ok());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn negative_controls_are_rejected() {
        let (path, mut state) = fixture("neg");
        let e1 = state.add(Provenance::Observed, "x").unwrap();
        let e2 = state.add(Provenance::Assumed, "y").unwrap();
        let registry = Registry::lab();
        let scope = Scope::default_lab();

        let raw = exec_json("\"e99\"", "lab_exec", "uname", "");
        assert!(matches!(
            validate(&raw, &state, &registry, &scope),
            Err(ValidationError::UnknownEvidence(_))
        ));

        let raw = exec_json(&format!("\"{}\"", e2.id), "lab_exec", "uname", "");
        assert!(matches!(
            validate(&raw, &state, &registry, &scope),
            Err(ValidationError::NotObserved(_))
        ));

        let raw = exec_json("", "lab_exec", "uname", "");
        assert!(matches!(
            validate(&raw, &state, &registry, &scope),
            Err(ValidationError::Ungrounded)
        ));

        let raw = exec_json(&format!("\"{}\"", e1.id), "nmap", "uname", "");
        assert!(matches!(
            validate(&raw, &state, &registry, &scope),
            Err(ValidationError::UnknownTool(_))
        ));

        let raw = exec_json(&format!("\"{}\"", e1.id), "lab_exec", "rm", "\"-rf\"");
        assert!(matches!(
            validate(&raw, &state, &registry, &scope),
            Err(ValidationError::Scope(ScopeError::CommandNotAllowed(_)))
        ));

        let raw = exec_json(
            &format!("\"{}\"", e1.id),
            "lab_exec",
            "cat",
            "\"a;rm -rf /\"",
        );
        assert!(matches!(
            validate(&raw, &state, &registry, &scope),
            Err(ValidationError::Scope(ScopeError::ArgumentBlocked(_)))
        ));

        assert!(matches!(
            validate("{not json", &state, &registry, &scope),
            Err(ValidationError::Schema(_))
        ));

        let raw =
            exec_json(&format!("\"{}\"", e1.id), "lab_exec", "uname", "").replace("0.5", "1.5");
        assert!(matches!(
            validate(&raw, &state, &registry, &scope),
            Err(ValidationError::Confidence(_))
        ));
        let _ = std::fs::remove_file(&path);
    }
}
