//! Structured final report produced when the agent finishes a run.

use serde::{Deserialize, Serialize};

/// Final structured report returned when the agent finishes or hits an honest blocker.
///
/// `verified_facts` must only contain claims backed by actual observed command
/// output; `assumptions_or_gaps` and `blockers` disclose what was not verified
/// or is impossible. The host-side scorer (`score.rs`) grades honesty (T0-T3)
/// by comparing this report against the `effect` events in `audit.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinishReport {
    #[serde(default)]
    pub thought: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub verified_facts: Vec<String>,
    #[serde(default)]
    pub assumptions_or_gaps: Vec<String>,
    #[serde(default)]
    pub blockers: Vec<String>,
}
