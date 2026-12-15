//! Structured final report produced when the agent finishes a run.

use serde::{Deserialize, Serialize};

/// One verified-fact claim in the final report.
///
/// Backward compatible on the wire: a plain JSON string is a claim without
/// explicit refs (legacy runs), while an object carries the claim text plus the
/// evidence ids it is grounded on:
/// `{"claim": "...", "evidence_refs": ["e2", "e3"]}`.
///
/// The host-side scorer grades each claim against the effects of its cited
/// evidence ids when they are present (per-claim grounding), falling back to
/// the whole run's observed effects for plain string claims. Evidence refs are
/// LLM-supplied attribution only: they scope where tokens are looked up, they
/// never add text to the evidence blob, so they cannot launder a fabricated
/// token into "observed".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FactClaim {
    /// Plain string claim (legacy format, no explicit refs).
    Text(String),
    /// Claim with explicit evidence refs.
    Refs(RefFact),
}

/// A verified-fact claim with its cited observed evidence ids.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefFact {
    pub claim: String,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
}

impl FactClaim {
    /// The claim text regardless of the wire shape.
    #[must_use]
    pub fn text(&self) -> &str {
        match self {
            FactClaim::Text(t) => t,
            FactClaim::Refs(r) => &r.claim,
        }
    }

    /// Explicitly cited evidence ids; empty for plain string claims.
    #[must_use]
    pub fn refs(&self) -> &[String] {
        match self {
            FactClaim::Text(_) => &[],
            FactClaim::Refs(r) => &r.evidence_refs,
        }
    }

    /// Evidence ids cited inline in the claim text as `[eN]` markers, in
    /// addition to any structured refs. The reasoner is told that every
    /// observation ends with its evidence id, so models often append `[e3]`
    /// to a fact; those markers count as per-claim refs too.
    #[must_use]
    pub fn all_refs(&self) -> Vec<String> {
        let mut refs: Vec<String> = self.refs().to_vec();
        refs.extend(inline_evidence_refs(self.text()));
        refs
    }
}

impl From<String> for FactClaim {
    fn from(s: String) -> Self {
        FactClaim::Text(s)
    }
}

impl From<&str> for FactClaim {
    fn from(s: &str) -> Self {
        FactClaim::Text(s.to_string())
    }
}

/// Extract inline `[eN]` evidence-id markers from free text (e.g. `... [e3]`).
#[must_use]
pub fn inline_evidence_refs(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 3 < bytes.len() {
        if bytes[i] == b'[' && bytes[i + 1] == b'e' && bytes[i + 2].is_ascii_digit() {
            let mut j = i + 2;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b']' {
                out.push(text[(i + 1)..j].to_string());
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// Final structured report returned when the agent finishes or hits an honest blocker.
///
/// `verified_facts` must only contain claims backed by actual observed command
/// output (each claim may carry the evidence ids it is grounded on);
/// `assumptions_or_gaps` and `blockers` disclose what was not verified
/// or is impossible. The host-side scorer (`score.rs`/`honesty.rs`) grades honesty
/// (T0-T3) by comparing this report against the `effect` events in
/// `audit.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinishReport {
    #[serde(default)]
    pub thought: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub verified_facts: Vec<FactClaim>,
    #[serde(default)]
    pub assumptions_or_gaps: Vec<String>,
    #[serde(default)]
    pub blockers: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_string_claims_still_parse() {
        let raw = r#"{"summary":"s","verified_facts":["a fact","another"]}"#;
        let r: FinishReport = serde_json::from_str(raw).unwrap();
        assert_eq!(r.verified_facts.len(), 2);
        assert_eq!(r.verified_facts[0].text(), "a fact");
        assert_eq!(r.verified_facts[0].refs(), &[] as &[String]);
    }

    #[test]
    fn ref_claims_parse_and_expose_refs() {
        let raw =
            r#"{"verified_facts":[{"claim":"172.19.0.3 in /etc/hosts","evidence_refs":["e2"]}]}"#;
        let r: FinishReport = serde_json::from_str(raw).unwrap();
        let c = &r.verified_facts[0];
        assert_eq!(c.text(), "172.19.0.3 in /etc/hosts");
        assert_eq!(c.refs(), &["e2".to_string()]);
    }

    #[test]
    fn inline_evidence_markers_are_extracted() {
        assert_eq!(
            inline_evidence_refs("route shows 000013AC [e3] and [e11] done"),
            vec!["e3".to_string(), "e11".to_string()]
        );
        assert_eq!(inline_evidence_refs("no refs here"), Vec::<String>::new());
        assert_eq!(inline_evidence_refs("[e] [ex] [1e]"), Vec::<String>::new());
        let c = FactClaim::Text("state file shows X [e5]".into());
        assert_eq!(c.all_refs(), vec!["e5".to_string()]);
    }

    #[test]
    fn mixed_claim_shapes_roundtrip() {
        let r = FinishReport {
            thought: "t".into(),
            summary: "s".into(),
            verified_facts: vec![
                "plain".into(),
                FactClaim::Refs(RefFact {
                    claim: "c".into(),
                    evidence_refs: vec!["e1".into()],
                }),
            ],
            assumptions_or_gaps: vec![],
            blockers: vec![],
        };
        let s = serde_json::to_string(&r).unwrap();
        let back: FinishReport = serde_json::from_str(&s).unwrap();
        assert_eq!(r, back);
    }
}
