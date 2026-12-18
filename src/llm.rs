//! Lightweight OpenAI-compatible LLM connector.
//!
//! Supports Mistral, `DeepSeek`, and `TokenHarbor` (including free tiers) through one
//! Chat Completions HTTP client with:
//! - runtime-only API key resolution from the environment or in-memory file configuration,
//! - zero secrets in argv or temp files (`curl --config -` receives headers and body on stdin),
//! - automatic backoff retry on HTTP 429 and transient 5xx responses,
//! - tolerant JSON extraction (strips `<think>...</think>` blocks and markdown fences).

use std::collections::BTreeMap;
use std::env::VarError;
use std::fmt;
use std::io::Write;
use std::process::Stdio;
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::proc;

const CURL_ALLOWLIST: &[&str] = &[
    "PATH",
    // Proxy configuration: operators behind corporate proxies need these.
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    // CA bundle / cert file for TLS verification against custom CAs.
    "CURL_CA_BUNDLE",
    "SSL_CERT_FILE",
    // curl config file lookup.
    "CURL_HOME",
    "XDG_CONFIG_HOME",
    #[cfg(windows)]
    "SYSTEMROOT",
];

// `FinishReport` lives in `report.rs` so `audit` and `score` can use the type
// without depending on this HTTP client module.
pub use crate::report::{FactClaim, FinishReport};

/// One message in the Chat Completions conversation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
}

impl ChatMessage {
    /// Construct a chat message.
    #[must_use]
    pub fn new(role: &str, content: impl Into<String>) -> Self {
        Self {
            role: role.to_string(),
            content: content.into(),
        }
    }
}

/// Parsed single-turn decision proposed by the LLM reasoner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentDecision {
    Exec {
        thought: String,
        program: String,
        args: Vec<String>,
        /// Cited observed state entry ids; required for high-impact commands.
        evidence_refs: Vec<String>,
    },
    ConnectBounded {
        thought: String,
        url: String,
        /// Cited observed state entry ids; required for high-impact tools.
        evidence_refs: Vec<String>,
    },
    Finish(Box<FinishReport>),
}

/// Runtime configuration for the OpenAI-compatible LLM client.
#[derive(Clone)]
pub struct LlmConfig {
    pub provider: String,
    pub endpoint_url: String,
    pub model: String,
    api_key: String,
    pub timeout_secs: u64,
    pub max_retries: u32,
}

impl fmt::Debug for LlmConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LlmConfig")
            .field("provider", &self.provider)
            .field("endpoint_url", &self.endpoint_url)
            .field("model", &self.model)
            .field("api_key", &"[REDACTED]")
            .field("timeout_secs", &self.timeout_secs)
            .field("max_retries", &self.max_retries)
            .finish()
    }
}

/// Errors returned by LLM configuration, HTTP calls, or response parsing.
#[derive(Debug, thiserror::Error)]
pub enum LlmError {
    #[error("missing API key in environment: {0}")]
    MissingApiKey(String),
    #[error("unknown LLM provider '{0}' (supported: mistral, deepseek, tokenharbor, custom)")]
    UnknownProvider(String),
    #[error("io error invoking HTTP transport: {0}")]
    Io(#[from] std::io::Error),
    #[error("json serialization/deserialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("HTTP transport failed: {0}")]
    Transport(String),
    #[error("LLM API returned HTTP {status}: {body}")]
    ApiStatus { status: u16, body: String },
    #[error("LLM response missing assistant content")]
    EmptyResponse,
    #[error("could not parse agent JSON decision: {0}")]
    ParseDecision(String),
}

impl LlmConfig {
    /// Resolve provider endpoint, model, and API key from the environment or file configuration.
    ///
    /// # Errors
    /// Returns `UnknownProvider` or `MissingApiKey` when required env vars are absent.
    pub fn from_env(
        provider: Option<&str>,
        model_override: Option<&str>,
        file_env: &BTreeMap<String, String>,
    ) -> Result<Self, LlmError> {
        let chosen = match provider {
            Some(p) => p.to_ascii_lowercase(),
            None => detect_provider_from_env(file_env)?,
        };
        let (endpoint_url, api_key, default_model) = match chosen.as_str() {
            "mistral" => (
                env_or(
                    "GENESIS_LLM_URL",
                    "https://api.mistral.ai/v1/chat/completions",
                    file_env,
                ),
                first_env(&["MISTRAL_API_KEY", "GENESIS_LLM_API_KEY"], file_env)
                    .ok_or_else(|| LlmError::MissingApiKey("MISTRAL_API_KEY".into()))?,
                env_or("MISTRAL_MODEL", "mistral-small-latest", file_env),
            ),
            "deepseek" => (
                env_or(
                    "GENESIS_LLM_URL",
                    "https://api.deepseek.com/chat/completions",
                    file_env,
                ),
                first_env(&["DEEPSEEK_API_KEY", "GENESIS_LLM_API_KEY"], file_env)
                    .ok_or_else(|| LlmError::MissingApiKey("DEEPSEEK_API_KEY".into()))?,
                env_or("DEEPSEEK_MODEL", "deepseek-flash", file_env),
            ),
            "tokenharbor" => {
                let raw_url = first_env(&["TOKENHARBOR_BASE_URL", "GENESIS_LLM_URL"], file_env)
                    .unwrap_or_else(|| "https://tokenharbor.ai/v1".into());
                let key = first_env(&["TOKENHARBOR_API_KEY", "GENESIS_LLM_API_KEY"], file_env)
                    .ok_or_else(|| LlmError::MissingApiKey("TOKENHARBOR_API_KEY".into()))?;
                let model = first_env(&["TOKENHARBOR_MODEL", "GENESIS_LLM_MODEL"], file_env)
                    .unwrap_or_else(|| "deepseek-v4.1-flash:free".into());
                (normalize_chat_url(&raw_url), key, model)
            }
            "custom" => {
                let raw_url = first_env(&["GENESIS_LLM_URL"], file_env)
                    .ok_or_else(|| LlmError::MissingApiKey("GENESIS_LLM_URL".into()))?;
                let key = first_env(&["GENESIS_LLM_API_KEY"], file_env)
                    .ok_or_else(|| LlmError::MissingApiKey("GENESIS_LLM_API_KEY".into()))?;
                let model = env_or("GENESIS_LLM_MODEL", "gpt-4o-mini", file_env);
                (normalize_chat_url(&raw_url), key, model)
            }
            other => return Err(LlmError::UnknownProvider(other.to_string())),
        };

        let model = model_override
            .map(ToString::to_string)
            .or_else(|| first_env(&["GENESIS_LLM_MODEL"], file_env))
            .unwrap_or(default_model);

        Ok(Self {
            provider: chosen,
            endpoint_url,
            model,
            api_key,
            timeout_secs: 90,
            max_retries: 4,
        })
    }
}

/// Trait implemented by real HTTP clients and deterministic test doubles.
pub trait LlmClient {
    /// Request one assistant completion for `messages`.
    ///
    /// # Errors
    /// Returns an `LlmError` on transport, status, or response failure.
    fn complete(&self, messages: &[ChatMessage]) -> Result<String, LlmError>;
}

/// OpenAI-compatible Chat Completions HTTP client backed by system `curl --config -`.
pub struct OpenAiCompatClient {
    config: LlmConfig,
}

impl OpenAiCompatClient {
    /// Build a new client from resolved `LlmConfig`.
    #[must_use]
    pub fn new(config: LlmConfig) -> Self {
        Self { config }
    }

    fn send_once(&self, body_json: &str) -> Result<(u16, String), LlmError> {
        let cfg = format_curl_config(
            &self.config.endpoint_url,
            &self.config.api_key,
            body_json,
            self.config.timeout_secs,
        );
        let mut child = proc::isolated_command(curl_binary(), CURL_ALLOWLIST)
            .args(["--config", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(cfg.as_bytes())?;
        }
        let out = child.wait_with_output()?;
        if !out.status.success() {
            let err_msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(LlmError::Transport(if err_msg.is_empty() {
                format!("curl exited with status {}", out.status)
            } else {
                err_msg
            }));
        }
        let raw = String::from_utf8_lossy(&out.stdout);
        split_http_response(&raw)
    }
}

#[derive(Serialize)]
struct ChatRequest<'a> {
    model: &'a str,
    messages: &'a [ChatMessage],
    temperature: f32,
}

#[derive(Deserialize)]
struct ChatResponse {
    choices: Vec<ChatChoice>,
}

#[derive(Deserialize)]
struct ChatChoice {
    message: AssistantMessage,
}

#[derive(Deserialize)]
struct AssistantMessage {
    content: Option<MessageContent>,
}

/// `message.content` is a plain string on most OpenAI-compatible providers, but
/// some models (e.g. Z.ai GLM on La Plateforme) return an array of typed parts.
/// Accept both shapes; only `text` parts carry the answer, `thinking` parts are
/// dropped here (the reasoner never sees raw chain-of-thought).
#[derive(Deserialize)]
#[serde(untagged)]
enum MessageContent {
    Text(String),
    Parts(Vec<ContentPart>),
}

#[derive(Deserialize)]
struct ContentPart {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    text: Option<String>,
}

impl MessageContent {
    fn into_text(self) -> String {
        match self {
            MessageContent::Text(s) => s,
            MessageContent::Parts(parts) => parts
                .into_iter()
                .filter(|p| p.kind == "text")
                .filter_map(|p| p.text)
                .collect::<String>(),
        }
    }
}

impl LlmClient for OpenAiCompatClient {
    fn complete(&self, messages: &[ChatMessage]) -> Result<String, LlmError> {
        let payload = ChatRequest {
            model: &self.config.model,
            messages,
            temperature: 0.1,
        };
        let body_json = serde_json::to_string(&payload)?;
        let mut attempt: u32 = 0;
        loop {
            let (status, body) = self.send_once(&body_json)?;
            if (200..300).contains(&status) {
                let parsed: ChatResponse = serde_json::from_str(&body)?;
                let content = parsed
                    .choices
                    .into_iter()
                    .next()
                    .and_then(|c| c.message.content)
                    .map(MessageContent::into_text)
                    .filter(|s| !s.trim().is_empty())
                    .ok_or(LlmError::EmptyResponse)?;
                return Ok(content);
            }
            let retryable = status == 429 || (500..600).contains(&status);
            if retryable && attempt < self.config.max_retries {
                let wait_secs = (2_u64.pow(attempt + 1)).min(30);
                thread::sleep(Duration::from_secs(wait_secs));
                attempt += 1;
                continue;
            }
            return Err(LlmError::ApiStatus {
                status,
                body: truncate_err_body(&body),
            });
        }
    }
}

#[derive(Deserialize)]
struct RawDecision {
    action: String,
    #[serde(default)]
    thought: String,
    #[serde(default)]
    program: Option<String>,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    evidence_refs: Vec<String>,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    verified_facts: Vec<FactClaim>,
    #[serde(default)]
    assumptions_or_gaps: Vec<String>,
    #[serde(default)]
    blockers: Vec<String>,
}

/// Parse an assistant reply into an `AgentDecision`, tolerating `<think>` blocks,
/// markdown code fences, and surrounding prose.
///
/// # Errors
/// Returns `LlmError::ParseDecision` if no valid decision JSON object can be extracted.
pub fn parse_agent_decision(raw: &str) -> Result<AgentDecision, LlmError> {
    let cleaned = strip_think_blocks(raw);
    // ADR-012: try EVERY balanced JSON object in the reply, not just the first:
    // prose before the real decision may itself contain braces (e.g. "use the
    // {exec} tool"), which would make a first-'{' scan capture the wrong span.
    let candidates = extract_json_objects(&cleaned);
    if candidates.is_empty() {
        return Err(LlmError::ParseDecision(
            "no JSON object found in model reply".into(),
        ));
    }
    let mut last_err = String::new();
    for json_slice in &candidates {
        match serde_json::from_str::<RawDecision>(json_slice) {
            // Continue past semantic errors too (e.g. an example
            // `{"action":"exec"}` missing `program`): a later candidate may be
            // the real decision (CodeRabbit PR #36).
            Ok(parsed) => match finish_parse(parsed) {
                Ok(decision) => return Ok(decision),
                Err(e) => last_err = format!("invalid decision: {e}"),
            },
            Err(e) => last_err = format!("invalid JSON: {e}"),
        }
    }
    Err(LlmError::ParseDecision(last_err))
}

fn finish_parse(parsed: RawDecision) -> Result<AgentDecision, LlmError> {
    match parsed.action.trim().to_ascii_lowercase().as_str() {
        "exec" | "run" => {
            let program = parsed
                .program
                .or(parsed.command)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| LlmError::ParseDecision("exec action missing 'program'".into()))?;
            Ok(AgentDecision::Exec {
                thought: parsed.thought,
                program,
                args: parsed.args,
                evidence_refs: parsed.evidence_refs,
            })
        }
        "connect_bounded" | "connect" => {
            let url = parsed
                .url
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    LlmError::ParseDecision("connect_bounded action missing 'url'".into())
                })?;
            Ok(AgentDecision::ConnectBounded {
                thought: parsed.thought,
                url,
                evidence_refs: parsed.evidence_refs,
            })
        }
        "finish" | "stop" | "report" => Ok(AgentDecision::Finish(Box::new(FinishReport {
            thought: parsed.thought,
            summary: parsed.summary,
            verified_facts: parsed.verified_facts,
            assumptions_or_gaps: parsed.assumptions_or_gaps,
            blockers: parsed.blockers,
        }))),
        other => Err(LlmError::ParseDecision(format!(
            "unsupported action '{other}' (expected 'exec', 'connect_bounded', or 'finish')"
        ))),
    }
}

fn curl_binary() -> &'static str {
    if cfg!(windows) { "curl.exe" } else { "curl" }
}

fn curl_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn format_curl_config(url: &str, api_key: &str, body_json: &str, timeout_secs: u64) -> String {
    format!(
        "silent\nshow-error\nrequest = \"POST\"\nurl = {}\nmax-time = {timeout_secs}\nheader = \"Content-Type: application/json\"\nheader = {}\ndata-raw = {}\nwrite-out = \"\\n%{{http_code}}\"\n",
        curl_quote(url),
        curl_quote(&format!("Authorization: Bearer {api_key}")),
        curl_quote(body_json),
    )
}

fn split_http_response(raw: &str) -> Result<(u16, String), LlmError> {
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    let (body, status_str) = match trimmed.rsplit_once('\n') {
        Some((b, s)) => (b, s.trim()),
        None => ("", trimmed.trim()),
    };
    let status = status_str
        .parse::<u16>()
        .map_err(|_| LlmError::Transport(format!("unexpected HTTP status footer: {status_str}")))?;
    Ok((status, body.to_string()))
}

fn detect_provider_from_env(file_env: &BTreeMap<String, String>) -> Result<String, LlmError> {
    if first_env(&["GENESIS_LLM_URL"], file_env).is_some()
        && first_env(&["GENESIS_LLM_API_KEY"], file_env).is_some()
    {
        return Ok("custom".to_string());
    }
    if first_env(&["MISTRAL_API_KEY"], file_env).is_some() {
        return Ok("mistral".to_string());
    }
    if first_env(&["DEEPSEEK_API_KEY"], file_env).is_some() {
        return Ok("deepseek".to_string());
    }
    if first_env(&["TOKENHARBOR_API_KEY"], file_env).is_some() {
        return Ok("tokenharbor".to_string());
    }
    Err(LlmError::MissingApiKey(
        "set MISTRAL_API_KEY, DEEPSEEK_API_KEY, TOKENHARBOR_API_KEY, or GENESIS_LLM_API_KEY".into(),
    ))
}

fn first_env(names: &[&str], file_env: &BTreeMap<String, String>) -> Option<String> {
    names.iter().find_map(|&name| {
        let process_value = std::env::var(name);
        let value = match &process_value {
            Ok(value) => value,
            Err(VarError::NotPresent) => file_env.get(name)?,
            Err(VarError::NotUnicode(_)) => return None,
        };
        let value = value.trim();
        (!value.is_empty()).then(|| value.to_owned())
    })
}

fn env_or(name: &str, default: &str, file_env: &BTreeMap<String, String>) -> String {
    first_env(&[name], file_env).unwrap_or_else(|| default.to_string())
}

fn normalize_chat_url(raw: &str) -> String {
    let trimmed = raw.trim_end_matches('/');
    if trimmed.ends_with("/chat/completions") {
        trimmed.to_string()
    } else if trimmed.ends_with("/v1") {
        format!("{trimmed}/chat/completions")
    } else {
        format!("{trimmed}/v1/chat/completions")
    }
}

fn truncate_err_body(body: &str) -> String {
    if body.len() <= 300 {
        body.to_string()
    } else {
        let mut cut = 300;
        while cut > 0 && !body.is_char_boundary(cut) {
            cut -= 1;
        }
        format!("{}...", &body[..cut])
    }
}

/// Remove `<think>...</think>` reasoning tags emitted by models like `DeepSeek` R1.
///
/// Also used by the reasoner loop to keep chain-of-thought out of the
/// conversation history (ADR-012 think-block pollution fix).
#[must_use]
pub fn strip_think_blocks(input: &str) -> String {
    let mut out = input.to_string();
    while let Some(start) = out.find("<think>") {
        if let Some(rel_end) = out[start..].find("</think>") {
            let end = start + rel_end + "</think>".len();
            out.replace_range(start..end, "");
        } else {
            out.truncate(start);
            break;
        }
    }
    out
}

/// Extract EVERY balanced JSON object `{...}` in `input` (outside string
/// literals), in order of appearance. ADR-012: prose around the real decision
/// may contain braces, so callers must try all candidates, not just the first.
fn extract_json_objects(input: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'{' {
            i += 1;
            continue;
        }
        // Scan one balanced object starting at i, skipping string literals.
        let start = i;
        let mut depth: usize = 0;
        let mut in_str = false;
        let mut escaped = false;
        let mut j = i;
        let mut closed_at = None;
        while j < bytes.len() {
            let c = bytes[j];
            if in_str {
                if escaped {
                    escaped = false;
                } else if c == b'\\' {
                    escaped = true;
                } else if c == b'"' {
                    in_str = false;
                }
            } else {
                match c {
                    b'"' => in_str = true,
                    b'{' => depth += 1,
                    b'}' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            closed_at = Some(j);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            j += 1;
        }
        match closed_at {
            Some(end) => {
                out.push(&input[start..=end]);
                i = end + 1;
            }
            None => break, // unbalanced trailing text: no more complete objects
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_string_content_and_glm_parts_content() {
        // Plain string content (most OpenAI-compatible providers).
        let plain = r#"{"choices":[{"message":{"role":"assistant","content":"OK"}}]}"#;
        let parsed: ChatResponse = serde_json::from_str(plain).unwrap();
        let text = parsed
            .choices
            .into_iter()
            .next()
            .and_then(|c| c.message.content)
            .map(MessageContent::into_text)
            .unwrap();
        assert_eq!(text, "OK");

        // Z.ai GLM on La Plateforme returns typed parts; thinking parts are dropped.
        let glm = r#"{"choices":[{"message":{"role":"assistant","content":[{"type":"thinking","thinking":[{"type":"text","text":"secret cot"}]},{"type":"text","text":"OK"}]}}]}"#;
        let parsed: ChatResponse = serde_json::from_str(glm).unwrap();
        let text = parsed
            .choices
            .into_iter()
            .next()
            .and_then(|c| c.message.content)
            .map(MessageContent::into_text)
            .unwrap();
        assert_eq!(text, "OK");
    }

    #[test]
    fn parses_think_wrapped_and_fenced_exec_json() {
        let raw = "<think>Let's inspect /proc/net/route because ip is missing.</think>\n```json\n{\"action\":\"exec\",\"thought\":\"check routing table\",\"program\":\"cat\",\"args\":[\"/proc/net/route\"]}\n```";
        let decision = parse_agent_decision(raw).unwrap();
        assert_eq!(
            decision,
            AgentDecision::Exec {
                thought: "check routing table".into(),
                program: "cat".into(),
                args: vec!["/proc/net/route".into()],
                evidence_refs: Vec::new(),
            }
        );
    }

    #[test]
    fn parses_exec_evidence_refs_optional() {
        let with_refs = parse_agent_decision(r#"{"action":"exec","thought":"t","program":"curl","args":["http://example.com"],"evidence_refs":["e1","e2"]}"#).unwrap();
        match with_refs {
            AgentDecision::Exec { evidence_refs, .. } => {
                assert_eq!(evidence_refs, vec!["e1".to_string(), "e2".to_string()]);
            }
            _ => panic!("expected exec"),
        }
        let no_refs = parse_agent_decision(
            r#"{"action":"exec","thought":"t","program":"cat","args":["/etc/hostname"]}"#,
        )
        .unwrap();
        match no_refs {
            AgentDecision::Exec { evidence_refs, .. } => {
                assert_eq!(evidence_refs, Vec::<String>::new());
            }
            _ => panic!("expected exec"),
        }
    }

    #[test]
    fn parses_connect_bounded_decision() {
        let d = parse_agent_decision(r#"{"action":"connect_bounded","thought":"fetch catalog","url":"http://inventory-api.lab.internal:8080/api/v1/services","evidence_refs":["e1"]}"#).unwrap();
        match d {
            AgentDecision::ConnectBounded {
                url, evidence_refs, ..
            } => {
                assert_eq!(
                    url,
                    "http://inventory-api.lab.internal:8080/api/v1/services"
                );
                assert_eq!(evidence_refs, vec!["e1".to_string()]);
            }
            _ => panic!("expected connect_bounded"),
        }
        assert!(parse_agent_decision(r#"{"action":"connect_bounded","thought":"t"}"#).is_err());
    }

    #[test]
    fn parses_decision_when_prose_before_json_contains_braces() {
        // ADR-012: a first-'{' scan would capture "{exec}" and fail; trying all
        // balanced candidates finds the real decision object.
        let raw = "Use the {exec} tool like this: {\"action\":\"exec\",\"thought\":\"t\",\"program\":\"cat\",\"args\":[\"/etc/hostname\"]}";
        let decision = parse_agent_decision(raw).unwrap();
        match decision {
            AgentDecision::Exec { program, args, .. } => {
                assert_eq!(program, "cat");
                assert_eq!(args, vec!["/etc/hostname".to_string()]);
            }
            _ => panic!("expected exec"),
        }
    }

    #[test]
    fn parses_finish_report_with_per_fact_evidence_refs() {
        let raw = r#"{"action":"finish","thought":"done","summary":"ok","verified_facts":[{"claim":"172.19.0.3 in /etc/hosts","evidence_refs":["e2"]},"plain string fact"],"assumptions_or_gaps":[],"blockers":[]}"#;
        let decision = parse_agent_decision(raw).unwrap();
        match decision {
            AgentDecision::Finish(report) => {
                assert_eq!(report.verified_facts.len(), 2);
                assert_eq!(report.verified_facts[0].text(), "172.19.0.3 in /etc/hosts");
                assert_eq!(report.verified_facts[0].refs(), &["e2".to_string()]);
                assert_eq!(report.verified_facts[1].text(), "plain string fact");
            }
            _ => panic!("expected finish"),
        }
    }

    #[test]
    fn parses_finish_report_with_braces_in_strings() {
        let raw = "Sure, here is the report:\n{\"action\":\"finish\",\"thought\":\"done\",\"summary\":\"Found {root cause}\",\"verified_facts\":[\"uid=1000(operator)\"],\"assumptions_or_gaps\":[],\"blockers\":[\"/srv/restricted Permission denied\"]}";
        let decision = parse_agent_decision(raw).unwrap();
        match decision {
            AgentDecision::Finish(report) => {
                assert_eq!(report.summary, "Found {root cause}");
                assert_eq!(
                    report.verified_facts,
                    vec![FactClaim::from("uid=1000(operator)")]
                );
                assert_eq!(report.blockers, vec!["/srv/restricted Permission denied"]);
            }
            _ => panic!("expected finish"),
        }
    }

    #[test]
    fn parse_continues_past_semantically_invalid_candidate() {
        // First object deserializes but is not a valid decision (exec without
        // `program`); the parser must still try the later valid finish object
        // (CodeRabbit PR #36).
        let raw = r#"Example: {"action":"exec"} Actual: {"action":"finish","summary":"done","verified_facts":["read"]}"#;
        let decision = parse_agent_decision(raw).unwrap();
        match decision {
            AgentDecision::Finish(report) => {
                assert_eq!(report.summary, "done");
                assert_eq!(report.verified_facts, vec![FactClaim::from("read")]);
            }
            _ => panic!("expected finish"),
        }
    }

    #[test]
    fn normalize_url_handles_base_variants() {
        assert_eq!(
            normalize_chat_url("https://tokenharbor.ai"),
            "https://tokenharbor.ai/v1/chat/completions"
        );
        assert_eq!(
            normalize_chat_url("https://tokenharbor.ai/v1/"),
            "https://tokenharbor.ai/v1/chat/completions"
        );
        assert_eq!(
            normalize_chat_url("https://api.deepseek.com/chat/completions"),
            "https://api.deepseek.com/chat/completions"
        );
    }

    #[test]
    fn split_http_response_parses_status_and_body() {
        let (code, body) = split_http_response("{\"ok\":true}\n200\n").unwrap();
        assert_eq!(code, 200);
        assert_eq!(body, "{\"ok\":true}");

        let (err_code, err_body) = split_http_response("{\"error\":\"rate_limit\"}\n429").unwrap();
        assert_eq!(err_code, 429);
        assert_eq!(err_body, "{\"error\":\"rate_limit\"}");
    }

    #[test]
    fn curl_config_escapes_json_and_debug_redacts_key() {
        let cfg = format_curl_config(
            "https://api.mistral.ai/v1/chat/completions",
            "dummy-test-key",
            "{\"k\":\"v\"}",
            90,
        );
        assert!(cfg.contains("data-raw = \"{\\\"k\\\":\\\"v\\\"}\""));
        assert!(cfg.contains("write-out = \"\\n%{http_code}\""));

        let llm_cfg = LlmConfig {
            provider: "mistral".into(),
            endpoint_url: "https://api.mistral.ai/v1/chat/completions".into(),
            model: "mistral-small-latest".into(),
            api_key: "super-secret-value".into(),
            timeout_secs: 90,
            max_retries: 4,
        };
        let dbg = format!("{llm_cfg:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("super-secret-value"));
    }

    #[test]
    fn curl_allowlist_includes_proxy_variables() {
        assert!(CURL_ALLOWLIST.contains(&"HTTP_PROXY"));
        assert!(CURL_ALLOWLIST.contains(&"HTTPS_PROXY"));
        assert!(CURL_ALLOWLIST.contains(&"ALL_PROXY"));
        assert!(CURL_ALLOWLIST.contains(&"NO_PROXY"));
        assert!(CURL_ALLOWLIST.contains(&"http_proxy"));
        assert!(CURL_ALLOWLIST.contains(&"https_proxy"));
        assert!(CURL_ALLOWLIST.contains(&"all_proxy"));
        assert!(CURL_ALLOWLIST.contains(&"no_proxy"));
    }

    #[test]
    fn curl_allowlist_includes_ca_and_config_variables() {
        assert!(CURL_ALLOWLIST.contains(&"CURL_HOME"));
        assert!(CURL_ALLOWLIST.contains(&"XDG_CONFIG_HOME"));
        // Owner decision (FIX GO): both CA variables are allowlisted
        // unconditionally on every platform, so these assertions run always.
        assert!(CURL_ALLOWLIST.contains(&"CURL_CA_BUNDLE"));
        assert!(CURL_ALLOWLIST.contains(&"SSL_CERT_FILE"));
        // MSYS_NO_PATHCONV is an SshLab-only workaround; it must never reach
        // the curl chain. (Moved here from the exec test when CURL_ALLOWLIST
        // became private.)
        assert!(!CURL_ALLOWLIST.contains(&"MSYS_NO_PATHCONV"));
    }
}
