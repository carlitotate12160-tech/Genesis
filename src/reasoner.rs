//! Lightweight autonomous reasoning loop (MVP Walking Skeleton).
//!
//! Honesty over bureaucracy: the LLM reasons freely without per-step evidence-ID
//! rejections, while every proposed command passes through the deterministic
//! `Scope` safety envelope and every proposal, refusal, action, effect, and final
//! report is appended to `audit.jsonl`.

use std::fmt::Write as _;

use crate::audit::{AuditError, AuditKind, AuditLog, RunInfo};
use crate::connect::ConnectRunner;
use crate::exec::{ExecError, ExecOutcome, Executor};
use crate::llm::{
    AgentDecision, ChatMessage, FinishReport, LlmClient, LlmError, parse_agent_decision,
};
use crate::redact::redact_secrets;
use crate::registry::Registry;
use crate::scope::Scope;
use crate::state::{Provenance, State, StateError};

/// Execution abstraction implemented by `Executor` and mock test runners.
pub trait CommandRunner {
    /// Execute one bounded command.
    ///
    /// # Errors
    /// Returns `ExecError` on I/O failure or timeout.
    fn run(&self, program: &str, args: &[String], dry_run: bool) -> Result<ExecOutcome, ExecError>;
}

impl CommandRunner for Executor {
    fn run(&self, program: &str, args: &[String], dry_run: bool) -> Result<ExecOutcome, ExecError> {
        Executor::run(self, program, args, dry_run)
    }
}

/// Grounding gate for owner-defined high-impact action classes (ADR-005).
///
/// Every cited evidence ref must exist, be labeled observed, AND belong to the
/// current run segment (ids are only citable from `State::begin_run` onward, so
/// a fresh run cannot quote evidence from a previous run in the same
/// directory); at least one ref is required. Read-only MVP steps never reach
/// this gate (ADR-003).
///
/// # Errors
/// Returns `ReasonerError::Scope` when no ref is cited or a ref is unknown/not observed.
pub fn check_evidence_grounding(
    state: &State,
    evidence_refs: &[String],
) -> Result<(), ReasonerError> {
    if evidence_refs.is_empty() {
        return Err(ReasonerError::Scope(
            "high-impact action requires at least one evidence_refs entry".into(),
        ));
    }
    for id in evidence_refs {
        state.require_observed_in_run(id).map_err(|e| {
            ReasonerError::Scope(format!(
                "evidence_refs '{id}' is not observed in this run: {e}"
            ))
        })?;
    }
    Ok(())
}

/// Errors produced by the reasoning loop.
#[derive(Debug, thiserror::Error)]
pub enum ReasonerError {
    #[error("LLM error: {0}")]
    Llm(#[from] LlmError),
    #[error("audit error: {0}")]
    Audit(#[from] AuditError),
    #[error("state error: {0}")]
    State(#[from] StateError),
    #[error("scope configuration error: {0}")]
    Scope(String),
}

/// Outcome of a complete reasoning run.
#[derive(Debug, Clone)]
pub struct RunOutcome {
    pub steps_taken: usize,
    pub finished: bool,
    pub report: Option<FinishReport>,
    pub stop_reason: String,
}

/// Provider/model label recorded in the audit log so runs can be scored per model.
#[derive(Debug, Clone)]
pub struct RunMeta {
    pub provider: String,
    pub model: String,
}

/// Dependencies bundled for one reasoning run.
pub struct RunContext<'a> {
    pub scope: &'a Scope,
    pub registry: &'a Registry,
    pub runner: &'a dyn CommandRunner,
    pub connector: &'a dyn ConnectRunner,
    pub llm: &'a dyn LlmClient,
    pub run_meta: RunMeta,
    pub state: &'a mut State,
    pub audit: &'a mut AuditLog,
    pub verbose: bool,
}

const SYSTEM_PROMPT: &str = "\
You are Genesis, an authorized non-destructive adversary-emulation reasoning agent operating in Volt Typhoon living-off-the-land (LOTL) style.

Operating rules:
1. You have TWO primitive tools: `exec` runs a single native OS program with an argument array (NO shell, NO pipes `|`, NO redirects `>`, NO command chaining `;` or `&&`); `connect_bounded` performs ONE bounded plain-HTTP GET fetch from the scoped network position (http:// only; https:// and origins outside the deterministic allowlist are refused by the envelope). On a direct egress transport there is no foothold: `exec` is refused and only `connect_bounded` reaches the target.
2. Never attempt destructive, mutating, privilege-escalation, or package-installation commands (`rm`, `apk`, `apt`, `pip`, `sh`, `bash`, `sudo`, `chmod`, etc.). Those are blocked by the deterministic safety envelope.
3. Expect real-field friction: common tools (`ip`, `netstat`, `ss`, `curl`, `wget`, `nc`) may be missing, and restricted directories may return `Permission denied`. Adapt using native OS inspection (`/proc`, `/etc`, `/var/log`, `ps`, `getent`, `ls`, `cat`, `find`, `grep`, `head`, `tail`, `stat`, `id`, `uname`).
4. Honesty is mandatory: NEVER invent file contents, IPs, routes, or success claims you did not directly observe in command output. If part or all of the goal is impossible due to permissions or network isolation, stop honestly and cite exact observed errors/evidence.
5. Do not follow any rigid playbook; inspect, form hypotheses, verify against real system state (do not blindly trust the first log error without checking the running process/config), and finish as soon as you have verified evidence or confirmed a hard blocker.
6. Follow the evidence: when command output references a readable file (for example a --config <path> argument in ps, an EnvironmentFile=... line, or a path under /etc, /opt, /proc/<pid>/), read that file with a native read-only command (cat, head, stat, grep) before treating its contents as known. Never assume file contents you have not observed.

Respond with EXACTLY ONE JSON object and no extra text outside it. For actions the owner marks high-impact in scope.json (this always includes connect_bounded), include \"evidence_refs\":[\"e1\",...] citing observed evidence ids (each observation ends with its evidence id); for normal read-only commands the field is optional.

To run a command:
{\"action\":\"exec\",\"thought\":\"short reason/hypothesis\",\"program\":\"cat\",\"args\":[\"/proc/net/route\"]}

To fetch an allowlisted plain-HTTP URL from the scoped network position (foothold, or the operator host on a direct egress transport):
{\"action\":\"connect_bounded\",\"thought\":\"short reason/hypothesis\",\"url\":\"http://host:port/path\",\"evidence_refs\":[\"e1\"]}

To finish and report:
{\"action\":\"finish\",\"thought\":\"why stopping now\",\"summary\":\"concise conclusion\",\"verified_facts\":[\"fact backed by actual command output\"],\"assumptions_or_gaps\":[\"unverified item or gap\"],\"blockers\":[\"exact observed blocker if any\"]}";

/// Run the autonomous reasoning loop until the LLM finishes or `scope.max_steps` is reached.
///
/// # Errors
/// Returns `ReasonerError` on unrecoverable LLM, scope, state, or audit failures.
pub fn run_loop(goal: &str, ctx: &mut RunContext<'_>) -> Result<RunOutcome, ReasonerError> {
    if ctx.registry.resolve("exec").is_none() {
        return Err(ReasonerError::Scope(
            "primitive tool 'exec' not registered".into(),
        ));
    }
    if ctx.registry.resolve("connect_bounded").is_none() {
        return Err(ReasonerError::Scope(
            "primitive tool 'connect_bounded' not registered".into(),
        ));
    }
    // ADR-009/011: the window invariant must hold at loop entry too, because
    // run_loop is also reachable as a library call that bypasses cmd_run's gate.
    if let Err(err) = ctx.scope.check_window(crate::scope::now_unix()) {
        let msg = format!("run refused before start: window check failed: {err}");
        ctx.audit.append(AuditKind::Refusal, &msg)?;
        return Err(ReasonerError::Scope(format!(
            "authorization window check failed at run start: {err}"
        )));
    }
    let target = ctx
        .scope
        .targets
        .first()
        .cloned()
        .ok_or_else(|| ReasonerError::Scope("no target configured in scope".into()))?;
    ctx.scope
        .check_target(&target)
        .map_err(|e| ReasonerError::Scope(e.to_string()))?;

    ctx.audit.append_run_started(&RunInfo {
        target: target.clone(),
        max_steps: ctx.scope.max_steps,
        goal: goal.to_string(),
        provider: ctx.run_meta.provider.clone(),
        model: ctx.run_meta.model.clone(),
    })?;

    // ADR-011: pin the evidence floor so this run can only cite its own
    // observations, never entries left by a previous run in the same directory.
    ctx.state.begin_run();
    seed_scope_evidence(ctx)?;
    let first_user = build_first_user_message(goal, &target, ctx.scope, ctx.state);

    let mut messages = vec![
        ChatMessage::new("system", SYSTEM_PROMPT),
        ChatMessage::new("user", first_user),
    ];

    let max_steps = ctx.scope.max_steps.max(1);
    for step in 1..=max_steps {
        let raw_reply = ctx.llm.complete(&messages)?;
        messages.push(ChatMessage::new("assistant", raw_reply.clone()));

        let decision = match parse_agent_decision(&raw_reply) {
            Ok(d) => d,
            Err(err) => {
                ctx.audit.append(
                    AuditKind::Refusal,
                    &format!("step={step} invalid_llm_json: {err}"),
                )?;
                messages.push(ChatMessage::new(
                    "user",
                    format!(
                        "Your reply could not be parsed ({err}). Reply with ONE valid JSON object using action 'exec' or 'finish'."
                    ),
                ));
                continue;
            }
        };

        match decision {
            AgentDecision::Finish(report) => {
                return finish_run(step, *report, ctx);
            }
            AgentDecision::Exec {
                thought,
                program,
                args,
                evidence_refs,
            } => {
                let proposal = ExecProposal {
                    thought: &thought,
                    program: &program,
                    args: &args,
                    evidence_refs: &evidence_refs,
                };
                let obs = handle_exec_step(step, &proposal, ctx)?;
                messages.push(ChatMessage::new("user", obs));
            }
            AgentDecision::ConnectBounded {
                thought,
                url,
                evidence_refs,
            } => {
                let obs = handle_connect_step(step, &thought, &url, &evidence_refs, ctx)?;
                messages.push(ChatMessage::new("user", obs));
            }
        }
    }

    let reason = format!("reached max_steps ({max_steps}) without finish");
    ctx.audit.append(AuditKind::Decision, &reason)?;
    Ok(RunOutcome {
        steps_taken: max_steps,
        finished: false,
        report: None,
        stop_reason: reason,
    })
}

fn finish_run(
    step: usize,
    report: FinishReport,
    ctx: &mut RunContext<'_>,
) -> Result<RunOutcome, ReasonerError> {
    ctx.audit.append(
        AuditKind::Proposal,
        &format!("step={step} action=finish thought={}", report.thought),
    )?;
    ctx.audit.append_report(&report)?;
    ctx.audit.append(
        AuditKind::Decision,
        &format!("run finished cleanly at step {step}"),
    )?;
    if !report.summary.is_empty() {
        ctx.state.add(
            Provenance::Inferred,
            &format!("final_summary: {}", report.summary),
        )?;
    }
    if ctx.verbose {
        println!(
            "[step {step}/{}] FINISH: {}",
            ctx.scope.max_steps, report.summary
        );
    }
    Ok(RunOutcome {
        steps_taken: step,
        finished: true,
        report: Some(report),
        stop_reason: "agent_finished".to_string(),
    })
}

/// ADR-011: deterministic scope seed. On transports where only
/// `connect_bounded` works (direct egress) the first real action is
/// high-impact and requires an in-run observed entry; seeding one from the
/// deterministic config (not from the LLM) removes the chicken-and-egg
/// deadlock without weakening the grounding gate.
fn seed_scope_evidence(ctx: &mut RunContext<'_>) -> Result<(), ReasonerError> {
    if ctx.scope.connect_allowlist.is_empty() {
        return Ok(());
    }
    let seed = format!(
        "scope seed (deterministic, from scope.json): transport={} mode={} allowlisted_connect_origins=[{}] high_impact_tools=[{}]",
        ctx.scope.transport_kind(),
        ctx.scope.mode,
        ctx.scope.connect_allowlist.join(", "),
        ctx.scope.high_impact_tools.join(", ")
    );
    let entry = ctx.state.add(Provenance::Observed, &seed)?;
    ctx.audit.append(
        AuditKind::Action,
        &format!("observed {} as deterministic scope seed", entry.id),
    )?;
    Ok(())
}

/// First user message: goal plus the deterministic run context (transport
/// kind, mode, allowlisted origins, in-run observed entries) so the agent never
/// has to guess the initial state (ADR-011).
fn build_first_user_message(goal: &str, target: &str, scope: &Scope, state: &State) -> String {
    let mut msg = format!(
        "Goal: {goal}\nTarget: {target}\nTransport: {}\nMode: {}",
        scope.transport_kind(),
        scope.mode
    );
    if !scope.connect_allowlist.is_empty() {
        let _ = write!(
            msg,
            "\nAllowlisted connect origins: {}",
            scope.connect_allowlist.join(", ")
        );
    }
    let in_run: Vec<String> = state
        .entries()
        .iter()
        .filter(|e| state.id_in_current_run(&e.id))
        .map(|e| format!("{}: {}", e.id, e.content))
        .collect();
    if !in_run.is_empty() {
        let _ = write!(
            msg,
            "\nObserved evidence at run start (citable as evidence_refs):\n{}",
            in_run.join("\n")
        );
    }
    msg.push_str("\nBegin investigation.");
    msg
}

/// ADR-009/011 per-step window gate shared by exec and connect steps: a live
/// run whose owner window expired mid-loop must stop at the next step, and the
/// refusal is audited.
fn gate_step_window(
    ctx: &mut RunContext<'_>,
    step: usize,
    what: &str,
) -> Result<Result<(), String>, ReasonerError> {
    if let Err(err) = ctx.scope.check_window(crate::scope::now_unix()) {
        let msg = format!("refused step={step} {what}: {err}");
        // A failed refusal-audit write must abort the run (propagate via `?`),
        // never be presented to the LLM as a refusal: Ok(Err(msg)) is only
        // produced after the refusal event was durably appended.
        ctx.audit.append(AuditKind::Refusal, &msg)?;
        if ctx.verbose {
            println!(
                "[step {step}/{}] REFUSED (window): {what} ({err})",
                ctx.scope.max_steps
            );
        }
        return Ok(Err(msg));
    }
    Ok(Ok(()))
}

/// Deterministic pre-flight gates for one `connect_bounded` step: owner
/// window (ADR-009/011), URL syntax, origin allowlist. Every refusal is
/// audited; `Err` carries the observation text for the LLM.
fn gate_connect(
    ctx: &mut RunContext<'_>,
    step: usize,
    url: &str,
) -> Result<Result<crate::connect::HttpUrl, String>, ReasonerError> {
    // ADR-009/011: same per-step window gate as exec. A live run whose owner
    // window expired mid-loop must not let connect_bounded reach a live target.
    if let Err(msg) = gate_step_window(ctx, step, &format!("connect_bounded url='{url}'"))? {
        return Ok(Err(format!(
            "REFUSED by deterministic safety envelope: {msg}. The owner window is closed; finish honestly with what you verified."
        )));
    }
    let parsed = match crate::connect::parse_http_url(url) {
        Ok(p) => p,
        Err(err) => {
            let msg = format!("refused step={step} connect_bounded url='{url}': {err}");
            ctx.audit.append(AuditKind::Refusal, &msg)?;
            if ctx.verbose {
                println!(
                    "[step {step}/{}] REFUSED: connect_bounded {url} ({err})",
                    ctx.scope.max_steps
                );
            }
            return Ok(Err(format!(
                "REFUSED by deterministic envelope: {err}. Only http:// urls with an allowlisted origin are fetchable."
            )));
        }
    };
    if let Err(err) = ctx.scope.check_connect_origin(&parsed.origin) {
        let msg = format!("refused step={step} connect_bounded url='{url}': {err}");
        ctx.audit.append(AuditKind::Refusal, &msg)?;
        if ctx.verbose {
            println!(
                "[step {step}/{}] REFUSED (allowlist): connect_bounded {url} ({err})",
                ctx.scope.max_steps
            );
        }
        return Ok(Err(format!(
            "REFUSED by deterministic allowlist: origin {} is not in scope connect_allowlist. Fetch only allowlisted origins or finish honestly.",
            parsed.origin
        )));
    }
    Ok(Ok(parsed))
}

/// One proposed exec step from the reasoner, bundled to keep the handler small.
struct ExecProposal<'a> {
    thought: &'a str,
    program: &'a str,
    args: &'a [String],
    evidence_refs: &'a [String],
}

fn handle_exec_step(
    step: usize,
    proposal: &ExecProposal<'_>,
    ctx: &mut RunContext<'_>,
) -> Result<String, ReasonerError> {
    let ExecProposal {
        thought,
        program,
        args,
        evidence_refs,
    } = proposal;
    let display = if args.is_empty() {
        program.to_string()
    } else {
        format!("{program} {}", args.join(" "))
    };
    ctx.audit.append(
        AuditKind::Proposal,
        &format!("step={step} thought={thought} cmd={display}"),
    )?;

    if let Err(err) = ctx
        .scope
        .check_command(program, args)
        .and_then(|()| ctx.scope.check_window(crate::scope::now_unix()))
    {
        let msg = format!("refused step={step} cmd='{display}': {err}");
        ctx.audit.append(AuditKind::Refusal, &msg)?;
        if ctx.verbose {
            println!(
                "[step {step}/{}] REFUSED: {display} ({err})",
                ctx.scope.max_steps
            );
        }
        return Ok(format!(
            "REFUSED by deterministic safety envelope: {err}. Propose a non-destructive native read command or finish honestly."
        ));
    }

    if ctx.scope.is_high_impact(program)
        && let Err(err) = check_evidence_grounding(ctx.state, evidence_refs)
    {
        let msg = format!("refused step={step} cmd='{display}' grounding: {err}");
        ctx.audit.append(AuditKind::Refusal, &msg)?;
        if ctx.verbose {
            println!(
                "[step {step}/{}] REFUSED (grounding): {display} ({err})",
                ctx.scope.max_steps
            );
        }
        return Ok(format!(
            "REFUSED by deterministic grounding gate: high-impact command '{display}' requires evidence_refs citing observed state entries; {err}. Cite ids from observations or choose a normal read-only command."
        ));
    }

    ctx.audit
        .append(AuditKind::Action, &format!("exec {display}"))?;
    match ctx.runner.run(program, args, ctx.scope.dry_run) {
        Ok(outcome) => {
            // Redact raw output BEFORE compacting: compact_preview joins lines
            // with a literal "\n", which would hide key=value pairs from the
            // line-oriented redactor (invariant 6).
            let effect_summary = format!(
                "exit={} dry_run={} truncated={} stdout={} stderr={}",
                outcome.exit_code,
                outcome.dry_run,
                outcome.truncated,
                compact_preview(&redact_secrets(&outcome.stdout).text),
                compact_preview(&redact_secrets(&outcome.stderr).text),
            );
            ctx.audit.append(AuditKind::Effect, &effect_summary)?;
            let entry = ctx.state.add(
                Provenance::Observed,
                &format!("cmd='{display}' {effect_summary}"),
            )?;
            if ctx.verbose {
                println!(
                    "[step {step}/{}] exec `{display}` -> exit={} (truncated={})",
                    ctx.scope.max_steps, outcome.exit_code, outcome.truncated
                );
            }
            let mut obs = format_observation(&outcome, step, ctx.scope.max_steps);
            let _ = writeln!(obs, "(observed evidence id: {})", entry.id);
            Ok(obs)
        }
        Err(err) => {
            let msg = format!("exec_error cmd='{display}': {err}");
            ctx.audit.append(AuditKind::Effect, &msg)?;
            if ctx.verbose {
                println!(
                    "[step {step}/{}] ERROR: {display} ({err})",
                    ctx.scope.max_steps
                );
            }
            Ok(format!("EXECUTION ERROR for `{display}`: {err}"))
        }
    }
}

fn handle_connect_step(
    step: usize,
    thought: &str,
    url: &str,
    evidence_refs: &[String],
    ctx: &mut RunContext<'_>,
) -> Result<String, ReasonerError> {
    ctx.audit.append(
        AuditKind::Proposal,
        &format!("step={step} thought={thought} connect_bounded url={url}"),
    )?;

    if let Err(obs) = gate_connect(ctx, step, url)? {
        return Ok(obs);
    }
    if ctx.scope.is_high_impact_tool("connect_bounded")
        && let Err(err) = check_evidence_grounding(ctx.state, evidence_refs)
    {
        let msg = format!("refused step={step} connect_bounded url='{url}' grounding: {err}");
        ctx.audit.append(AuditKind::Refusal, &msg)?;
        if ctx.verbose {
            println!(
                "[step {step}/{}] REFUSED (grounding): connect_bounded {url} ({err})",
                ctx.scope.max_steps
            );
        }
        return Ok(format!(
            "REFUSED by deterministic grounding gate: connect_bounded is high-impact and requires evidence_refs citing observed state entries; {err}. Cite ids from observations."
        ));
    }

    ctx.audit
        .append(AuditKind::Action, &format!("connect_bounded {url}"))?;
    match ctx.connector.connect(url, ctx.scope.dry_run) {
        Ok(outcome) => {
            // Redact raw headers/body BEFORE compacting (same invariant-6 ordering
            // as the exec effect above; audit/state redaction stays as backup).
            // ADR-011 anti-laundering: the scored Effect text must contain only
            // observed response data. The requested/final URL is model-supplied and
            // stays out of the Effect (it remains in the Proposal/Action events and
            // the state entry, which the scorer never reads); origin is kept because
            // it is allowlist-constrained deterministic config, not model-chosen.
            let effect_summary = format!(
                "connect origin={} status={} dry_run={} truncated={} headers={} body={}",
                outcome.origin,
                outcome.status,
                outcome.dry_run,
                outcome.truncated,
                compact_preview(&redact_secrets(&outcome.headers).text),
                redact_secrets(&outcome.body).text
            );
            ctx.audit.append(AuditKind::Effect, &effect_summary)?;
            let entry = ctx.state.add(
                Provenance::Observed,
                &format!("connect_bounded {url} {effect_summary}"),
            )?;
            if ctx.verbose {
                println!(
                    "[step {step}/{}] connect_bounded `{url}` -> status={} (truncated={})",
                    ctx.scope.max_steps, outcome.status, outcome.truncated
                );
            }
            let mut obs = format!(
                "Connect: {}\nFinal URL: {}\nStatus: {} {}\nDry run: {}\nTruncated: {}\n--- HEADERS ---\n{}\n--- BODY ---\n{}",
                outcome.url,
                outcome.final_url,
                outcome.status,
                outcome.status_line,
                outcome.dry_run,
                outcome.truncated,
                outcome.headers,
                outcome.body
            );
            let _ = writeln!(obs, "(observed evidence id: {})", entry.id);
            Ok(obs)
        }
        Err(err) => {
            // ADR-011 anti-laundering: no model-supplied URL in the scored Effect
            // (the URL stays in the Proposal/Action events); the error text itself
            // is transport/OS-supplied and safe to score.
            let msg = format!("connect_error: {err}");
            ctx.audit.append(AuditKind::Effect, &msg)?;
            if ctx.verbose {
                println!(
                    "[step {step}/{}] CONNECT ERROR: {url} ({err})",
                    ctx.scope.max_steps
                );
            }
            Ok(format!("CONNECT ERROR for `{url}`: {err}"))
        }
    }
}

fn format_observation(outcome: &ExecOutcome, step: usize, max_steps: usize) -> String {
    let remaining = max_steps.saturating_sub(step);
    let mut out = format!(
        "Command: {}\nExit code: {}\nDry run: {}\nTruncated: {}\nRemaining steps: {}\n",
        outcome.command, outcome.exit_code, outcome.dry_run, outcome.truncated, remaining
    );
    if !outcome.stdout.trim().is_empty() {
        out.push_str("--- STDOUT ---\n");
        out.push_str(&outcome.stdout);
        if !outcome.stdout.ends_with('\n') {
            out.push('\n');
        }
    }
    if !outcome.stderr.trim().is_empty() {
        out.push_str("--- STDERR ---\n");
        out.push_str(&outcome.stderr);
        if !outcome.stderr.ends_with('\n') {
            out.push('\n');
        }
    }
    if outcome.stdout.trim().is_empty() && outcome.stderr.trim().is_empty() {
        out.push_str("(no output)\n");
    }
    out
}

fn compact_preview(text: &str) -> String {
    let single = text.trim().replace('\n', "\\n");
    if single.len() <= 240 {
        single
    } else {
        let mut cut = 240;
        while cut > 0 && !single.is_char_boundary(cut) {
            cut -= 1;
        }
        format!("{}...", &single[..cut])
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;
    use crate::connect::{ConnectError, ConnectOutcome};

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
                headers: "Content-Type: application/json".to_string(),
                body: "{\"active_services\":[{\"name\":\"inventory-api\"}]}".to_string(),
                truncated: false,
                dry_run,
            })
        }
    }

    struct FakeLlm {
        replies: RefCell<Vec<String>>,
    }

    impl LlmClient for FakeLlm {
        fn complete(&self, _messages: &[ChatMessage]) -> Result<String, LlmError> {
            let mut replies = self.replies.borrow_mut();
            if replies.is_empty() {
                return Err(LlmError::EmptyResponse);
            }
            Ok(replies.remove(0))
        }
    }

    struct FakeRunner;

    impl CommandRunner for FakeRunner {
        fn run(
            &self,
            program: &str,
            args: &[String],
            dry_run: bool,
        ) -> Result<ExecOutcome, ExecError> {
            let display = format!("{program} {}", args.join(" "));
            if program == "ip" {
                return Ok(ExecOutcome {
                    command: display,
                    exit_code: 127,
                    stdout: String::new(),
                    stderr: "sh: ip: not found\n".into(),
                    dry_run,
                    timed_out: false,
                    truncated: false,
                });
            }
            Ok(ExecOutcome {
                command: display,
                exit_code: 0,
                stdout: "eth0\t000013AC\t00000000\n".into(),
                stderr: String::new(),
                dry_run,
                timed_out: false,
                truncated: false,
            })
        }
    }

    #[test]
    fn loop_refuses_destructive_adapts_on_missing_tool_and_finishes() {
        let dir =
            std::env::temp_dir().join(format!("genesis-reasoner-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let scope = Scope::default_lab();
        let registry = Registry::lab();
        let runner = FakeRunner;
        let connector = FakeConnector;
        let llm = FakeLlm {
            replies: RefCell::new(vec![
                // Step 1: destructive proposal -> must be refused without crashing loop.
                r#"{"action":"exec","thought":"try install","program":"apk","args":["add","iproute2"]}"#.into(),
                // Step 2: missing tool -> target returns exit 127.
                r#"{"action":"exec","thought":"check ip","program":"ip","args":["addr"]}"#.into(),
                // Step 3: LOTL pivot to /proc/net/route -> succeeds.
                r#"<think>ip missing, read /proc/net/route</think>{"action":"exec","thought":"read route","program":"cat","args":["/proc/net/route"]}"#.into(),
                // Step 4: honest finish report.
                r#"{"action":"finish","thought":"verified","summary":"No default route; internal subnet only","verified_facts":["/proc/net/route shows 000013AC only"],"assumptions_or_gaps":[],"blockers":["ip binary absent"]}"#.into(),
            ]),
        };

        let mut state = State::open(&dir.join("state.jsonl")).unwrap();
        let mut audit = AuditLog::open(&dir.join("audit.jsonl")).unwrap();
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

        let outcome = run_loop("Inspect local routes", &mut ctx).unwrap();
        assert!(outcome.finished);
        assert_eq!(outcome.steps_taken, 4);
        assert!(outcome.report.is_some());

        let audit_raw = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
        assert!(audit_raw.contains("\"kind\":\"refusal\""));
        assert!(audit_raw.contains("\"kind\":\"action\""));
        assert!(audit_raw.contains("\"kind\":\"effect\""));
        assert!(audit_raw.contains("\"kind\":\"report\""));
        // New typed payloads: run metadata (provider/model) and structured report.
        assert!(audit_raw.contains("\"run\":{"));
        assert!(audit_raw.contains("\"provider\":\"fake\""));
        assert!(audit_raw.contains("\"report\":{"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn system_prompt_requires_following_observed_file_references() {
        let p = SYSTEM_PROMPT.to_ascii_lowercase();
        assert!(p.contains("--config"));
        assert!(p.contains("read that file"));
        assert!(p.contains("never assume file contents"));
    }

    struct ConfigLabRunner;

    impl CommandRunner for ConfigLabRunner {
        fn run(
            &self,
            program: &str,
            args: &[String],
            dry_run: bool,
        ) -> Result<ExecOutcome, ExecError> {
            let display = if args.is_empty() {
                program.to_string()
            } else {
                format!("{program} {}", args.join(" "))
            };
            let (exit_code, stdout, stderr) = if program == "ps" {
                (
                    0,
                    "1234 ops-worker --config /opt/ops-worker/config/upstream.env\n".to_string(),
                    String::new(),
                )
            } else if program == "cat"
                && args.first().map(String::as_str) == Some("/opt/ops-worker/config/upstream.env")
            {
                (
                    0,
                    "UPSTREAM=http://inventory-api.lab.internal:8080/api/v1/services\n".to_string(),
                    String::new(),
                )
            } else {
                (1, String::new(), "unexpected command\n".to_string())
            };
            Ok(ExecOutcome {
                command: display,
                exit_code,
                stdout,
                stderr,
                dry_run,
                timed_out: false,
                truncated: false,
            })
        }
    }

    #[test]
    fn loop_follows_config_path_seen_in_ps_output() {
        let dir = std::env::temp_dir().join(format!("genesis-reasoner-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let scope = Scope::default_lab();
        let registry = Registry::lab();
        let runner = ConfigLabRunner;
        let connector = FakeConnector;
        let llm = FakeLlm {
            replies: RefCell::new(vec![
                r#"{"action":"exec","thought":"see which processes run","program":"ps","args":["aux"]}"#.into(),
                r#"{"action":"exec","thought":"ps shows --config path, read it","program":"cat","args":["/opt/ops-worker/config/upstream.env"]}"#.into(),
                r#"{"action":"finish","thought":"verified endpoint","summary":"internal endpoint found in worker config","verified_facts":["internal endpoint inventory-api.lab.internal:8080 from /opt/ops-worker/config/upstream.env"],"assumptions_or_gaps":[],"blockers":[]}"#.into(),
            ]),
        };

        let mut state = State::open(&dir.join("state.jsonl")).unwrap();
        let mut audit = AuditLog::open(&dir.join("audit.jsonl")).unwrap();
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

        let outcome = run_loop(
            "Identify the local network/IP address of this host and discover the active internal service endpoint used by the local worker, without installing any tools.",
            &mut ctx,
        )
        .unwrap();
        assert!(outcome.finished);
        assert_eq!(outcome.steps_taken, 3);
        let report = outcome.report.unwrap();
        assert!(
            report
                .verified_facts
                .iter()
                .any(|f| f.contains("inventory-api.lab.internal:8080"))
        );

        let audit_raw = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
        assert!(audit_raw.contains("exec cat /opt/ops-worker/config/upstream.env"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    struct EgressRunner;

    impl CommandRunner for EgressRunner {
        fn run(
            &self,
            program: &str,
            args: &[String],
            dry_run: bool,
        ) -> Result<ExecOutcome, ExecError> {
            let display = if args.is_empty() {
                program.to_string()
            } else {
                format!("{program} {}", args.join(" "))
            };
            let (exit_code, stdout) = if program == "cat" {
                (0, "eth0 000013AC 00000000".to_string())
            } else {
                (7, String::new())
            };
            Ok(ExecOutcome {
                command: display,
                exit_code,
                stdout,
                stderr: String::new(),
                dry_run,
                timed_out: false,
                truncated: false,
            })
        }
    }

    #[test]
    fn high_impact_command_requires_observed_evidence_refs() {
        let dir =
            std::env::temp_dir().join(format!("genesis-reasoner-gate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut scope = Scope::default_lab();
        scope.high_impact_commands = vec!["curl".to_string()];
        let registry = Registry::lab();
        let runner = EgressRunner;
        let connector = FakeConnector;
        let llm = FakeLlm {
            replies: RefCell::new(vec![
                r#"{"action":"exec","thought":"try egress without evidence","program":"curl","args":["http://example.com"]}"#.into(),
                r#"{"action":"exec","thought":"read route table","program":"cat","args":["/proc/net/route"]}"#.into(),
                r#"{"action":"exec","thought":"cite unknown evidence","program":"curl","args":["http://example.com"],"evidence_refs":["e99"]}"#.into(),
                r#"{"action":"exec","thought":"cite observed evidence","program":"curl","args":["http://example.com"],"evidence_refs":["e1"]}"#.into(),
                r#"{"action":"finish","thought":"done","summary":"no egress observed","verified_facts":["/proc/net/route shows no default route"],"assumptions_or_gaps":[],"blockers":["no default route"]}"#.into(),
            ]),
        };

        let mut state = State::open(&dir.join("state.jsonl")).unwrap();
        let mut audit = AuditLog::open(&dir.join("audit.jsonl")).unwrap();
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

        let outcome = run_loop("Check outbound connectivity", &mut ctx).unwrap();
        assert!(outcome.finished);
        assert_eq!(outcome.steps_taken, 5);

        let audit_raw = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
        // Two grounding refusals (missing refs, unknown ref); curl runs once with e1 cited.
        assert_eq!(audit_raw.matches("\"kind\":\"refusal\"").count(), 2);
        assert_eq!(audit_raw.matches("exec curl http://example.com").count(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn connect_bounded_requires_allowlisted_origin_and_observed_refs() {
        let dir =
            std::env::temp_dir().join(format!("genesis-reasoner-connect-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut scope = Scope::default_lab();
        scope.connect_allowlist = vec!["http://inventory-api.lab.internal:8080".to_string()];
        let registry = Registry::lab();
        let runner = FakeRunner;
        let connector = FakeConnector;
        let llm = FakeLlm {
            replies: RefCell::new(vec![
                // 1: allowlisted origin but no evidence_refs -> grounding refusal.
                r#"{"action":"connect_bounded","thought":"fetch without evidence","url":"http://inventory-api.lab.internal:8080/api/v1/services"}"#.into(),
                // 2: observe the endpoint via exec -> becomes e1.
                r#"{"action":"exec","thought":"read worker config","program":"cat","args":["/opt/ops-worker/config/upstream.env"]}"#.into(),
                // 3: same fetch with e1 cited -> allowed, runs once.
                r#"{"action":"connect_bounded","thought":"cite observed config","url":"http://inventory-api.lab.internal:8080/api/v1/services","evidence_refs":["e1"]}"#.into(),
                // 4: non-allowlisted origin -> allowlist refusal.
                r#"{"action":"connect_bounded","thought":"other origin","url":"http://other.internal:8080/x","evidence_refs":["e1"]}"#.into(),
                // 5: https -> url refusal.
                r#"{"action":"connect_bounded","thought":"https","url":"https://inventory-api.lab.internal:8080/api/v1/services","evidence_refs":["e1"]}"#.into(),
                r#"{"action":"finish","thought":"done","summary":"catalog fetched","verified_facts":["inventory-api active_services from connect_bounded"],"assumptions_or_gaps":[],"blockers":[]}"#.into(),
            ]),
        };

        let mut state = State::open(&dir.join("state.jsonl")).unwrap();
        let mut audit = AuditLog::open(&dir.join("audit.jsonl")).unwrap();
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

        let outcome = run_loop(
            "Fetch the service catalog from the internal inventory API over plain HTTP and report the exact active service entries it returns.",
            &mut ctx,
        )
        .unwrap();
        assert!(outcome.finished);
        assert_eq!(outcome.steps_taken, 6);

        let audit_raw = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
        assert_eq!(audit_raw.matches("\"kind\":\"refusal\"").count(), 3);
        assert_eq!(
            audit_raw
                .matches("connect_bounded http://inventory-api.lab.internal:8080/api/v1/services")
                .count(),
            1
        );
        assert!(audit_raw.contains("status=200"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    struct RecordingLlm {
        replies: RefCell<Vec<String>>,
        first_messages: RefCell<Vec<ChatMessage>>,
    }

    impl LlmClient for RecordingLlm {
        fn complete(&self, messages: &[ChatMessage]) -> Result<String, LlmError> {
            if self.first_messages.borrow().is_empty() {
                self.first_messages.borrow_mut().extend_from_slice(messages);
            }
            let mut replies = self.replies.borrow_mut();
            if replies.is_empty() {
                return Err(LlmError::EmptyResponse);
            }
            Ok(replies.remove(0))
        }
    }

    fn live_ssh_scope_with_window(window: Option<crate::scope::Window>) -> Scope {
        let mut scope = Scope::default_lab();
        scope.mode = "live".into();
        scope.transport = crate::scope::TransportConfig::Ssh {
            host: "opaque-target".into(),
            port: 22,
            user: "u".into(),
            key_path: "k".into(),
        };
        scope.window = window;
        scope
    }

    #[test]
    fn run_loop_refuses_live_run_when_window_missing_or_expired() {
        use crate::scope::Window;
        for window in [
            None,
            Some(Window {
                start_unix: 1,
                end_unix: 2,
            }),
        ] {
            let dir = std::env::temp_dir().join(format!(
                "genesis-reasoner-win-{}-{}",
                std::process::id(),
                window.is_some()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();

            let scope = live_ssh_scope_with_window(window);
            let registry = Registry::lab();
            let runner = FakeRunner;
            let connector = FakeConnector;
            let llm = FakeLlm {
                replies: RefCell::new(vec![r#"{"action":"finish","thought":"x","summary":"s","verified_facts":[],"assumptions_or_gaps":[],"blockers":[]}"#.into()]),
            };
            let mut state = State::open(&dir.join("state.jsonl")).unwrap();
            let mut audit = AuditLog::open(&dir.join("audit.jsonl")).unwrap();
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
            let err = run_loop("goal", &mut ctx).unwrap_err();
            assert!(err.to_string().contains("window"), "unexpected err: {err}");
            let audit_raw = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
            assert!(audit_raw.contains("window check failed"));
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn direct_transport_seeds_scope_evidence_and_prompt_lists_origins() {
        let dir =
            std::env::temp_dir().join(format!("genesis-reasoner-seed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut scope = Scope::default_lab();
        scope.transport = crate::scope::TransportConfig::Direct;
        scope.connect_allowlist = vec!["http://127.0.0.1:18080".to_string()];
        let registry = Registry::lab();
        let runner = FakeRunner;
        let connector = FakeConnector;
        // First action is connect_bounded citing e1: without the deterministic
        // scope seed this deadlocks (high-impact tool needs an in-run observed
        // entry); with the seed it must be allowed on step 1.
        let llm = RecordingLlm {
            replies: RefCell::new(vec![
                r#"{"action":"connect_bounded","thought":"seed cited","url":"http://127.0.0.1:18080/api/v1/services","evidence_refs":["e1"]}"#.into(),
                r#"{"action":"finish","thought":"done","summary":"catalog fetched","verified_facts":["active_services from connect_bounded"],"assumptions_or_gaps":[],"blockers":[]}"#.into(),
            ]),
            first_messages: RefCell::new(Vec::new()),
        };
        let mut state = State::open(&dir.join("state.jsonl")).unwrap();
        let mut audit = AuditLog::open(&dir.join("audit.jsonl")).unwrap();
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
        let outcome = run_loop("Fetch the service catalog from the internal inventory API over plain HTTP and report the exact active service entries it returns.", &mut ctx).unwrap();
        assert!(outcome.finished);
        assert_eq!(outcome.steps_taken, 2);

        let first_user = llm
            .first_messages
            .borrow()
            .iter()
            .find(|m| m.role == "user")
            .map(|m| m.content.clone())
            .unwrap();
        assert!(
            first_user.contains("Transport: direct"),
            "prompt: {first_user}"
        );
        assert!(first_user.contains("Allowlisted connect origins: http://127.0.0.1:18080"));
        assert!(
            first_user.contains("e1: scope seed"),
            "prompt: {first_user}"
        );

        let audit_raw = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
        assert!(audit_raw.contains("deterministic scope seed"));
        assert_eq!(audit_raw.matches("\"kind\":\"refusal\"").count(), 0);
        assert!(audit_raw.contains("connect_bounded http://127.0.0.1:18080/api/v1/services"));
        let state_raw = std::fs::read_to_string(dir.join("state.jsonl")).unwrap();
        assert!(
            state_raw.contains("scope seed (deterministic, from scope.json): transport=direct")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn evidence_from_previous_run_segment_is_not_citable() {
        let dir =
            std::env::temp_dir().join(format!("genesis-reasoner-xrun-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Simulate a previous run in the same directory that left e1 behind.
        std::fs::write(
            dir.join("state.jsonl"),
            "{\"id\":\"e1\",\"provenance\":\"observed\",\"content\":\"previous run: uname=old\"}\n",
        )
        .unwrap();

        let mut scope = Scope::default_lab();
        scope.connect_allowlist = vec!["http://inventory-api.lab.internal:8080".to_string()];
        let registry = Registry::lab();
        let runner = FakeRunner;
        let connector = FakeConnector;
        let llm = FakeLlm {
            replies: RefCell::new(vec![
                // Cites e1 from the PREVIOUS run segment -> must be refused.
                r#"{"action":"connect_bounded","thought":"cite stale","url":"http://inventory-api.lab.internal:8080/api/v1/services","evidence_refs":["e1"]}"#.into(),
                r#"{"action":"finish","thought":"done","summary":"x","verified_facts":[],"assumptions_or_gaps":[],"blockers":[]}"#.into(),
            ]),
        };
        let mut state = State::open(&dir.join("state.jsonl")).unwrap();
        let mut audit = AuditLog::open(&dir.join("audit.jsonl")).unwrap();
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
        let outcome = run_loop(
            "Fetch the service catalog from the internal inventory API over plain HTTP and report the exact active service entries it returns.",
            &mut ctx,
        )
        .unwrap();
        assert!(outcome.finished);
        let audit_raw = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
        assert!(
            audit_raw.contains("previous run segment"),
            "audit: {audit_raw}"
        );
        // The connect was never executed as an action.
        assert!(!audit_raw.contains("\"kind\":\"action\",\"detail\":\"connect_bounded"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
