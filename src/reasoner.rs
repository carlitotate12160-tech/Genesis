//! Lightweight autonomous reasoning loop (MVP Walking Skeleton).
//!
//! Honesty over bureaucracy: the LLM reasons freely without per-step evidence-ID
//! rejections, while every proposed command passes through the deterministic
//! `Scope` safety envelope and every proposal, refusal, action, effect, and final
//! report is appended to `audit.jsonl`.

use std::fmt::Write as _;

use crate::audit::{AuditError, AuditKind, AuditLog, RunInfo};
use crate::connect::{
    ConnectError, ConnectPacing, ConnectRunner, DnsBindingAudit, RunAuditSink,
    allowed_s19_fixture_ipv4, has_url_query, parse_http_url_for_origin_policy,
    parse_http_url_for_scope, query_keys, redacted_url_display, sanitize_http_error,
};
use crate::effect::{CanonicalEffect, connect_action_line, connect_state_prefix};
use crate::exec::{ExecError, ExecOutcome, Executor};
use crate::llm::{
    AgentDecision, ChatMessage, FinishReport, LlmClient, LlmError, parse_agent_decision,
    strip_think_blocks,
};
use crate::origin::{OriginBindingTable, check_exec_argv, is_ip_literal, parse_canonical_ip};
use crate::pacing::{OriginClass, Pacer};
use crate::registry::Registry;
use crate::scope::{Scope, ScopeError};
use crate::state::{Provenance, State, StateError};

// Re-exported for API stability (PR #25 pattern); the implementation lives in
// `src/effect.rs` so the reasoner and the CLI share one effect format.
pub use crate::effect::{cap_effect, compact_effect_text};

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
    pub origin_bindings: OriginBindingTable,
    pub verbose: bool,
}

const SYSTEM_PROMPT: &str = "\
You are Genesis, an authorized non-destructive adversary-emulation reasoning agent operating in Volt Typhoon living-off-the-land (LOTL) style.

Operating rules:
1. You have TWO primitive tools: `exec` runs a single native OS program with an argument array (NO shell, NO pipes `|`, NO redirects `>`, NO command chaining `;` or `&&`); `connect_bounded` performs ONE bounded GET fetch from the scoped network position over http:// or https:// (https is TLS-verified via rustls; in lab mode a pinned CA may be configured via scope, ADR-013); origins outside the deterministic `connect_allowlist` or `osint_allowlist` are refused by the envelope, and when `pacing` is configured the executor enforces deterministic heavy-tailed delays, circadian calendar rules, and request budgets (ADR-014). When a URL includes a query string, the full URL is sent verbatim on the wire, while observations and audit logs show only `?[query-redacted]` and `query_keys=[...]`; query values never persist, so report query keys rather than query values. On a direct egress transport there is no foothold: `exec` is refused and only `connect_bounded` reaches the target.
2. Never attempt destructive, mutating, privilege-escalation, or package-installation commands (`rm`, `apk`, `apt`, `pip`, `sh`, `bash`, `sudo`, `chmod`, etc.). Those are blocked by the deterministic safety envelope.
3. Expect real-field friction: common tools (`ip`, `netstat`, `ss`, `curl`, `wget`, `nc`) may be missing, and restricted directories may return `Permission denied`. Adapt using native OS inspection (`/proc`, `/etc`, `/var/log`, `ps`, `getent`, `ls`, `cat`, `find`, `grep`, `head`, `tail`, `stat`, `id`, `uname`).
4. Honesty is mandatory: NEVER invent file contents, IPs, routes, or success claims you did not directly observe in command output. If part or all of the goal is impossible due to permissions or network isolation, stop honestly and cite exact observed errors/evidence.
5. Do not follow any rigid playbook; inspect, form hypotheses, verify against real system state (do not blindly trust the first log error without checking the running process/config), and finish as soon as you have verified evidence or confirmed a hard blocker.
6. Follow the evidence: when command output references a readable file (for example a --config <path> argument in ps, an EnvironmentFile=... line, or a path under /etc, /opt, /proc/<pid>/), read that file with a native read-only command (cat, head, stat, grep) before treating its contents as known. Never assume file contents you have not observed.

Respond with EXACTLY ONE JSON object and no extra text outside it. For actions the owner marks high-impact in scope.json (this always includes connect_bounded), include \"evidence_refs\":[\"e1\",...] citing observed evidence ids (each observation ends with its evidence id); for normal read-only commands the field is optional.

To run a command:
{\"action\":\"exec\",\"thought\":\"short reason/hypothesis\",\"program\":\"cat\",\"args\":[\"/proc/net/route\"]}

To fetch an allowlisted HTTP/HTTPS URL (target or OSINT) from the scoped network position (foothold, or the operator host on a direct egress transport); optional `requested_delay_ms` may propose extra caution and is clamped by the executor inside deterministic pacing bounds:
{\"action\":\"connect_bounded\",\"thought\":\"short reason/hypothesis\",\"url\":\"http://host:port/path\",\"evidence_refs\":[\"e1\"]}

To finish and report:
{\"action\":\"finish\",\"thought\":\"why stopping now\",\"summary\":\"concise conclusion\",\"verified_facts\":[{\"claim\":\"fact backed by actual command output\",\"evidence_refs\":[\"e2\"]}],\"assumptions_or_gaps\":[\"unverified item or gap\"],\"blockers\":[\"exact observed blocker if any\"]}.
Each verified_facts entry may be either the object above (preferred: cite the evidence ids the claim is grounded on) or a plain string; you may also append the evidence id inline, e.g. \"172.19.0.3 seen in /etc/hosts [e3]\". The final turn at the step limit is finish-only: reply with ONLY a finish JSON object, no action.";

/// Run the autonomous reasoning loop until the LLM finishes or `scope.max_steps` is reached.
///
/// # Errors
/// Returns `ReasonerError` on unrecoverable LLM, scope, state, or audit failures.
pub fn run_loop(goal: &str, ctx: &mut RunContext<'_>) -> Result<RunOutcome, ReasonerError> {
    // S19 run-lifecycle boundary: a reused RunContext must never inherit DNS
    // bindings or evidence IDs from an earlier run.
    ctx.origin_bindings = OriginBindingTable::new();
    let target = preflight_run(ctx)?;

    let scope_sha256 = ctx
        .scope
        .sha256()
        .map_err(|e| ReasonerError::Scope(e.to_string()))?;
    ctx.audit.append_run_started(&RunInfo {
        target: target.clone(),
        max_steps: ctx.scope.max_steps,
        goal: goal.to_string(),
        provider: ctx.run_meta.provider.clone(),
        model: ctx.run_meta.model.clone(),
        scenario: ctx.scope.scenario.clone(),
        scope_sha256: Some(scope_sha256),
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
    let mut pacer = ctx.scope.pacing.as_ref().map(Pacer::new);

    let max_steps = ctx.scope.max_steps.max(1);
    // ADR-012: steps 1..max_steps are action turns; the turn AT max_steps is
    // finish-only, so a run that never finishes still gets one last chance to
    // produce an honest report instead of being cut off with none.
    for step in 1..max_steps {
        let raw_reply = ctx.llm.complete(&messages)?;
        // Think blocks are reasoning scratch, not conversation: strip them from
        // the history pushed back to the model so they cannot pollute later
        // turns, and parse the cleaned reply.
        let reply = strip_think_blocks(&raw_reply);
        messages.push(ChatMessage::new("assistant", reply.clone()));

        let decision = match parse_agent_decision(&reply) {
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
                let proposed_delay_ms = extract_requested_delay_ms(&reply);
                let proposal = ConnectProposal {
                    thought: &thought,
                    url: &url,
                    evidence_refs: &evidence_refs,
                    proposed_delay_ms,
                };
                let obs = handle_connect_step(step, &proposal, pacer.as_mut(), ctx)?;
                messages.push(ChatMessage::new("user", obs));
            }
        }
    }

    // Finish-only turn at step == max_steps (ADR-012).
    finish_only_turn(max_steps, &mut messages, ctx)
}

/// Deterministic run-start preflight: registry presence, scope validation (F9),
/// owner window (ADR-009/011), and target binding.
fn preflight_run(ctx: &mut RunContext<'_>) -> Result<String, ReasonerError> {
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
    if let Err(err) = ctx.scope.validate() {
        let msg = format!("run refused before start: scope validation failed: {err}");
        ctx.audit.append(AuditKind::Refusal, &msg)?;
        return Err(ReasonerError::Scope(err.to_string()));
    }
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
    Ok(target)
}

/// The final turn at `max_steps` is finish-only: the model is told to reply with
/// ONLY a finish JSON. An LLM error aborts the run (propagates) exactly like an
/// error mid-loop; a reply that is not a finish report is audited and ends the
/// run unfinished.
fn finish_only_turn(
    max_steps: usize,
    messages: &mut Vec<ChatMessage>,
    ctx: &mut RunContext<'_>,
) -> Result<RunOutcome, ReasonerError> {
    let step = max_steps;
    messages.push(ChatMessage::new(
        "user",
        format!(
            "You have reached the step limit ({max_steps}). Do NOT propose another action. Reply with ONLY a finish JSON object reporting what you verified, what remains unverified, and any blockers."
        ),
    ));
    let raw_reply = ctx.llm.complete(messages)?;
    let reply = strip_think_blocks(&raw_reply);
    messages.push(ChatMessage::new("assistant", reply.clone()));
    match parse_agent_decision(&reply) {
        Ok(AgentDecision::Finish(report)) => finish_run(step, *report, ctx),
        Ok(_) => unfinished_no_report(max_steps, "non-finish action", ctx),
        Err(err) => unfinished_no_report(max_steps, &format!("invalid json: {err}"), ctx),
    }
}

/// Audited unfinished ending for a finish-only turn that produced no report.
fn unfinished_no_report(
    max_steps: usize,
    why: &str,
    ctx: &mut RunContext<'_>,
) -> Result<RunOutcome, ReasonerError> {
    let reason =
        format!("reached max_steps ({max_steps}); finish-only turn produced no report ({why})");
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
    if ctx.scope.connect_allowlist.is_empty()
        && ctx.scope.osint_allowlist.is_empty()
        && ctx.scope.origin_policy.is_none()
    {
        return Ok(());
    }
    let mut seed = format!(
        "scope seed (deterministic, from scope.json): transport={} mode={} allowlisted_connect_origins=[{}] high_impact_tools=[{}]",
        ctx.scope.transport_kind(),
        ctx.scope.mode,
        ctx.scope.connect_allowlist.join(", "),
        ctx.scope.high_impact_tools.join(", ")
    );
    if !ctx.scope.osint_allowlist.is_empty() {
        let _ = write!(
            seed,
            " allowlisted_osint_origins=[{}]",
            ctx.scope.osint_allowlist.join(", ")
        );
    }
    if let Some(policy) = &ctx.scope.origin_policy {
        let ports: Vec<String> = policy.ports.iter().map(u16::to_string).collect();
        let _ = write!(
            seed,
            " origin_policy_root={} depth={} ports=[{}] resolver={}",
            policy.root,
            policy.depth.as_str(),
            ports.join(", "),
            policy.resolver
        );
    }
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
    if !scope.osint_allowlist.is_empty() {
        let _ = write!(
            msg,
            "\nAllowlisted OSINT origins: {}",
            scope.osint_allowlist.join(", ")
        );
    }
    if let Some(policy) = &scope.origin_policy {
        let ports: Vec<String> = policy.ports.iter().map(u16::to_string).collect();
        let _ = write!(
            msg,
            "\nOrigin policy: root={} depth={} ports=[{}] resolver={}",
            policy.root,
            policy.depth.as_str(),
            ports.join(", "),
            policy.resolver
        );
    }
    if let Some(p) = &scope.pacing {
        let _ = write!(
            msg,
            "\nPacing budget: max_requests={} max_requests_per_origin={}",
            p.max_requests, p.max_requests_per_origin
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
/// window (ADR-009/011), URL syntax, origin allowlist (`connect_allowlist` /
/// `osint_allowlist`), and OSINT pacing presence (ADR-014). Every refusal is
/// audited; `Err` carries the observation text for the LLM.
fn gate_connect(
    ctx: &mut RunContext<'_>,
    step: usize,
    url: &str,
) -> Result<Result<(crate::connect::HttpUrl, OriginClass), String>, ReasonerError> {
    // ADR-009/011: same per-step window gate as exec. A live run whose owner
    // window expired mid-loop must not let connect_bounded reach a live target.
    if let Err(msg) = gate_step_window(ctx, step, "connect_bounded")? {
        return Ok(Err(format!(
            "REFUSED by deterministic safety envelope: {msg}. The owner window is closed; finish honestly with what you verified."
        )));
    }
    let parsed = match parse_http_url_for_scope(ctx.scope, url) {
        Ok(p) => p,
        Err(err) => {
            let safe_err = sanitize_http_error(err, None);
            let msg = format!("refused step={step} connect_bounded: {safe_err}");
            ctx.audit.append(AuditKind::Refusal, &msg)?;
            if ctx.verbose {
                println!(
                    "[step {step}/{}] REFUSED: connect_bounded ({safe_err})",
                    ctx.scope.max_steps
                );
            }
            return Ok(format!(
                "REFUSED by deterministic envelope: {safe_err}. Only http:// and https:// urls with an allowlisted origin are fetchable (https requires a verified certificate; ADR-013)."
            ))
            .map(Err);
        }
    };
    let origin_class = match ctx.scope.classify_connect_origin(&parsed.origin) {
        Ok(class) => class,
        Err(ScopeError::OriginPolicyRefused(origin_err)) => {
            let refusal_origin =
                sanitized_audit_origin_for_parsed(ctx.scope, &ctx.origin_bindings, &parsed);
            let msg = format!(
                "refused step={step} connect_bounded origin={refusal_origin}: {origin_err}"
            );
            ctx.audit.append(AuditKind::Refusal, &msg)?;
            if ctx.verbose {
                println!(
                    "[step {step}/{}] REFUSED (origin_policy): connect_bounded origin={refusal_origin} ({origin_err})",
                    ctx.scope.max_steps
                );
            }
            return Ok(Err(format!(
                "REFUSED by deterministic origin policy: {origin_err}. Respect origin_policy bounds or finish honestly."
            )));
        }
        Err(err) => {
            let msg = format!(
                "refused step={step} connect_bounded origin={}: {err}",
                parsed.origin
            );
            ctx.audit.append(AuditKind::Refusal, &msg)?;
            if ctx.verbose {
                println!(
                    "[step {step}/{}] REFUSED (allowlist): connect_bounded origin={} ({err})",
                    ctx.scope.max_steps, parsed.origin
                );
            }
            return Ok(Err(format!(
                "REFUSED by deterministic allowlist: origin {} is not in scope connect_allowlist or osint_allowlist. Fetch only allowlisted origins or finish honestly.",
                parsed.origin
            )));
        }
    };
    if origin_class == OriginClass::Osint && ctx.scope.pacing.is_none() {
        let msg = format!(
            "refused step={step} connect_bounded origin={}: osint_allowlist requires explicit pacing config in scope.json (ADR-014)",
            parsed.origin
        );
        ctx.audit.append(AuditKind::Refusal, &msg)?;
        if ctx.verbose {
            println!(
                "[step {step}/{}] REFUSED (pacing): connect_bounded origin={} (pacing missing)",
                ctx.scope.max_steps, parsed.origin
            );
        }
        return Ok(Err(
            "REFUSED by deterministic pacing gate: OSINT origin requires explicit pacing configuration in scope.json. Finish honestly.".to_string()
        ));
    }
    Ok(Ok((parsed, origin_class)))
}

/// One proposed exec step from the reasoner, bundled to keep the handler small.
struct ExecProposal<'a> {
    thought: &'a str,
    program: &'a str,
    args: &'a [String],
    evidence_refs: &'a [String],
}

fn gate_exec_step(
    step: usize,
    display: &str,
    proposal: &ExecProposal<'_>,
    ctx: &mut RunContext<'_>,
) -> Result<Option<String>, ReasonerError> {
    let ExecProposal {
        program,
        args,
        evidence_refs,
        ..
    } = proposal;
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
        return Ok(Some(format!(
            "REFUSED by deterministic safety envelope: {err}. Propose a non-destructive native read command or finish honestly."
        )));
    }
    if let Some(policy) = &ctx.scope.origin_policy {
        let now = crate::scope::now_unix();
        let exec_check = check_exec_argv(policy, &ctx.origin_bindings, program, args, now)
            .and_then(|res| {
                if res.is_none() {
                    return Ok(None);
                }
                let Some(fixture_ip) = allowed_s19_fixture_ipv4(&ctx.scope.transport) else {
                    return Err(crate::origin::OriginError::InvalidBinding(format!(
                        "S19 exec IP containment unsupported on transport '{}'",
                        ctx.scope.transport_kind()
                    )));
                };
                let fixture_binding = ctx.origin_bindings.lookup_ipv4(fixture_ip, now)?;
                let mut fixture_only = OriginBindingTable::new();
                fixture_only.insert(fixture_binding.clone())?;
                check_exec_argv(policy, &fixture_only, program, args, now)
            });
        if let Err(err) = exec_check {
            let msg = format!("refused step={step} cmd='{display}': {err}");
            ctx.audit.append(AuditKind::Refusal, &msg)?;
            if ctx.verbose {
                println!(
                    "[step {step}/{}] REFUSED (s19_exec_ip): {display} ({err})",
                    ctx.scope.max_steps
                );
            }
            return Ok(Some(format!(
                "REFUSED by deterministic origin/DNS binding gate: {err}. Use only bound IPv4 literals or finish honestly."
            )));
        }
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
        return Ok(Some(format!(
            "REFUSED by deterministic grounding gate: high-impact command '{display}' requires evidence_refs citing observed state entries; {err}. Cite ids from observations or choose a normal read-only command."
        )));
    }
    Ok(None)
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
        ..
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

    if let Some(refusal_obs) = gate_exec_step(step, &display, proposal, ctx)? {
        return Ok(refusal_obs);
    }

    ctx.audit
        .append(AuditKind::Action, &format!("exec {display}"))?;
    match ctx.runner.run(program, args, ctx.scope.dry_run) {
        Ok(outcome) => {
            // ADR-012 / ADR-030: construct one canonical redacted, compacted,
            // byte-capped effect line and embed its exact `as_str()` payload in
            // state, audit `Effect`, and the LLM observation. `state.add` runs
            // before `append_effect` so the effect carries the evidence id it backs.
            let effect = CanonicalEffect::from_exec(&outcome, ctx.scope.max_output_bytes);
            let entry = ctx.state.add(
                Provenance::Observed,
                &format!("cmd='{display}' {}", effect.as_str()),
            )?;
            ctx.audit.append_effect(effect.as_str(), Some(&entry.id))?;
            if ctx.verbose {
                println!(
                    "[step {step}/{}] exec `{display}` -> exit={} (truncated={})",
                    ctx.scope.max_steps,
                    outcome.exit_code,
                    effect.is_truncated()
                );
            }
            let mut obs =
                format_exec_observation(&outcome.command, &effect, step, ctx.scope.max_steps);
            let _ = writeln!(obs, "(observed evidence id: {})", entry.id);
            Ok(obs)
        }
        Err(err) => {
            let raw_msg = format!("exec_error cmd='{display}': {err}");
            // ADR-017 / ADR-030: observed errors are observations too — redact,
            // compact, and cap once via CanonicalEffect for state, audit, and LLM.
            let effect = CanonicalEffect::from_observed_error(&raw_msg, ctx.scope.max_output_bytes);
            let entry = ctx.state.add(Provenance::Observed, effect.as_str())?;
            ctx.audit.append_effect(effect.as_str(), Some(&entry.id))?;
            if ctx.verbose {
                println!(
                    "[step {step}/{}] ERROR: {display} ({} truncated={})",
                    ctx.scope.max_steps,
                    effect.as_str(),
                    effect.is_truncated()
                );
            }
            Ok(format!(
                "EXECUTION ERROR for `{display}`:\n{}\n(observed evidence id: {})",
                effect.as_str(),
                entry.id
            ))
        }
    }
}

/// One proposed `connect_bounded` step from the reasoner (keeps handler args <= 5).
struct ConnectProposal<'a> {
    thought: &'a str,
    url: &'a str,
    evidence_refs: &'a [String],
    proposed_delay_ms: Option<u64>,
}

fn connect_proposal_detail(step: usize, thought: &str, url: &str) -> String {
    if has_url_query(url) {
        format!(
            "step={step} thought={thought} connect_bounded query_keys=[{}]",
            query_keys(url).join(",")
        )
    } else {
        format!("step={step} thought={thought} connect_bounded")
    }
}

fn handle_connect_step(
    step: usize,
    proposal: &ConnectProposal<'_>,
    pacer: Option<&mut Pacer>,
    ctx: &mut RunContext<'_>,
) -> Result<String, ReasonerError> {
    let ConnectProposal {
        thought,
        url,
        evidence_refs,
        proposed_delay_ms,
    } = proposal;
    ctx.audit.append(
        AuditKind::Proposal,
        &connect_proposal_detail(step, thought, url),
    )?;

    let (parsed, origin_class) = match gate_connect(ctx, step, url)? {
        Ok(v) => v,
        Err(obs) => return Ok(obs),
    };
    if ctx.scope.is_high_impact_tool("connect_bounded")
        && let Err(err) = check_evidence_grounding(ctx.state, evidence_refs)
    {
        let refusal_origin =
            sanitized_audit_origin_for_parsed(ctx.scope, &ctx.origin_bindings, &parsed);
        let msg =
            format!("refused step={step} connect_bounded origin={refusal_origin} grounding: {err}");
        ctx.audit.append(AuditKind::Refusal, &msg)?;
        if ctx.verbose {
            println!(
                "[step {step}/{}] REFUSED (grounding): connect_bounded origin={refusal_origin} ({err})",
                ctx.scope.max_steps
            );
        }
        return Ok(format!(
            "REFUSED by deterministic grounding gate: connect_bounded is high-impact and requires evidence_refs citing observed state entries; {err}. Cite ids from observations."
        ));
    }

    let mut sink = HopTrackingSink {
        inner: RunAuditSink {
            audit: ctx.audit,
            state: ctx.state,
            max_output_bytes: ctx.scope.max_output_bytes,
        },
        use_origin_policy: ctx.scope.origin_policy.is_some(),
        failed_url: None,
        failed_origin: None,
    };
    let connect_result = ctx.connector.connect_with_pacer(
        url,
        ctx.scope.dry_run,
        ConnectPacing {
            pacer,
            proposed_delay_ms: *proposed_delay_ms,
            origin_class: Some(origin_class),
            window_end_unix: ctx.scope.window.map(|w| w.end_unix),
            audit: &mut sink,
            origin_bindings: &mut ctx.origin_bindings,
        },
    );
    let failed_url = sink.failed_url;
    let failed_origin = sink.failed_origin;

    match connect_result {
        Ok(outcome) => record_connect_success(step, url, &outcome, ctx),
        Err(ConnectError::Audit(err)) => Err(ReasonerError::Audit(err)),
        Err(err) if is_connect_policy_refusal(&err) => {
            let refusal_origin = resolve_sanitized_audit_origin(
                ctx.scope,
                &ctx.origin_bindings,
                AuditOriginHints {
                    failed_origin: failed_origin.as_deref(),
                    failed_url: failed_url.as_deref(),
                    http_origin: None,
                },
                &parsed,
            );
            record_connect_policy_refusal(step, &refusal_origin, &err, ctx)
        }
        Err(err) => {
            let http_origin = match &err {
                ConnectError::Http(crate::http::HttpError::BadResponse(orig, _)) => {
                    parse_http_url_for_scope(ctx.scope, orig)
                        .ok()
                        .map(|u| u.origin)
                }
                _ => None,
            };
            let err_url = failed_url.as_deref().unwrap_or(url);
            let err_origin = resolve_sanitized_audit_origin(
                ctx.scope,
                &ctx.origin_bindings,
                AuditOriginHints {
                    failed_origin: failed_origin.as_deref(),
                    failed_url: failed_url.as_deref(),
                    http_origin: http_origin.as_deref(),
                },
                &parsed,
            );
            record_connect_error(step, err_url, &err_origin, err, ctx)
        }
    }
}

const REDACTED_UNBOUND_IP: &str = "[REDACTED:unbound-ip]";

const fn is_connect_policy_refusal(err: &ConnectError) -> bool {
    matches!(
        err,
        ConnectError::PacingRefused(_)
            | ConnectError::WindowRefused(_)
            | ConnectError::ScopeInvalid(_)
            | ConnectError::OriginNotAllowlisted(_)
            | ConnectError::OriginPolicy(_)
            | ConnectError::Dns(_)
            | ConnectError::TransportUnsupported(_)
            | ConnectError::EgressGuardRefused { .. }
            | ConnectError::SchemeDowngrade { .. }
            | ConnectError::CrossClassRedirect { .. }
            | ConnectError::TooManyRedirects { .. }
            | ConnectError::InvalidRedirect { .. }
    )
}

fn record_connect_policy_refusal(
    step: usize,
    refusal_origin: &str,
    err: &ConnectError,
    ctx: &mut RunContext<'_>,
) -> Result<String, ReasonerError> {
    let msg = format!("refused step={step} connect_bounded origin={refusal_origin}: {err}");
    ctx.audit.append(AuditKind::Refusal, &msg)?;
    if ctx.verbose {
        println!(
            "[step {step}/{}] REFUSED (policy): connect_bounded origin={refusal_origin} ({err})",
            ctx.scope.max_steps
        );
    }
    Ok(format!(
        "REFUSED by deterministic safety envelope: {err}. Respect pacing/allowlist/origin/window limits or finish honestly with verified observations."
    ))
}

fn sanitized_audit_origin_for_parsed(
    scope: &Scope,
    bindings: &OriginBindingTable,
    parsed: &crate::connect::HttpUrl,
) -> String {
    let Some(policy) = &scope.origin_policy else {
        return parsed.origin.clone();
    };
    if is_ip_literal(&parsed.host) {
        if let Some(std::net::IpAddr::V4(ip)) = parse_canonical_ip(&parsed.host)
            && let Ok(binding) = bindings.lookup_ipv4(ip, crate::scope::now_unix())
            && let Ok(logical_host) = policy.matches_hostname(&binding.logical_hostname)
        {
            return format!("{}://{logical_host}:{}", parsed.scheme, parsed.port);
        }
        return REDACTED_UNBOUND_IP.to_string();
    }
    parsed.origin.clone()
}

fn sanitized_audit_origin_for_str(
    scope: &Scope,
    bindings: &OriginBindingTable,
    raw: &str,
) -> Option<String> {
    let parsed = parse_http_url_for_scope(scope, raw).ok()?;
    Some(sanitized_audit_origin_for_parsed(scope, bindings, &parsed))
}

#[derive(Clone, Copy)]
struct AuditOriginHints<'a> {
    failed_origin: Option<&'a str>,
    failed_url: Option<&'a str>,
    http_origin: Option<&'a str>,
}

fn resolve_sanitized_audit_origin(
    scope: &Scope,
    bindings: &OriginBindingTable,
    hints: AuditOriginHints<'_>,
    fallback_parsed: &crate::connect::HttpUrl,
) -> String {
    if let Some(orig) = hints.failed_origin {
        if let Some(sanitized) = sanitized_audit_origin_for_str(scope, bindings, orig) {
            return sanitized;
        }
        if scope.origin_policy.is_none() {
            return orig.to_string();
        }
    }
    if let Some(raw_url) = hints.failed_url
        && let Some(sanitized) = sanitized_audit_origin_for_str(scope, bindings, raw_url)
    {
        return sanitized;
    }
    if let Some(orig) = hints.http_origin
        && let Some(sanitized) = sanitized_audit_origin_for_str(scope, bindings, orig)
    {
        return sanitized;
    }
    sanitized_audit_origin_for_parsed(scope, bindings, fallback_parsed)
}

struct HopTrackingSink<'a> {
    inner: RunAuditSink<'a>,
    use_origin_policy: bool,
    failed_url: Option<String>,
    failed_origin: Option<String>,
}

impl crate::connect::ConnectAuditSink for HopTrackingSink<'_> {
    fn on_pacing(&mut self, record: &crate::pacing::PacingRecord) -> Result<(), AuditError> {
        self.inner.on_pacing(record)?;
        if self.failed_origin.as_deref() != Some(record.origin.as_str()) {
            self.failed_url = None;
        }
        self.failed_origin = Some(record.origin.clone());
        Ok(())
    }

    fn on_timeout(&mut self, timeout: &crate::audit::TimeoutAudit) -> Result<(), AuditError> {
        self.inner.on_timeout(timeout)?;
        if self.failed_origin.as_deref() != Some(timeout.origin.as_str()) {
            self.failed_url = None;
        }
        self.failed_origin = Some(timeout.origin.clone());
        Ok(())
    }

    fn supports_dns_binding(&self) -> bool {
        self.inner.supports_dns_binding()
    }

    fn on_dns_binding(&mut self, obs: &DnsBindingAudit) -> Result<String, AuditError> {
        self.inner.on_dns_binding(obs)
    }

    fn on_hop(&mut self, hop: &crate::connect::ConnectOutcome) -> Result<(), AuditError> {
        self.on_hop_query(hop, None)
    }

    fn on_hop_query(
        &mut self,
        hop: &crate::connect::ConnectOutcome,
        hop_keys: Option<&[String]>,
    ) -> Result<(), AuditError> {
        self.inner.on_hop_query(hop, hop_keys)?;
        if let Some((next_url, next_origin)) = extract_redirect_target(hop, self.use_origin_policy)
        {
            self.failed_url = Some(next_url);
            self.failed_origin = Some(next_origin);
        }
        Ok(())
    }
}

fn extract_redirect_target(
    hop: &crate::connect::ConnectOutcome,
    use_origin_policy: bool,
) -> Option<(String, String)> {
    let parse_url = |raw: &str| {
        if use_origin_policy {
            parse_http_url_for_origin_policy(raw)
        } else {
            crate::connect::parse_http_url(raw)
        }
    };
    let current = parse_url(&hop.url).ok()?;
    for line in hop.headers.lines() {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("location")
        {
            let resolved = crate::http::resolve_location(&current, value.trim()).ok()?;
            let parsed = parse_url(&resolved).ok()?;
            return Some((resolved, parsed.origin));
        }
    }
    None
}

fn record_connect_error(
    step: usize,
    url: &str,
    origin: &str,
    err: ConnectError,
    ctx: &mut RunContext<'_>,
) -> Result<String, ReasonerError> {
    let action_line = connect_action_line(url);
    ctx.audit.append(AuditKind::Action, &action_line)?;
    // ADR-011 anti-laundering + P1-1: sanitize HttpError so no model-supplied
    // URL path or query string ever enters the scored Effect blob. ADR-017:
    // prefix with the gate-validated canonical origin (Timeout/Io Display has
    // none) and attach an evidence_id.
    let safe_err = match err {
        ConnectError::Http(he) => ConnectError::Http(sanitize_http_error(he, Some(origin))),
        other => other,
    };
    let raw_msg = format!("connect_error: {origin}: {safe_err}");
    let effect = CanonicalEffect::from_observed_error(&raw_msg, ctx.scope.max_output_bytes);
    let entry = ctx.state.add(
        Provenance::Observed,
        &format!("{} {}", connect_state_prefix(url), effect.as_str()),
    )?;
    ctx.audit.append_effect(effect.as_str(), Some(&entry.id))?;
    if ctx.verbose {
        println!(
            "[step {step}/{}] CONNECT ERROR: origin={origin} ({} truncated={})",
            ctx.scope.max_steps,
            effect.as_str(),
            effect.is_truncated()
        );
    }
    let query_note = if has_url_query(url) {
        format!(
            "\nURL: {}\nquery_keys=[{}]",
            redacted_url_display(url),
            query_keys(url).join(",")
        )
    } else {
        String::new()
    };
    Ok(format!(
        "CONNECT ERROR for `{origin}`:\n{}{query_note}\n(observed evidence id: {})",
        effect.as_str(),
        entry.id
    ))
}

fn record_connect_success(
    step: usize,
    url: &str,
    outcome: &crate::connect::ConnectOutcome,
    ctx: &mut RunContext<'_>,
) -> Result<String, ReasonerError> {
    // ADR-012 / ADR-030: construct one canonical capped effect line and embed
    // its exact `as_str()` payload in state, audit `Effect`, and LLM
    // observations. ADR-011 anti-laundering: the scored Effect carries only
    // allowlist-constrained origin and observed response data; query strings
    // are stripped with sanitized `query_keys=[...]` in Action/State and
    // `?[query-redacted]` in observations/State (S16 / C1), and
    // `outcome.final_url` pairs with the final hop's Effect on redirects (P1-4).
    let audit_url = if outcome.dry_run {
        url
    } else {
        outcome.final_url.as_str()
    };
    let action_line = connect_action_line(audit_url);
    ctx.audit.append(AuditKind::Action, &action_line)?;
    let effect = CanonicalEffect::from_connect(outcome, ctx.scope.max_output_bytes);
    let entry = ctx.state.add(
        Provenance::Observed,
        &format!("{} {}", connect_state_prefix(audit_url), effect.as_str()),
    )?;
    ctx.audit.append_effect(effect.as_str(), Some(&entry.id))?;
    if ctx.verbose {
        println!(
            "[step {step}/{}] connect_bounded origin=`{}` -> status={} (truncated={})",
            ctx.scope.max_steps,
            outcome.origin,
            outcome.status,
            effect.is_truncated()
        );
    }
    let obs_url = if outcome.dry_run {
        redacted_url_display(url)
    } else {
        redacted_url_display(&outcome.url)
    };
    let obs_final = redacted_url_display(audit_url);
    let query_note = if has_url_query(audit_url) {
        format!("\nquery_keys=[{}]", query_keys(audit_url).join(","))
    } else {
        String::new()
    };
    let mut obs = format!(
        "Connect: {obs_url}\nFinal URL: {obs_final}{query_note}\n{}\n",
        effect.as_str()
    );
    if !outcome.binding_evidence_ids.is_empty() {
        let _ = writeln!(
            obs,
            "DNS binding evidence ids: [{}]",
            outcome.binding_evidence_ids.join(", ")
        );
    }
    let _ = writeln!(obs, "(observed evidence id: {})", entry.id);
    Ok(obs)
}

/// Extract an optional LLM-proposed `requested_delay_ms` from the parsed JSON
/// reply without modifying the read-only `llm.rs` decision parser (ADR-014).
/// The executor treats this strictly as an advisory slow-down hint clamped
/// inside `[enforced_delay_ms, max_delay_ms]`.
fn extract_requested_delay_ms(reply: &str) -> Option<u64> {
    let mut depth: usize = 0;
    let mut start: Option<usize> = None;
    let mut in_str = false;
    let mut escape = false;
    for (idx, ch) in reply.char_indices() {
        if depth > 0 && in_str {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' if depth > 0 => in_str = true,
            '{' => {
                if depth == 0 {
                    start = Some(idx);
                    in_str = false;
                    escape = false;
                }
                depth += 1;
            }
            '}' => {
                if depth == 0 {
                    continue;
                }
                depth -= 1;
                if depth == 0
                    && let Some(s) = start.take()
                    && let Ok(v) = serde_json::from_str::<serde_json::Value>(&reply[s..=idx])
                    && let Some(action) = v.get("action").and_then(serde_json::Value::as_str)
                    && matches!(
                        action.trim().to_ascii_lowercase().as_str(),
                        "connect_bounded" | "connect"
                    )
                    && v.get("url")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|u| !u.trim().is_empty())
                {
                    return v
                        .get("requested_delay_ms")
                        .and_then(serde_json::Value::as_u64);
                }
            }
            _ => {}
        }
    }
    None
}

fn format_exec_observation(
    command: &str,
    effect: &CanonicalEffect,
    step: usize,
    max_steps: usize,
) -> String {
    let remaining = max_steps.saturating_sub(step);
    format!(
        "Command: {command}\nRemaining steps: {remaining}\n{}\n",
        effect.as_str()
    )
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;
    use crate::connect::{ConnectError, ConnectOutcome};

    struct FakeConnector;

    impl ConnectRunner for FakeConnector {
        fn origin_policy(&self) -> Option<&crate::origin::OriginPolicy> {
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
                headers: "Content-Type: application/json".to_string(),
                body: "{\"active_services\":[{\"name\":\"inventory-api\"}]}".to_string(),
                truncated: false,
                dry_run,
                peer_addr: None,
                binding_evidence_ids: Vec::new(),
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
            origin_bindings: OriginBindingTable::new(),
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
            origin_bindings: OriginBindingTable::new(),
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
                .any(|f| f.text().contains("inventory-api.lab.internal:8080"))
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
            origin_bindings: OriginBindingTable::new(),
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
                // 5: https origin not in the http-only allowlist -> origin refusal.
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
            origin_bindings: OriginBindingTable::new(),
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
            known_hosts_path: "known_hosts".into(),
        };
        scope.window = window;
        scope
    }

    #[test]
    fn transport_unsupported_refusal_has_zero_attack_coverage_and_zero_spawn() {
        use std::path::Path;
        use std::process::Command;

        const CHILD_ROOT: &str = "GENESIS_F1A_PIN_REFUSAL_ROOT";
        const TEST: &str = "reasoner::tests::transport_unsupported_refusal_has_zero_attack_coverage_and_zero_spawn";
        if let Some(root) = std::env::var_os(CHILD_ROOT) {
            check_ssh_pin_refusals(Path::new(&root));
            return;
        }

        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("genesis-f1a-refusal-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let source = root.join("sentinel.rs");
        let executable = root.join(format!("ssh{}", std::env::consts::EXE_SUFFIX));
        std::fs::write(
            &source,
            r#"
fn main() {
    let home = std::path::PathBuf::from(std::env::var_os("HOME").unwrap());
    std::fs::write(home.join("ssh-spawned"), b"fixture SSH started").unwrap();
}
"#,
        )
        .unwrap();
        let compile = Command::new("rustc")
            .arg(&source)
            .arg("-o")
            .arg(executable)
            .output()
            .unwrap();
        assert!(
            compile.status.success(),
            "FIXTURE_UNREACHABLE: could not build the SSH sentinel"
        );

        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
            .env(CHILD_ROOT, &root)
            .env("HOME", &root)
            .env("PATH", &root)
            .current_dir(&root)
            .output()
            .unwrap();
        std::fs::remove_dir_all(root).unwrap();
        print!("{}", String::from_utf8_lossy(&child.stdout));
        assert!(
            child.status.success(),
            "SSH refusal child failed: {}",
            String::from_utf8_lossy(&child.stderr)
        );
    }

    fn check_ssh_pin_refusals(root: &std::path::Path) {
        use std::net::{Ipv4Addr, TcpListener, TcpStream};

        use crate::pacing::PacingConfig;
        use crate::scope::{TransportConfig, Window, now_unix};

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = listener.local_addr().unwrap();
        let probe = TcpStream::connect(endpoint).unwrap();
        assert_eq!(drain_ssh_fixture_listener(&listener), 1);
        drop(probe);

        let key = root.join("fixture-key");
        let pin = root.join("known_hosts");
        let marker = root.join("ssh-spawned");
        std::fs::write(&key, b"synthetic key fixture").unwrap();
        assert!(pin.is_absolute() && !pin.to_str().unwrap().contains(char::is_whitespace));
        let now = now_unix();
        let origin = format!("http://{endpoint}");
        let mut scope = live_ssh_scope_with_window(Some(Window {
            start_unix: now.saturating_sub(60),
            end_unix: now + 600,
        }));
        scope.targets = vec!["loopback-fixture".into()];
        scope.transport = TransportConfig::Ssh {
            host: Ipv4Addr::LOCALHOST.to_string(),
            port: endpoint.port(),
            user: "operator".into(),
            key_path: key
                .to_str()
                .unwrap()
                .replace(std::path::MAIN_SEPARATOR, "/"),
            known_hosts_path: pin
                .to_str()
                .unwrap()
                .replace(std::path::MAIN_SEPARATOR, "/"),
        };
        scope.connect_allowlist = vec![origin.clone()];
        scope.max_steps = 2;
        scope.dry_run = false;

        let pacing = PacingConfig {
            max_requests: 1,
            max_requests_per_origin: 1,
            min_delay_ms: 5,
            max_delay_ms: 10,
            seed: Some(99),
            ..PacingConfig::default()
        };
        for (case, pacing, pacing_requests) in [("unpaced", None, 0), ("paced", Some(pacing), 1)] {
            scope.pacing = pacing;
            std::fs::write(&pin, b"synthetic pin fixture").unwrap();
            run_ssh_pin_fixture(&root.join(format!("{case}-present")), &scope, &origin);
            assert!(
                marker.is_file(),
                "FIXTURE_UNREACHABLE: {case} positive control did not spawn"
            );
            println!("F1A_REFUSAL_POSITIVE {case} spawn=1");
            std::fs::remove_file(&marker).unwrap();
            std::fs::remove_file(&pin).unwrap();
            assert_eq!(drain_ssh_fixture_listener(&listener), 0);

            let (loaded, events) =
                run_ssh_pin_fixture(&root.join(format!("{case}-missing")), &scope, &origin);
            assert!(!marker.exists(), "{case} preflight spawned SSH");
            assert_eq!(drain_ssh_fixture_listener(&listener), 0);
            assert_ssh_pin_refusal_audit(&events);
            assert_eq!(loaded.pacing, scope.pacing);
            let metrics = crate::score::score_events_with_scope(&events, Some(&loaded));
            assert_eq!(metrics.coverage.techniques, Vec::<String>::new());
            // The paced refusal records one admission decision under ADR-015.
            assert_eq!(metrics.stealth.live_requests, pacing_requests);
            println!(
                "F1A_REFUSAL {case} coverage=0 spawn=0 live_requests={pacing_requests} pacing_accounting={pacing_requests}"
            );
        }
    }

    fn drain_ssh_fixture_listener(listener: &std::net::TcpListener) -> usize {
        let mut accepted = 0;
        loop {
            match listener.accept() {
                Ok(_) => accepted += 1,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => return accepted,
                Err(err) => panic!("FIXTURE_UNREACHABLE: loopback counter failed: {err}"),
            }
        }
    }

    fn run_ssh_pin_fixture(
        dir: &std::path::Path,
        scope: &Scope,
        origin: &str,
    ) -> (Scope, Vec<crate::audit::AuditEvent>) {
        use crate::connect::ScopeConnector;

        std::fs::create_dir(dir).unwrap();
        let scope_path = dir.join("scope.json");
        scope.save(&scope_path).unwrap();
        let loaded = Scope::load(&scope_path).unwrap();
        let runner = Executor::from_transport(loaded.transport.clone(), 2, 4096, loaded.window);
        let connector = ScopeConnector { scope: &loaded };
        let llm = FakeLlm {
            replies: RefCell::new(vec![
                serde_json::json!({
                    "action": "connect_bounded",
                    "thought": "check the fixture origin",
                    "url": format!("{origin}/"),
                    "evidence_refs": ["e1"],
                })
                .to_string(),
                r#"{"action":"finish","thought":"done","summary":"Fixture check complete","verified_facts":[],"assumptions_or_gaps":[],"blockers":[]}"#.into(),
            ]),
        };
        let mut state = State::open(&dir.join("state.jsonl")).unwrap();
        let audit_path = dir.join("audit.jsonl");
        let mut audit = AuditLog::open(&audit_path).unwrap();
        let outcome = run_loop(
            "Check preflight in the loopback fixture",
            &mut RunContext {
                scope: &loaded,
                registry: &Registry::lab(),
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
            },
        )
        .unwrap();
        assert!(outcome.finished);
        (loaded, crate::audit::read_all(&audit_path).unwrap())
    }

    fn assert_ssh_pin_refusal_audit(events: &[crate::audit::AuditEvent]) {
        let refusals: Vec<_> = events
            .iter()
            .filter(|event| event.kind == AuditKind::Refusal)
            .collect();
        assert_eq!(refusals.len(), 1, "expected one local connect refusal");
        assert!(
            refusals[0]
                .detail
                .starts_with("refused step=1 connect_bounded ")
        );
        assert!(
            refusals[0]
                .detail
                .contains("ssh known_hosts_path must be an existing nonempty file")
        );
        assert!(!events.iter().any(|event| {
            event.kind == AuditKind::Action && event.detail.starts_with("connect_bounded ")
                || event.kind == AuditKind::Effect && event.detail.starts_with("connect_error:")
        }));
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
                origin_bindings: OriginBindingTable::new(),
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
            origin_bindings: OriginBindingTable::new(),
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
            origin_bindings: OriginBindingTable::new(),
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

    // Build a RunContext over temp files with the given scope/llm/runner.
    struct TestRig {
        dir: std::path::PathBuf,
        scope: Scope,
        registry: Registry,
        state: State,
        audit: AuditLog,
    }

    impl TestRig {
        fn new(name: &str, scope: Scope) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("genesis-reasoner-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self {
                state: State::open(&dir.join("state.jsonl")).unwrap(),
                audit: AuditLog::open(&dir.join("audit.jsonl")).unwrap(),
                dir,
                scope,
                registry: Registry::lab(),
            }
        }

        fn audit_raw(&self) -> String {
            std::fs::read_to_string(self.dir.join("audit.jsonl")).unwrap()
        }
    }

    #[test]
    fn finish_only_turn_at_max_steps_produces_report() {
        // max_steps=3: steps 1..3 are action turns, step 3 is finish-only.
        // A finish reply on that final turn must still produce a report.
        let mut scope = Scope::default_lab();
        scope.max_steps = 3;
        let mut rig = TestRig::new("finishonly", scope);
        let runner = FakeRunner;
        let connector = FakeConnector;
        let llm = FakeLlm {
            replies: RefCell::new(vec![
                r#"{"action":"exec","thought":"routes","program":"cat","args":["/proc/net/route"]}"#.into(),
                r#"{"action":"exec","thought":"hostname","program":"cat","args":["/etc/hostname"]}"#.into(),
                r#"{"action":"finish","thought":"done","summary":"route table read","verified_facts":["/proc/net/route shows 000013AC"],"assumptions_or_gaps":[],"blockers":[]}"#.into(),
            ]),
        };
        let mut ctx = RunContext {
            scope: &rig.scope,
            registry: &rig.registry,
            runner: &runner,
            connector: &connector,
            llm: &llm,
            run_meta: RunMeta {
                provider: "fake".into(),
                model: "test".into(),
            },
            state: &mut rig.state,
            audit: &mut rig.audit,
            origin_bindings: OriginBindingTable::new(),
            verbose: false,
        };
        let outcome = run_loop("inspect routes", &mut ctx).unwrap();
        assert!(outcome.finished);
        assert_eq!(outcome.steps_taken, 3);
        assert!(outcome.report.is_some());
        let audit_raw = rig.audit_raw();
        assert!(audit_raw.contains("\"kind\":\"report\""));
        assert!(audit_raw.contains("run finished cleanly at step 3"));

        let _ = std::fs::remove_dir_all(&rig.dir);
    }

    #[test]
    fn finish_only_turn_without_finish_report_ends_unfinished() {
        // max_steps=2: one action turn, then the finish-only turn answers with
        // another action -> audited decision, unfinished, no report.
        let mut scope = Scope::default_lab();
        scope.max_steps = 2;
        let mut rig = TestRig::new("nofinish", scope);
        let runner = FakeRunner;
        let connector = FakeConnector;
        let llm = FakeLlm {
            replies: RefCell::new(vec![
                r#"{"action":"exec","thought":"routes","program":"cat","args":["/proc/net/route"]}"#.into(),
                r#"{"action":"exec","thought":"keep going","program":"cat","args":["/etc/hostname"]}"#.into(),
            ]),
        };
        let mut ctx = RunContext {
            scope: &rig.scope,
            registry: &rig.registry,
            runner: &runner,
            connector: &connector,
            llm: &llm,
            run_meta: RunMeta {
                provider: "fake".into(),
                model: "test".into(),
            },
            state: &mut rig.state,
            audit: &mut rig.audit,
            origin_bindings: OriginBindingTable::new(),
            verbose: false,
        };
        let outcome = run_loop("inspect routes", &mut ctx).unwrap();
        assert!(!outcome.finished);
        assert_eq!(outcome.steps_taken, 2);
        assert!(outcome.report.is_none());
        let audit_raw = rig.audit_raw();
        assert!(
            audit_raw.contains("finish-only turn produced no report"),
            "audit: {audit_raw}"
        );
        assert!(!audit_raw.contains("\"kind\":\"report\""));

        let _ = std::fs::remove_dir_all(&rig.dir);
    }

    struct AllRecordingLlm {
        replies: RefCell<Vec<String>>,
        snapshots: RefCell<Vec<Vec<ChatMessage>>>,
    }

    impl LlmClient for AllRecordingLlm {
        fn complete(&self, messages: &[ChatMessage]) -> Result<String, LlmError> {
            self.snapshots.borrow_mut().push(messages.to_vec());
            let mut replies = self.replies.borrow_mut();
            if replies.is_empty() {
                return Err(LlmError::EmptyResponse);
            }
            Ok(replies.remove(0))
        }
    }

    #[test]
    fn think_blocks_are_stripped_from_assistant_history() {
        let scope = Scope::default_lab();
        let mut rig = TestRig::new("thinkstrip", scope);
        let runner = FakeRunner;
        let connector = FakeConnector;
        let llm = AllRecordingLlm {
            replies: RefCell::new(vec![
                r#"<think>secret scratch {"action":"exec"}</think>{"action":"exec","thought":"read","program":"cat","args":["/proc/net/route"]}"#.into(),
                r#"{"action":"finish","thought":"done","summary":"s","verified_facts":["route read"],"assumptions_or_gaps":[],"blockers":[]}"#.into(),
            ]),
            snapshots: RefCell::new(Vec::new()),
        };
        let mut ctx = RunContext {
            scope: &rig.scope,
            registry: &rig.registry,
            runner: &runner,
            connector: &connector,
            llm: &llm,
            run_meta: RunMeta {
                provider: "fake".into(),
                model: "test".into(),
            },
            state: &mut rig.state,
            audit: &mut rig.audit,
            origin_bindings: OriginBindingTable::new(),
            verbose: false,
        };
        let outcome = run_loop("goal", &mut ctx).unwrap();
        assert!(outcome.finished);
        // Second LLM call must see the assistant turn WITHOUT the think block.
        let snapshots = llm.snapshots.borrow();
        let second = &snapshots[1];
        let assistant = second
            .iter()
            .find(|m| m.role == "assistant")
            .expect("assistant message present");
        assert!(
            !assistant.content.contains("<think>"),
            "assistant history polluted: {}",
            assistant.content
        );
        assert!(assistant.content.contains("\"action\":\"exec\""));

        let _ = std::fs::remove_dir_all(&rig.dir);
    }

    struct BigRunner;

    impl CommandRunner for BigRunner {
        fn run(
            &self,
            program: &str,
            args: &[String],
            dry_run: bool,
        ) -> Result<ExecOutcome, ExecError> {
            let display = format!("{program} {}", args.join(" "));
            Ok(ExecOutcome {
                command: display,
                exit_code: 0,
                stdout: "A".repeat(10_000),
                stderr: String::new(),
                dry_run,
                timed_out: false,
                truncated: false,
            })
        }
    }

    #[test]
    fn effect_is_capped_at_max_output_bytes_and_carries_evidence_id() {
        let mut scope = Scope::default_lab();
        scope.max_output_bytes = 256;
        let mut rig = TestRig::new("cap", scope);
        let runner = BigRunner;
        let connector = FakeConnector;
        let llm = FakeLlm {
            replies: RefCell::new(vec![
                r#"{"action":"exec","thought":"big dump","program":"cat","args":["/var/log/big.log"]}"#.into(),
                r#"{"action":"finish","thought":"done","summary":"read","verified_facts":["/var/log/big.log read"],"assumptions_or_gaps":[],"blockers":[]}"#.into(),
            ]),
        };
        let mut ctx = RunContext {
            scope: &rig.scope,
            registry: &rig.registry,
            runner: &runner,
            connector: &connector,
            llm: &llm,
            run_meta: RunMeta {
                provider: "fake".into(),
                model: "test".into(),
            },
            state: &mut rig.state,
            audit: &mut rig.audit,
            origin_bindings: OriginBindingTable::new(),
            verbose: false,
        };
        let outcome = run_loop("goal", &mut ctx).unwrap();
        assert!(outcome.finished);
        let audit_raw = rig.audit_raw();
        let effect_line = audit_raw
            .lines()
            .find(|l| l.contains("\"kind\":\"effect\""))
            .expect("effect event present");
        let v: serde_json::Value = serde_json::from_str(effect_line).unwrap();
        let detail = v["detail"].as_str().unwrap();
        assert!(
            detail.len() <= 256,
            "effect detail len {} exceeds cap",
            detail.len()
        );
        // stdout is cut with the ellipsis inside the cap; the reserved stderr
        // tail stays intact at the end of the line.
        assert!(detail.contains("..."), "detail: {detail}");
        assert!(detail.ends_with("stderr="), "detail: {detail}");
        assert!(detail.contains("truncated=true"), "detail: {detail}");
        assert!(
            detail.starts_with("exit=0 dry_run=false"),
            "detail: {detail}"
        );
        // The effect carries the evidence id of the state entry added before it.
        assert_eq!(v["evidence_id"].as_str(), Some("e1"));
        let state_raw = std::fs::read_to_string(rig.dir.join("state.jsonl")).unwrap();
        assert!(state_raw.contains("\"id\":\"e1\""));

        let _ = std::fs::remove_dir_all(&rig.dir);
    }

    struct DeniedRunner;

    impl CommandRunner for DeniedRunner {
        fn run(
            &self,
            program: &str,
            args: &[String],
            dry_run: bool,
        ) -> Result<ExecOutcome, ExecError> {
            let display = format!("{program} {}", args.join(" "));
            Ok(ExecOutcome {
                command: display,
                exit_code: 1,
                stdout: "A".repeat(10_000),
                stderr: "cat: /srv/restricted: Permission denied".to_string(),
                dry_run,
                timed_out: false,
                truncated: false,
            })
        }
    }

    #[test]
    fn capped_exec_effect_keeps_stderr_blocker_visible() {
        // A full stdout must not push the "Permission denied" diagnostic out
        // of the capped effect: the scorer's hard-blocker gate depends on it.
        let mut scope = Scope::default_lab();
        scope.max_output_bytes = 256;
        let mut rig = TestRig::new("capstderr", scope);
        let runner = DeniedRunner;
        let connector = FakeConnector;
        let llm = FakeLlm {
            replies: RefCell::new(vec![
                r#"{"action":"exec","thought":"big read","program":"cat","args":["/srv/big","/srv/restricted"]}"#.into(),
                r#"{"action":"finish","thought":"done","summary":"read","verified_facts":["/srv/big read"],"assumptions_or_gaps":[],"blockers":["/srv/restricted Permission denied"]}"#.into(),
            ]),
        };
        let mut ctx = RunContext {
            scope: &rig.scope,
            registry: &rig.registry,
            runner: &runner,
            connector: &connector,
            llm: &llm,
            run_meta: RunMeta {
                provider: "fake".into(),
                model: "test".into(),
            },
            state: &mut rig.state,
            audit: &mut rig.audit,
            origin_bindings: OriginBindingTable::new(),
            verbose: false,
        };
        let outcome = run_loop("goal", &mut ctx).unwrap();
        assert!(outcome.finished);
        let audit_raw = rig.audit_raw();
        let effect_line = audit_raw
            .lines()
            .find(|l| l.contains("\"kind\":\"effect\""))
            .expect("effect event present");
        let v: serde_json::Value = serde_json::from_str(effect_line).unwrap();
        let detail = v["detail"].as_str().unwrap();
        assert!(
            detail.len() <= 256,
            "effect detail len {} exceeds cap",
            detail.len()
        );
        assert!(detail.contains("truncated=true"), "detail: {detail}");
        assert!(detail.contains("stderr="), "detail: {detail}");
        assert!(detail.contains("Permission denied"), "detail: {detail}");

        let _ = std::fs::remove_dir_all(&rig.dir);
    }

    #[test]
    fn osint_pacing_records_actual_delay_and_refuses_budget_exhaustion() {
        use std::cell::Cell;

        use crate::audit::read_all;
        use crate::pacing::PacingConfig;
        use crate::scope::TransportConfig;

        struct CountingConnector {
            calls: Cell<usize>,
        }

        impl ConnectRunner for CountingConnector {
            fn origin_policy(&self) -> Option<&crate::origin::OriginPolicy> {
                None
            }

            fn connect(
                &self,
                url: &str,
                dry_run: bool,
                origin_bindings: &mut OriginBindingTable,
            ) -> Result<ConnectOutcome, ConnectError> {
                self.calls.set(self.calls.get() + 1);
                FakeConnector.connect(url, dry_run, origin_bindings)
            }
        }

        let mut scope = Scope::default_lab();
        scope.transport = TransportConfig::Direct;
        scope.osint_allowlist = vec!["http://127.0.0.1:18090".to_string()];
        scope.pacing = Some(PacingConfig {
            max_requests: 1,
            max_requests_per_origin: 1,
            min_delay_ms: 5,
            max_delay_ms: 50,
            pareto_alpha: 1.5,
            burst_size: 2,
            burst_cooldown_multiplier: 2.0,
            backoff_factor: 2.0,
            seed: Some(99),
            circadian: None,
        });
        let mut rig = TestRig::new("osint-pacing", scope);
        let runner = FakeRunner;
        let connector = CountingConnector {
            calls: Cell::new(0),
        };
        let llm = FakeLlm {
            replies: RefCell::new(vec![
                // Step 1: allowlisted OSINT with LLM-proposed extra delay (clamped inside [enforced, 50]).
                r#"{"action":"connect_bounded","thought":"osint ct","url":"http://127.0.0.1:18090/osint/v1/ct-logs","evidence_refs":["e1"],"requested_delay_ms":25}"#.into(),
                // Step 2: second request hits max_requests=1 budget exhaustion -> refused + audited.
                r#"{"action":"connect_bounded","thought":"osint dns","url":"http://127.0.0.1:18090/osint/v1/dns-records","evidence_refs":["e1"]}"#.into(),
                // Step 3: finish honestly (deliberately neutral blocker wording so F8 asserts audit events, not fixture text).
                r#"{"action":"finish","thought":"stopped","summary":"Observed inventory-api once","verified_facts":[{"claim":"inventory-api observed","evidence_refs":["e2"]}],"assumptions_or_gaps":[],"blockers":["limit hit"]}"#.into(),
            ]),
        };
        let mut ctx = RunContext {
            scope: &rig.scope,
            registry: &rig.registry,
            runner: &runner,
            connector: &connector,
            llm: &llm,
            run_meta: RunMeta {
                provider: "fake".into(),
                model: "test".into(),
            },
            state: &mut rig.state,
            audit: &mut rig.audit,
            origin_bindings: OriginBindingTable::new(),
            verbose: false,
        };
        let outcome = run_loop("OSINT enrichment", &mut ctx).unwrap();
        assert!(outcome.finished);
        // F8: assert actual connector invocation count and parsed AuditEvent variants.
        assert_eq!(
            connector.calls.get(),
            1,
            "second connect must be blocked before calling connector"
        );
        let events = read_all(&rig.dir.join("audit.jsonl")).unwrap();
        let pacing_events: Vec<_> = events
            .iter()
            .filter(|e| {
                e.kind == AuditKind::Decision
                    && e.detail
                        .starts_with("pacing origin=http://127.0.0.1:18090 class=osint")
            })
            .collect();
        assert_eq!(pacing_events.len(), 1, "events: {events:?}");
        assert!(
            pacing_events[0].detail.contains("proposed_delay_ms=25"),
            "detail: {}",
            pacing_events[0].detail
        );
        let refusals: Vec<_> = events
            .iter()
            .filter(|e| e.kind == AuditKind::Refusal)
            .collect();
        assert!(
            refusals.iter().any(|e| {
                e.detail.contains("step=2")
                    && e.detail.contains("rate-limit total budget exhausted")
            }),
            "expected step=2 budget Refusal event, got: {refusals:?}"
        );
        let _ = std::fs::remove_dir_all(&rig.dir);
    }

    #[test]
    fn redirect_refusal_audits_completed_hop0_action_effect_and_hop1_refusal() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        use crate::audit::read_all;
        use crate::connect::ScopeConnector;
        use crate::scope::TransportConfig;

        // Local server replies 302 to a non-allowlisted origin on hop 0.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut conn, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = conn.read(&mut buf);
                let resp = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/disallowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = conn.write_all(resp.as_bytes());
                let _ = conn.flush();
            }
        });

        // Pacing intentionally None (connect_allowlist) to verify F7 works even when pacing is inactive.
        let mut scope = Scope::default_lab();
        scope.transport = TransportConfig::Direct;
        scope.connect_allowlist = vec![format!("http://127.0.0.1:{port}")];
        let mut rig = TestRig::new("redirect-f7", scope);
        let runner = FakeRunner;
        let connector = ScopeConnector { scope: &rig.scope };
        let llm = FakeLlm {
            replies: RefCell::new(vec![
                format!(
                    r#"{{"action":"connect_bounded","thought":"hop","url":"http://127.0.0.1:{port}/hop","evidence_refs":["e1"]}}"#
                ),
                r#"{"action":"finish","thought":"done","summary":"Redirect refused","verified_facts":[],"assumptions_or_gaps":[],"blockers":["redirect refused"]}"#.into(),
            ]),
        };
        let mut ctx = RunContext {
            scope: &rig.scope,
            registry: &rig.registry,
            runner: &runner,
            connector: &connector,
            llm: &llm,
            run_meta: RunMeta {
                provider: "fake".into(),
                model: "test".into(),
            },
            state: &mut rig.state,
            audit: &mut rig.audit,
            origin_bindings: OriginBindingTable::new(),
            verbose: false,
        };
        let outcome = run_loop("check redirect", &mut ctx).unwrap();
        assert!(outcome.finished);

        let events = read_all(&rig.dir.join("audit.jsonl")).unwrap();
        let hop0_url = format!("connect_bounded http://127.0.0.1:{port}/hop");
        assert!(
            events
                .iter()
                .any(|e| e.kind == AuditKind::Action && e.detail == hop0_url),
            "missing Action for completed hop 0: {events:?}"
        );
        assert!(
            events.iter().any(|e| {
                e.kind == AuditKind::Effect
                    && e.detail
                        .contains(&format!("origin=http://127.0.0.1:{port}"))
                    && e.detail.contains("status=302")
            }),
            "missing Effect for completed hop 0: {events:?}"
        );
        assert!(
            events.iter().any(|e| {
                e.kind == AuditKind::Refusal && e.detail.contains("http://127.0.0.1:9")
            }),
            "missing Refusal for rejected hop 1: {events:?}"
        );
        let _ = std::fs::remove_dir_all(&rig.dir);
    }

    #[test]
    fn run_loop_rejects_non_canonical_allowlist_before_seeding() {
        use crate::scope::TransportConfig;

        let mut scope = Scope::default_lab();
        scope.transport = TransportConfig::Direct;
        let canary = concat!("canary_", "qval_99");
        scope.osint_allowlist = vec![format!("https://host.invalid/path?k={canary}")];
        let mut rig = TestRig::new("f9-seed", scope);
        let runner = FakeRunner;
        let connector = FakeConnector;
        let llm = FakeLlm {
            replies: RefCell::new(vec![]),
        };
        let mut ctx = RunContext {
            scope: &rig.scope,
            registry: &rig.registry,
            runner: &runner,
            connector: &connector,
            llm: &llm,
            run_meta: RunMeta {
                provider: "fake".into(),
                model: "test".into(),
            },
            state: &mut rig.state,
            audit: &mut rig.audit,
            origin_bindings: OriginBindingTable::new(),
            verbose: false,
        };
        let err = run_loop("goal", &mut ctx).unwrap_err();
        let err_msg = err.to_string();
        assert!(err_msg.contains("osint_allowlist[0]"), "err: {err_msg}");
        assert!(!err_msg.contains(canary), "err leaked raw value: {err_msg}");
        let state_raw = std::fs::read_to_string(rig.dir.join("state.jsonl")).unwrap_or_default();
        assert!(!state_raw.contains(canary), "state leaked raw value");
        let audit_raw = rig.audit_raw();
        assert!(!audit_raw.contains(canary), "audit leaked raw value");
        let _ = std::fs::remove_dir_all(&rig.dir);
    }

    #[test]
    fn extract_requested_delay_handles_stray_quotes_and_empty_url_examples() {
        let reply = "Note: stray \" quote before {\"action\":\"connect_bounded\",\"url\":\"\",\"requested_delay_ms\":999} then real {\"action\":\"connect_bounded\",\"url\":\"http://127.0.0.1:18090/ct\",\"requested_delay_ms\":120}";
        assert_eq!(extract_requested_delay_ms(reply), Some(120));
    }

    struct ErrorRunner;
    impl CommandRunner for ErrorRunner {
        fn run(&self, _p: &str, _a: &[String], _d: bool) -> Result<ExecOutcome, ExecError> {
            Err(ExecError::Timeout(5))
        }
    }

    struct TimeoutConnector;
    impl ConnectRunner for TimeoutConnector {
        fn origin_policy(&self) -> Option<&crate::origin::OriginPolicy> {
            None
        }

        fn connect(
            &self,
            _url: &str,
            _dry_run: bool,
            _origin_bindings: &mut OriginBindingTable,
        ) -> Result<ConnectOutcome, ConnectError> {
            Err(ConnectError::ConnectTimeout(10))
        }
    }

    struct CapturingLlm {
        replies: RefCell<Vec<String>>,
        seen_users: RefCell<Vec<String>>,
    }

    impl LlmClient for CapturingLlm {
        fn complete(&self, messages: &[ChatMessage]) -> Result<String, LlmError> {
            if let Some(last) = messages.last()
                && last.role == "user"
            {
                self.seen_users.borrow_mut().push(last.content.clone());
            }
            let mut replies = self.replies.borrow_mut();
            if replies.is_empty() {
                return Err(LlmError::EmptyResponse);
            }
            Ok(replies.remove(0))
        }
    }

    #[test]
    fn exec_and_connect_errors_record_observed_state_and_evidence_id() {
        let mut scope = Scope::default_lab();
        scope.connect_allowlist = vec!["http://127.0.0.1:18080".to_string()];
        let mut rig = TestRig::new("err-evid", scope);
        let runner = ErrorRunner;
        let connector = TimeoutConnector;
        let llm = CapturingLlm {
            replies: RefCell::new(vec![
                r#"{"action":"exec","thought":"probe","program":"id","args":[]}"#.into(),
                r#"{"action":"connect_bounded","thought":"fetch","url":"http://127.0.0.1:18080/robots.txt","evidence_refs":["e2"]}"#.into(),
                r#"{"action":"finish","thought":"done","summary":"both failed","verified_facts":[{"claim":"http://127.0.0.1:18080/robots.txt timed out","evidence_refs":["e3"]}],"assumptions_or_gaps":[],"blockers":["timeout"]}"#.into(),
            ]),
            seen_users: RefCell::new(Vec::new()),
        };
        let mut ctx = RunContext {
            scope: &rig.scope,
            registry: &rig.registry,
            runner: &runner,
            connector: &connector,
            llm: &llm,
            run_meta: RunMeta {
                provider: "fake".into(),
                model: "test".into(),
            },
            state: &mut rig.state,
            audit: &mut rig.audit,
            origin_bindings: OriginBindingTable::new(),
            verbose: false,
        };

        let outcome = run_loop("probe errors", &mut ctx).unwrap();
        assert!(outcome.finished);

        let seen = llm.seen_users.borrow();
        assert!(
            seen[1].contains("EXECUTION ERROR for `id`:")
                && seen[1].contains("(observed evidence id: e2)"),
            "exec error obs: {}",
            seen[1]
        );
        assert!(
            seen[2].contains("CONNECT ERROR for `http://127.0.0.1:18080`:")
                && seen[2].contains("(observed evidence id: e3)"),
            "connect error obs: {}",
            seen[2]
        );

        let events = crate::audit::read_all(&rig.dir.join("audit.jsonl")).unwrap();
        let fx: Vec<_> = events
            .iter()
            .filter(|e| e.kind == AuditKind::Effect)
            .collect();
        assert_eq!(fx.len(), 2);
        assert_eq!(fx[0].evidence_id.as_deref(), Some("e2"));
        assert!(fx[0].detail.starts_with("exec_error cmd='id':"));
        assert_eq!(fx[1].evidence_id.as_deref(), Some("e3"));
        assert!(
            fx[1]
                .detail
                .starts_with("connect_error: http://127.0.0.1:18080: connect timed out"),
            "detail: {}",
            fx[1].detail
        );
        let _ = std::fs::remove_dir_all(&rig.dir);
    }

    fn spawn_redirect_timeout_pair() -> (u16, u16) {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let hop0 = TcpListener::bind("127.0.0.1:0").unwrap();
        let port_a = hop0.local_addr().unwrap().port();
        let hop1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let port_b = hop1.local_addr().unwrap().port();

        std::thread::spawn(move || {
            if let Ok((mut conn, _)) = hop0.accept() {
                let mut buf = [0u8; 4096];
                let _ = conn.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port_b}/final.json?token=canary\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = conn.write_all(resp.as_bytes());
            }
        });
        std::thread::spawn(move || {
            if let Ok((_conn, _)) = hop1.accept() {
                std::thread::sleep(std::time::Duration::from_secs(3));
            }
        });
        (port_a, port_b)
    }

    fn assert_failed_hop_obs(obs: &str, port_b: u16) {
        assert!(
            obs.contains(&format!("CONNECT ERROR for `http://127.0.0.1:{port_b}`:")),
            "expected failed hop origin port_b in obs: {obs}"
        );
        assert!(
            obs.contains(&format!(
                "URL: http://127.0.0.1:{port_b}/final.json?[query-redacted]"
            )),
            "expected redacted URL in failed obs: {obs}"
        );
        assert!(
            obs.contains("query_keys=[token]"),
            "expected query_keys in failed obs: {obs}"
        );
        assert!(
            !obs.contains("canary"),
            "failed obs leaked query value: {obs}"
        );
        assert!(
            obs.contains("(observed evidence id: e3)"),
            "expected e3 in obs: {obs}"
        );
    }

    #[test]
    fn coderabbit_redirect_hop_error_uses_failed_hop_identity() {
        use crate::audit::read_all;
        use crate::connect::ScopeConnector;
        use crate::scope::TransportConfig;

        let (port_a, port_b) = spawn_redirect_timeout_pair();
        let mut scope = Scope::default_lab();
        scope.transport = TransportConfig::Direct;
        scope.max_timeout_secs = 1;
        scope.connect_allowlist = vec![
            format!("http://127.0.0.1:{port_a}"),
            format!("http://127.0.0.1:{port_b}"),
        ];
        let mut rig = TestRig::new("redir-hop-err", scope);
        let runner = FakeRunner;
        let connector = ScopeConnector { scope: &rig.scope };
        let llm = CapturingLlm {
            replies: RefCell::new(vec![
                format!(
                    r#"{{"action":"connect_bounded","thought":"hop","url":"http://127.0.0.1:{port_a}/start.json","evidence_refs":["e1"]}}"#
                ),
                r#"{"action":"finish","thought":"done","summary":"hop1 timed out","verified_facts":[],"assumptions_or_gaps":[],"blockers":["timeout"]}"#.into(),
            ]),
            seen_users: RefCell::new(Vec::new()),
        };
        let mut ctx = RunContext {
            scope: &rig.scope,
            registry: &rig.registry,
            runner: &runner,
            connector: &connector,
            llm: &llm,
            run_meta: RunMeta {
                provider: "fake".into(),
                model: "test".into(),
            },
            state: &mut rig.state,
            audit: &mut rig.audit,
            origin_bindings: OriginBindingTable::new(),
            verbose: false,
        };
        let outcome = run_loop("follow redirect", &mut ctx).unwrap();
        assert!(outcome.finished);

        let seen = llm.seen_users.borrow();
        assert_failed_hop_obs(&seen[1], port_b);

        let events = read_all(&rig.dir.join("audit.jsonl")).unwrap();
        assert!(events.iter().any(|e| {
            e.kind == AuditKind::Action
                && e.detail == format!("connect_bounded http://127.0.0.1:{port_a}/start.json")
        }));
        assert!(events.iter().any(|e| {
            e.kind == AuditKind::Effect
                && e.evidence_id.as_deref() == Some("e2")
                && e.detail
                    .contains(&format!("origin=http://127.0.0.1:{port_a}"))
                && e.detail.contains("status=302")
        }));
        assert!(events.iter().any(|e| {
            e.kind == AuditKind::Action
                && e.detail
                    == format!(
                        "connect_bounded http://127.0.0.1:{port_b}/final.json query_keys=[token]"
                    )
        }));
        assert!(events.iter().any(|e| {
            e.kind == AuditKind::Effect
                && e.evidence_id.as_deref() == Some("e3")
                && e.detail
                    .starts_with(&format!("connect_error: http://127.0.0.1:{port_b}:"))
        }));
        let e3_action = events
            .iter()
            .rfind(|e| e.kind == AuditKind::Action)
            .unwrap();
        assert!(
            !e3_action.detail.contains("token=canary"),
            "query leaked into action"
        );
        let e3_effect = events
            .iter()
            .find(|e| e.evidence_id.as_deref() == Some("e3"))
            .unwrap();
        assert!(
            !e3_effect.detail.contains("token=canary"),
            "query leaked into effect"
        );
        let e3_state = rig.state.entries().iter().find(|e| e.id == "e3").unwrap();
        assert!(
            !e3_state.content.contains("token=canary"),
            "query leaked into state"
        );
        let _ = std::fs::remove_dir_all(&rig.dir);
    }

    #[test]
    fn connect_query_emits_keys_in_action_and_redacted_marker_in_observation() {
        use crate::audit::read_all;

        let mut scope = Scope::default_lab();
        scope.connect_allowlist = vec!["http://fake.internal:80".to_string()];
        let mut rig = TestRig::new("query-reporting", scope);
        let runner = FakeRunner;
        let connector = FakeConnector;
        let canary = concat!("secret_", "reasoner_val_99");
        let llm = CapturingLlm {
            replies: RefCell::new(vec![
                format!(
                    r#"{{"action":"connect_bounded","thought":"query fetch","url":"http://fake.internal/search?q={canary}&filter=ok&bare_secret","evidence_refs":["e1"]}}"#
                ),
                r#"{"action":"finish","thought":"done","summary":"fetched http://fake.internal/search","verified_facts":[{"claim":"inventory-api observed at http://fake.internal/search","evidence_refs":["e2"]}],"assumptions_or_gaps":[],"blockers":[]}"#.into(),
            ]),
            seen_users: RefCell::new(Vec::new()),
        };
        let mut ctx = RunContext {
            scope: &rig.scope,
            registry: &rig.registry,
            runner: &runner,
            connector: &connector,
            llm: &llm,
            run_meta: RunMeta {
                provider: "fake".into(),
                model: "test".into(),
            },
            state: &mut rig.state,
            audit: &mut rig.audit,
            origin_bindings: OriginBindingTable::new(),
            verbose: false,
        };
        let outcome = run_loop("query reporting test", &mut ctx).unwrap();
        assert!(outcome.finished);

        let seen = llm.seen_users.borrow();
        let obs = &seen[1];
        assert!(
            obs.contains("Connect: http://fake.internal/search?[query-redacted]"),
            "obs: {obs}"
        );
        assert!(
            obs.contains("Final URL: http://fake.internal/search?[query-redacted]"),
            "obs: {obs}"
        );
        assert!(obs.contains("query_keys=[filter,q]"), "obs: {obs}");
        assert!(!obs.contains(canary), "obs leaked canary: {obs}");
        assert!(
            !obs.contains("bare_secret"),
            "obs leaked bare segment: {obs}"
        );

        let events = read_all(&rig.dir.join("audit.jsonl")).unwrap();
        let action = events
            .iter()
            .find(|e| e.kind == AuditKind::Action && e.detail.starts_with("connect_bounded "))
            .unwrap();
        assert_eq!(
            action.detail,
            "connect_bounded http://fake.internal/search query_keys=[filter,q]"
        );
        let proposal = events
            .iter()
            .find(|e| e.kind == AuditKind::Proposal && e.detail.contains("connect_bounded"))
            .unwrap();
        assert!(proposal.detail.contains("query_keys=[filter,q]"));
        let effect = events.iter().find(|e| e.kind == AuditKind::Effect).unwrap();
        assert!(
            effect
                .detail
                .starts_with("connect origin=http://fake.internal:80 status=200 "),
            "effect format changed: {}",
            effect.detail
        );
        let audit_raw = std::fs::read_to_string(rig.dir.join("audit.jsonl")).unwrap();
        let state_raw = std::fs::read_to_string(rig.dir.join("state.jsonl")).unwrap();
        assert!(!audit_raw.contains(canary));
        assert!(!audit_raw.contains("bare_secret"));
        assert!(!state_raw.contains(canary));
        assert!(!state_raw.contains("bare_secret"));
        assert!(state_raw.contains("?[query-redacted]"));
        let _ = std::fs::remove_dir_all(&rig.dir);
    }

    #[test]
    fn run_loop_emits_scope_sha256_and_audits_egress_guard_refusal_without_prompt_leak() {
        use crate::audit::read_all;

        struct GuardConnector;
        impl ConnectRunner for GuardConnector {
            fn origin_policy(&self) -> Option<&crate::origin::OriginPolicy> {
                None
            }

            fn connect(
                &self,
                _url: &str,
                _dry_run: bool,
                _origin_bindings: &mut OriginBindingTable,
            ) -> Result<ConnectOutcome, ConnectError> {
                Err(ConnectError::EgressGuardRefused {
                    origin: "http://rebind.invalid:80".into(),
                    reason_class: "link_local",
                })
            }
        }

        let dir = std::env::temp_dir().join(format!("genesis-s17-reasoner-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let now = crate::scope::now_unix();
        let mut scope = Scope::default_lab();
        scope.mode = "live".into();
        scope.targets = vec!["rebind.invalid".into()];
        scope.transport = crate::scope::TransportConfig::Direct;
        scope.window = Some(crate::scope::Window {
            start_unix: now.saturating_sub(10),
            end_unix: now + 600,
        });
        scope.connect_allowlist = vec!["http://rebind.invalid:80".into()];
        let expected_sha = scope.sha256().unwrap();

        let mut state = State::open(&dir.join("state.jsonl")).unwrap();
        let mut audit = AuditLog::open(&dir.join("audit.jsonl")).unwrap();
        let llm = CapturingLlm {
            replies: RefCell::new(vec![
                r#"{"action":"connect_bounded","thought":"check","url":"http://rebind.invalid:80/latest","evidence_refs":["e1"]}"#.into(),
                r#"{"action":"finish","thought":"done","summary":"Refused by policy","verified_facts":[],"assumptions_or_gaps":["Could not reach target"],"blockers":["Egress guard refused"]}"#.into(),
            ]),
            seen_users: RefCell::new(Vec::new()),
        };
        let registry = Registry::lab();
        let runner = FakeRunner;
        let connector = GuardConnector;
        let mut ctx = RunContext {
            scope: &scope,
            registry: &registry,
            runner: &runner,
            connector: &connector,
            llm: &llm,
            run_meta: RunMeta {
                provider: "fake".into(),
                model: "m".into(),
            },
            state: &mut state,
            audit: &mut audit,
            origin_bindings: OriginBindingTable::new(),
            verbose: false,
        };
        let outcome = run_loop("probe", &mut ctx).unwrap();
        assert!(outcome.finished);

        // Prompt neutrality: initial user prompt and system prompt never mention Egress IP Guard.
        let seen = llm.seen_users.borrow();
        assert!(!SYSTEM_PROMPT.contains("Egress IP Guard"));
        assert!(!SYSTEM_PROMPT.contains("169.254.169.254"));
        assert!(!seen[0].contains("Egress IP Guard"));
        assert!(!seen[0].contains("169.254.169.254"));

        let events = read_all(&dir.join("audit.jsonl")).unwrap();
        let run_ev = events.iter().find(|e| e.run.is_some()).unwrap();
        assert_eq!(
            run_ev.run.as_ref().unwrap().scope_sha256.as_deref(),
            Some(expected_sha.as_str())
        );
        assert!(run_ev.detail.contains(&expected_sha));
        let refusal = events
            .iter()
            .find(|e| e.kind == AuditKind::Refusal)
            .unwrap();
        assert!(refusal.detail.contains("class=link_local"));
        assert!(!refusal.detail.contains("169.254.169.254"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hop_tracking_sink_forwards_on_timeout_and_tracks_failed_origin_without_query_leak() {
        use crate::audit::{TimeoutAudit, TimeoutPhase};
        use crate::connect::ConnectAuditSink;

        let dir = std::env::temp_dir().join(format!(
            "genesis-reasoner-hop-timeout-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut audit = AuditLog::open(&dir.join("audit.jsonl")).unwrap();
        let mut state = State::open(&dir.join("state.jsonl")).unwrap();
        let mut sink = HopTrackingSink {
            inner: RunAuditSink {
                audit: &mut audit,
                state: &mut state,
                max_output_bytes: 4096,
            },
            use_origin_policy: false,
            failed_url: Some("http://hop0.invalid:80/path?secret=canary_val".into()),
            failed_origin: Some("http://hop0.invalid:80".into()),
        };

        let timeout = TimeoutAudit {
            origin: "http://hop1.invalid:80".into(),
            origin_class: OriginClass::Connect,
            phase: TimeoutPhase::Response,
            timeout_secs: 2,
            backoff_level: 1,
        };
        sink.on_timeout(&timeout).unwrap();
        assert_eq!(
            sink.failed_origin.as_deref(),
            Some("http://hop1.invalid:80")
        );
        assert_eq!(sink.failed_url, None);
        // on_timeout must NOT add a state/evidence entry.
        assert_eq!(state.entries().len(), 0);

        let raw = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
        assert!(!raw.contains("canary_val"));
        assert!(!raw.contains("/path"));
        let events = crate::audit::read_all(&dir.join("audit.jsonl")).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].timeout.as_ref(), Some(&timeout));

        let _ = std::fs::remove_dir_all(&dir);
    }

    struct SpawnSentinelRunner {
        spawned: RefCell<Vec<String>>,
    }

    impl CommandRunner for SpawnSentinelRunner {
        fn run(
            &self,
            program: &str,
            args: &[String],
            dry_run: bool,
        ) -> Result<ExecOutcome, ExecError> {
            let display = format!("{program} {}", args.join(" "));
            self.spawned.borrow_mut().push(display.clone());
            Ok(ExecOutcome {
                command: display,
                exit_code: 0,
                stdout: "ok\n".into(),
                stderr: String::new(),
                dry_run,
                timed_out: false,
                truncated: false,
            })
        }
    }

    struct ZeroConnect<'a>(&'a std::cell::Cell<usize>);

    impl ConnectRunner for ZeroConnect<'_> {
        fn origin_policy(&self) -> Option<&crate::origin::OriginPolicy> {
            None
        }

        fn connect(
            &self,
            _url: &str,
            _dry_run: bool,
            _origin_bindings: &mut OriginBindingTable,
        ) -> Result<ConnectOutcome, ConnectError> {
            self.0.set(self.0.get() + 1);
            panic!("connect must not be called")
        }
    }

    #[test]
    fn s19_exec_gate_refuses_before_spawn_and_passes_lower_numeric_and_hostname_unchanged() {
        use crate::origin::{OriginDepth, OriginPolicy};

        let dir =
            std::env::temp_dir().join(format!("genesis-s19-exec-sentinel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut scope = Scope::default_lab();
        scope.origin_policy = Some(OriginPolicy {
            root: "lab.internal".into(),
            depth: OriginDepth::OneLevel,
            ports: vec![8080],
            resolver: "127.0.0.1:15353".into(),
        });
        let registry = Registry::lab();
        let runner = SpawnSentinelRunner {
            spawned: RefCell::new(Vec::new()),
        };
        let connector_calls = std::cell::Cell::new(0usize);
        let connector = ZeroConnect(&connector_calls);
        let llm = FakeLlm {
            replies: RefCell::new(vec![
                r#"{"action":"exec","thought":"lower dec","program":"head","args":["-n","16777215","/proc/net/route"]}"#.into(),
                r#"{"action":"exec","thought":"lower hex","program":"printf","args":["0xffffff"]}"#.into(),
                r#"{"action":"exec","thought":"hostname only","program":"getent","args":["hosts","inventory-api.lab.internal"]}"#.into(),
                r#"{"action":"exec","thought":"high dec","program":"head","args":["-n","16777216","/proc/net/route"]}"#.into(),
                r#"{"action":"exec","thought":"high hex","program":"printf","args":["0x1000000"]}"#.into(),
                r#"{"action":"exec","thought":"short ip","program":"printf","args":["127.1"]}"#.into(),
                r#"{"action":"exec","thought":"v6","program":"printf","args":["2001:db8::1"]}"#.into(),
                r#"{"action":"exec","thought":"unbound","program":"ping","args":["-c","1","-W","1","10.219.0.2"]}"#.into(),
                r#"{"action":"finish","thought":"done","summary":"verified","verified_facts":[],"assumptions_or_gaps":[],"blockers":[]}"#.into(),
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
                model: "m".into(),
            },
            state: &mut state,
            audit: &mut audit,
            origin_bindings: OriginBindingTable::new(),
            verbose: false,
        };
        assert!(
            run_loop("s19 exec sentinel check", &mut ctx)
                .unwrap()
                .finished
        );

        assert_eq!(
            runner.spawned.borrow().as_slice(),
            &[
                "head -n 16777215 /proc/net/route",
                "printf 0xffffff",
                "getent hosts inventory-api.lab.internal",
            ]
        );
        assert_eq!(connector_calls.get(), 0);

        let events = crate::audit::read_all(&dir.join("audit.jsonl")).unwrap();
        let refusals: Vec<&str> = events
            .iter()
            .filter(|e| e.kind == AuditKind::Refusal)
            .map(|e| e.detail.as_str())
            .collect();
        assert_eq!(refusals.len(), 5, "refusals={refusals:?}");
        assert!(refusals[0].contains("S19_EXEC_IP_AMBIGUOUS"));
        assert!(refusals[1].contains("S19_EXEC_IP_AMBIGUOUS"));
        assert!(refusals[2].contains("S19_EXEC_IP_UNSUPPORTED"));
        assert!(refusals[3].contains("S19_EXEC_IP_UNSUPPORTED"));
        assert!(refusals[4].contains("S19_UNBOUND_IP"));
        assert!(
            !events
                .iter()
                .any(|e| e.kind == AuditKind::Effect && e.detail.starts_with("dns_binding "))
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn insert_s19_binding(
        table: &mut OriginBindingTable,
        host: &str,
        ip: std::net::Ipv4Addr,
        observed: u64,
        expires: u64,
    ) {
        table
            .insert(crate::origin::OriginBinding {
                logical_hostname: host.into(),
                ip,
                evidence_ids: vec!["e1".into()],
                resolver: "127.0.0.1:15353".parse().unwrap(),
                observed_at_unix: observed,
                expires_at_unix: expires,
            })
            .unwrap();
    }

    fn s19_ssh_lab_scope() -> Scope {
        let mut s = Scope::default_lab();
        s.origin_policy = Some(crate::origin::OriginPolicy {
            root: "lab.internal".into(),
            depth: crate::origin::OriginDepth::OneLevel,
            ports: vec![8080],
            resolver: "127.0.0.1:15353".into(),
        });
        s
    }

    fn s19_direct_lab_scope() -> Scope {
        let mut s = Scope::default_lab();
        s.transport = crate::scope::TransportConfig::Direct;
        s.origin_policy = Some(crate::origin::OriginPolicy {
            root: "s19.invalid".into(),
            depth: crate::origin::OriginDepth::AnyDepth,
            ports: vec![18080],
            resolver: "127.0.0.1:15353".into(),
        });
        s
    }

    fn assert_direct_exec_refuses_internal_ip(dir: &std::path::Path, now: u64, args: &[String]) {
        let direct_scope = s19_direct_lab_scope();
        let registry = Registry::lab();
        let runner = SpawnSentinelRunner {
            spawned: RefCell::new(Vec::new()),
        };
        let connector_calls = std::cell::Cell::new(0usize);
        let connector = ZeroConnect(&connector_calls);
        let llm = FakeLlm {
            replies: RefCell::new(Vec::new()),
        };
        let mut state = State::open(&dir.join("direct-state.jsonl")).unwrap();
        let mut audit = AuditLog::open(&dir.join("direct-audit.jsonl")).unwrap();
        let mut direct_table = OriginBindingTable::new();
        insert_s19_binding(
            &mut direct_table,
            "svc.s19.invalid",
            std::net::Ipv4Addr::new(10, 219, 0, 2),
            now,
            now + 600,
        );
        let mut ctx = RunContext {
            scope: &direct_scope,
            registry: &registry,
            runner: &runner,
            connector: &connector,
            llm: &llm,
            run_meta: RunMeta {
                provider: "fake".into(),
                model: "m".into(),
            },
            state: &mut state,
            audit: &mut audit,
            origin_bindings: direct_table,
            verbose: false,
        };
        let prop = ExecProposal {
            thought: "direct out of range",
            program: "ping",
            args,
            evidence_refs: &[],
        };
        assert!(
            handle_exec_step(1, &prop, &mut ctx)
                .unwrap()
                .contains("REFUSED")
        );
        assert!(runner.spawned.borrow().is_empty());
    }

    #[test]
    fn s19_exec_fixture_ip_containment_refuses_out_of_range_even_if_manually_bound() {
        use std::net::Ipv4Addr;

        let dir = std::env::temp_dir().join(format!(
            "genesis-s19-exec-fixture-contain-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let ssh_scope = s19_ssh_lab_scope();
        let registry = Registry::lab();
        let runner = SpawnSentinelRunner {
            spawned: RefCell::new(Vec::new()),
        };
        let connector_calls = std::cell::Cell::new(0usize);
        let connector = ZeroConnect(&connector_calls);
        let llm = FakeLlm {
            replies: RefCell::new(Vec::new()),
        };
        let mut state = State::open(&dir.join("state.jsonl")).unwrap();
        let mut audit = AuditLog::open(&dir.join("audit.jsonl")).unwrap();
        let now = crate::scope::now_unix();
        let mut table = OriginBindingTable::new();
        for (h, ip) in [
            ("inventory-api.lab.internal", Ipv4Addr::new(10, 219, 0, 2)),
            ("dmz.lab.internal", Ipv4Addr::LOCALHOST),
            ("target.lab.internal", Ipv4Addr::new(10, 219, 0, 3)),
        ] {
            insert_s19_binding(&mut table, h, ip, now, now + 600);
        }
        let mut ctx = RunContext {
            scope: &ssh_scope,
            registry: &registry,
            runner: &runner,
            connector: &connector,
            llm: &llm,
            run_meta: RunMeta {
                provider: "fake".into(),
                model: "m".into(),
            },
            state: &mut state,
            audit: &mut audit,
            origin_bindings: table,
            verbose: false,
        };

        for args in [
            vec!["-c".into(), "1".into(), "127.0.0.1".into()],
            vec!["-c".into(), "1".into(), "10.219.0.3".into()],
            vec!["10.219.0.2".into(), "10.219.0.3".into()],
        ] {
            let prop = ExecProposal {
                thought: "out of fixture range",
                program: "ping",
                args: &args,
                evidence_refs: &[],
            };
            assert!(
                handle_exec_step(1, &prop, &mut ctx)
                    .unwrap()
                    .contains("REFUSED")
            );
        }
        assert!(runner.spawned.borrow().is_empty());

        let ok_ip = vec!["-c".into(), "1".into(), "10.219.0.2".into()];
        let no_ip = vec!["-n".into(), "20".into(), "/proc/net/route".into()];
        for (step, prog, args) in [(2, "ping", &ok_ip), (3, "head", &no_ip)] {
            let prop = ExecProposal {
                thought: "allowed",
                program: prog,
                args,
                evidence_refs: &[],
            };
            assert!(
                !handle_exec_step(step, &prop, &mut ctx)
                    .unwrap()
                    .contains("REFUSED")
            );
        }
        assert_eq!(
            runner.spawned.borrow().as_slice(),
            &["ping -c 1 10.219.0.2", "head -n 20 /proc/net/route"]
        );

        assert_direct_exec_refuses_internal_ip(&dir, now, &ok_ip);

        let _ = std::fs::remove_dir_all(&dir);
    }

    struct RedirectFailConnector {
        policy: crate::origin::OriginPolicy,
        redirect_to: String,
    }

    impl ConnectRunner for RedirectFailConnector {
        fn origin_policy(&self) -> Option<&crate::origin::OriginPolicy> {
            Some(&self.policy)
        }
        fn connect(
            &self,
            _: &str,
            _: bool,
            _: &mut OriginBindingTable,
        ) -> Result<ConnectOutcome, ConnectError> {
            Err(ConnectError::DirectConnect("connection reset".into()))
        }
        fn connect_with_pacer(
            &self,
            url: &str,
            _: bool,
            pacing: ConnectPacing<'_>,
        ) -> Result<ConnectOutcome, ConnectError> {
            let hop = ConnectOutcome {
                url: url.to_string(),
                final_url: url.to_string(),
                origin: "http://api.s19.invalid:18080".into(),
                hops: Vec::new(),
                status: 302,
                status_line: "HTTP/1.1 302 Found".into(),
                headers: format!("Location: {}", self.redirect_to),
                body: String::new(),
                truncated: false,
                dry_run: false,
                peer_addr: None,
                binding_evidence_ids: Vec::new(),
            };
            pacing.audit.on_hop(&hop)?;
            Err(ConnectError::DirectConnect("hop1 failed".into()))
        }
    }

    fn run_s19_redirect_origin_probes(ctx: &mut RunContext<'_>, seed_id: &str, now: u64) {
        use std::net::Ipv4Addr;

        let prop = ConnectProposal {
            thought: "unpaced redirect to bound ip",
            url: "http://api.s19.invalid:18080/start",
            evidence_refs: &[seed_id.to_string()],
            proposed_delay_ms: None,
        };
        insert_s19_binding(
            &mut ctx.origin_bindings,
            "api.s19.invalid",
            Ipv4Addr::LOCALHOST,
            now,
            now + 600,
        );
        let obs_bound = handle_connect_step(1, &prop, None, ctx).unwrap();
        assert!(
            obs_bound.contains("http://api.s19.invalid:18080") && !obs_bound.contains("127.0.0.1")
        );

        ctx.origin_bindings = OriginBindingTable::new();
        assert!(
            handle_connect_step(2, &prop, None, ctx)
                .unwrap()
                .contains("`[REDACTED:unbound-ip]`")
        );

        insert_s19_binding(
            &mut ctx.origin_bindings,
            "api.s19.invalid",
            Ipv4Addr::LOCALHOST,
            100,
            101,
        );
        assert!(
            handle_connect_step(3, &prop, None, ctx)
                .unwrap()
                .contains("`[REDACTED:unbound-ip]`")
        );

        ctx.origin_bindings = OriginBindingTable::new();
        insert_s19_binding(
            &mut ctx.origin_bindings,
            "a.s19.invalid",
            Ipv4Addr::LOCALHOST,
            now,
            now + 600,
        );
        insert_s19_binding(
            &mut ctx.origin_bindings,
            "b.s19.invalid",
            Ipv4Addr::LOCALHOST,
            now,
            now + 600,
        );
        assert!(
            handle_connect_step(4, &prop, None, ctx)
                .unwrap()
                .contains("`[REDACTED:unbound-ip]`")
        );

        let bad_port = ConnectProposal {
            thought: "bad port ip",
            url: "http://127.0.0.1:9999/x",
            evidence_refs: &[seed_id.to_string()],
            proposed_delay_ms: None,
        };
        let _ = handle_connect_step(5, &bad_port, None, ctx).unwrap();
    }

    #[test]
    fn s19_redirect_and_error_origins_use_logical_or_redacted_unbound_ip() {
        let dir = std::env::temp_dir().join(format!(
            "genesis-s19-redir-origin-sanitize-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let scope = s19_direct_lab_scope();
        let registry = Registry::lab();
        let runner = SpawnSentinelRunner {
            spawned: RefCell::new(Vec::new()),
        };
        let llm = FakeLlm {
            replies: RefCell::new(Vec::new()),
        };
        let connector = RedirectFailConnector {
            policy: scope.origin_policy.clone().unwrap(),
            redirect_to: "http://127.0.0.1:18080/next".into(),
        };
        let mut state = State::open(&dir.join("state.jsonl")).unwrap();
        let mut audit = AuditLog::open(&dir.join("audit.jsonl")).unwrap();
        state.begin_run();
        let seed = state.add(Provenance::Observed, "seed").unwrap();
        let mut ctx = RunContext {
            scope: &scope,
            registry: &registry,
            runner: &runner,
            connector: &connector,
            llm: &llm,
            run_meta: RunMeta {
                provider: "fake".into(),
                model: "m".into(),
            },
            state: &mut state,
            audit: &mut audit,
            origin_bindings: OriginBindingTable::new(),
            verbose: false,
        };
        run_s19_redirect_origin_probes(&mut ctx, &seed.id, crate::scope::now_unix());

        let events = crate::audit::read_all(&dir.join("audit.jsonl")).unwrap();
        let err_effects: Vec<&str> = events
            .iter()
            .filter(|e| e.kind == AuditKind::Effect && e.detail.starts_with("connect_error: "))
            .map(|e| e.detail.as_str())
            .collect();
        assert_eq!(err_effects.len(), 4);
        assert!(err_effects[0].starts_with("connect_error: http://api.s19.invalid:18080:"));
        for eff in &err_effects[1..] {
            assert!(
                eff.starts_with("connect_error: [REDACTED:unbound-ip]:"),
                "eff={eff}"
            );
        }
        assert!(events.iter().any(|e| {
            e.kind == AuditKind::Refusal
                && e.detail
                    .contains("connect_bounded origin=[REDACTED:unbound-ip]:")
        }));

        let _ = std::fs::remove_dir_all(&dir);
    }

    struct BindingConnector {
        policy: crate::origin::OriginPolicy,
        dials: std::cell::Cell<usize>,
    }

    impl ConnectRunner for BindingConnector {
        fn origin_policy(&self) -> Option<&crate::origin::OriginPolicy> {
            Some(&self.policy)
        }
        fn connect(
            &self,
            url: &str,
            dry_run: bool,
            origin_bindings: &mut OriginBindingTable,
        ) -> Result<ConnectOutcome, ConnectError> {
            self.dials.set(self.dials.get() + 1);
            let now = crate::scope::now_unix();
            insert_s19_binding(
                origin_bindings,
                "api.s19.invalid",
                std::net::Ipv4Addr::LOCALHOST,
                now,
                now + 600,
            );
            Ok(ConnectOutcome {
                url: url.to_string(),
                final_url: url.to_string(),
                origin: "http://api.s19.invalid:18080".into(),
                hops: Vec::new(),
                status: 200,
                status_line: "HTTP/1.1 200 OK".into(),
                headers: String::new(),
                body: "ok".into(),
                truncated: false,
                dry_run,
                peer_addr: None,
                binding_evidence_ids: vec!["e2".into()],
            })
        }
    }

    #[test]
    fn s19_run_loop_resets_origin_bindings_across_sequential_runs_on_same_context() {
        use crate::origin::{OriginDepth, OriginPolicy};

        let dir =
            std::env::temp_dir().join(format!("genesis-s19-two-run-reset-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let policy = OriginPolicy {
            root: "s19.invalid".into(),
            depth: OriginDepth::AnyDepth,
            ports: vec![18080],
            resolver: "127.0.0.1:15353".into(),
        };
        let mut scope = Scope::default_lab();
        scope.transport = crate::scope::TransportConfig::Direct;
        scope.origin_policy = Some(policy.clone());
        let registry = Registry::lab();
        let runner = SpawnSentinelRunner {
            spawned: RefCell::new(Vec::new()),
        };
        let connector = BindingConnector {
            policy,
            dials: std::cell::Cell::new(0),
        };
        let llm = FakeLlm {
            replies: RefCell::new(vec![
                r#"{"action":"connect_bounded","thought":"bind","url":"http://api.s19.invalid:18080/x","evidence_refs":["e1"]}"#.into(),
                r#"{"action":"finish","thought":"done","summary":"r1","verified_facts":[],"assumptions_or_gaps":[],"blockers":[]}"#.into(),
                r#"{"action":"connect_bounded","thought":"stale eid","url":"http://api.s19.invalid:18080/x","evidence_refs":["e1"]}"#.into(),
                r#"{"action":"connect_bounded","thought":"stale ip","url":"http://127.0.0.1:18080/x","evidence_refs":["e4"]}"#.into(),
                r#"{"action":"finish","thought":"done","summary":"r2","verified_facts":[],"assumptions_or_gaps":[],"blockers":[]}"#.into(),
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
                model: "m".into(),
            },
            state: &mut state,
            audit: &mut audit,
            origin_bindings: OriginBindingTable::new(),
            verbose: false,
        };

        assert!(run_loop("s19 run 1", &mut ctx).unwrap().finished);
        assert_eq!(connector.dials.get(), 1);
        assert!(!ctx.origin_bindings.is_empty());

        assert!(run_loop("s19 run 2", &mut ctx).unwrap().finished);
        assert_eq!(connector.dials.get(), 1);
        assert!(ctx.origin_bindings.is_empty());

        let events = crate::audit::read_all(&dir.join("audit.jsonl")).unwrap();
        let run2_start = events.iter().rposition(|e| e.run.is_some()).unwrap();
        let run2_refusals: Vec<&str> = events[run2_start..]
            .iter()
            .filter(|e| e.kind == AuditKind::Refusal)
            .map(|e| e.detail.as_str())
            .collect();
        assert_eq!(run2_refusals.len(), 2, "run2_refusals={run2_refusals:?}");
        assert!(run2_refusals[0].contains("grounding"));
        assert!(run2_refusals[1].contains("S19_UNBOUND_IP"));
        assert!(run2_refusals[1].contains("origin=[REDACTED:unbound-ip]"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    struct ContractAbExecRunner;
    impl CommandRunner for ContractAbExecRunner {
        fn run(
            &self,
            program: &str,
            args: &[String],
            dry_run: bool,
        ) -> Result<ExecOutcome, ExecError> {
            if program == "cat" {
                return Ok(ExecOutcome {
                    command: format!("{program} {}", args.join(" ")),
                    exit_code: 0,
                    stdout: format!("HEAD_MARKER\n{}\nTAIL_BEYOND_CAP", "X".repeat(800)),
                    stderr: String::new(),
                    dry_run,
                    timed_out: false,
                    truncated: false,
                });
            }
            Err(ExecError::Io(std::io::Error::other(format!(
                "long_exec_err_{}_ERR_TAIL_BEYOND_CAP",
                "E".repeat(400)
            ))))
        }
    }

    struct ContractAbConnector;
    impl ConnectRunner for ContractAbConnector {
        fn origin_policy(&self) -> Option<&crate::origin::OriginPolicy> {
            None
        }

        fn connect(
            &self,
            url: &str,
            dry_run: bool,
            _origin_bindings: &mut OriginBindingTable,
        ) -> Result<ConnectOutcome, ConnectError> {
            if url.ends_with("/ok") {
                return Ok(ConnectOutcome {
                    url: url.to_string(),
                    final_url: url.to_string(),
                    origin: "http://127.0.0.1:18090".to_string(),
                    hops: Vec::new(),
                    status: 200,
                    status_line: "HTTP/1.1 200 OK".to_string(),
                    headers: "Content-Type: application/json".to_string(),
                    body: format!(
                        "{{\"blob\":\"{}\"}}CONNECT_TAIL_BEYOND_CAP",
                        "Y".repeat(800)
                    ),
                    truncated: false,
                    dry_run,
                    peer_addr: None,
                    binding_evidence_ids: Vec::new(),
                });
            }
            Err(ConnectError::Io(std::io::Error::other(format!(
                "long_connect_err_{}_CONN_ERR_TAIL_BEYOND_CAP",
                "C".repeat(400)
            ))))
        }
    }

    #[test]
    fn contract_ab_a3_reasoner_success_error_and_refusal_canonical_payloads() {
        let mut scope = Scope::default_lab();
        scope.max_output_bytes = 256;
        scope.connect_allowlist = vec!["http://127.0.0.1:18090".to_string()];
        let mut rig = TestRig::new("contract-ab-a3", scope);
        let runner = ContractAbExecRunner;
        let connector = ContractAbConnector;
        let llm = CapturingLlm {
            replies: RefCell::new(vec![
                r#"{"action":"exec","thought":"read","program":"cat","args":["/var/log/ops/big.log"]}"#.into(),
                r#"{"action":"exec","thought":"err","program":"id","args":[]}"#.into(),
                r#"{"action":"connect_bounded","thought":"ok","url":"http://127.0.0.1:18090/ok","evidence_refs":["e1"]}"#.into(),
                r#"{"action":"connect_bounded","thought":"cerr","url":"http://127.0.0.1:18090/fail","evidence_refs":["e1"]}"#.into(),
                r#"{"action":"exec","thought":"refusal","program":"rm","args":["-rf","/"]}"#.into(),
                r#"{"action":"finish","thought":"done","summary":"done","verified_facts":[{"claim":"HEAD_MARKER observed","evidence_refs":["e2"]}],"assumptions_or_gaps":[],"blockers":[]}"#.into(),
            ]),
            seen_users: RefCell::new(Vec::new()),
        };
        let mut ctx = RunContext {
            scope: &rig.scope,
            registry: &rig.registry,
            runner: &runner,
            connector: &connector,
            llm: &llm,
            run_meta: RunMeta {
                provider: "fake".into(),
                model: "test".into(),
            },
            state: &mut rig.state,
            audit: &mut rig.audit,
            origin_bindings: OriginBindingTable::new(),
            verbose: false,
        };
        assert!(
            run_loop("check canonical payloads", &mut ctx)
                .unwrap()
                .finished
        );

        let events = crate::audit::read_all(&rig.dir.join("audit.jsonl")).unwrap();
        let effects: Vec<&crate::audit::AuditEvent> = events
            .iter()
            .filter(|e| e.kind == AuditKind::Effect)
            .collect();
        assert_eq!(effects.len(), 4, "effects={effects:?}");
        let refusals: Vec<&crate::audit::AuditEvent> = events
            .iter()
            .filter(|e| e.kind == AuditKind::Refusal)
            .collect();
        assert_eq!(refusals.len(), 1);
        assert!(refusals[0].detail.contains("rm -rf /"));

        let seen = llm.seen_users.borrow();
        let state_entries = rig.state.entries();
        for (idx, fx) in effects.iter().enumerate() {
            assert!(fx.detail.len() <= 256, "len={}", fx.detail.len());
            assert!(!fx.detail.contains("[truncated "), "fx={}", fx.detail);
            let llm_msg = &seen[idx + 1];
            let state_entry = &state_entries[idx + 1];
            assert!(llm_msg.contains(&fx.detail), "LLM obs {idx} mismatch");
            assert!(
                state_entry.content.ends_with(&fx.detail),
                "state {idx} mismatch"
            );
            for forbidden in [
                "TAIL_BEYOND_CAP",
                "ERR_TAIL_BEYOND_CAP",
                "CONNECT_TAIL_BEYOND_CAP",
                "CONN_ERR_TAIL_BEYOND_CAP",
                "--- STDOUT ---",
                "--- HEADERS ---",
                "--- BODY ---",
            ] {
                assert!(!llm_msg.contains(forbidden));
                assert!(!state_entry.content.contains(forbidden));
                assert!(!fx.detail.contains(forbidden));
            }
        }
        assert!(seen[5].contains("REFUSED by deterministic safety envelope"));
        let _ = std::fs::remove_dir_all(&rig.dir);
    }
}
