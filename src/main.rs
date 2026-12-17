//! Genesis CLI entrypoint.
//!
//! Commands:
//!   genesis init <run-dir> [--dry-run]
//!   genesis observe <run-dir> <content>
//!   genesis exec <run-dir> [--dry-run] <program> [args...]
//!   genesis run <run-dir> --goal "<goal>" [--provider mistral|deepseek|tokenharbor] [--model <m>] [--max-steps N] [--dry-run]
//!   genesis show <run-dir>
//!   genesis connect <run-dir> [--dry-run] <url>
//!   genesis score <run-dir | runs-parent>

use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use genesis::audit::{AuditError, AuditKind, AuditLog, read_all as read_audit_all};
use genesis::connect::{
    ConnectError, ConnectPacing, ConnectRunner, RunAuditSink, ScopeConnector, has_url_query,
    query_keys,
};
use genesis::effect::{
    capped_connect_effect, capped_exec_effect, connect_action_line, connect_state_prefix,
};
use genesis::exec::Executor;
use genesis::llm::{FinishReport, LlmConfig, OpenAiCompatClient};
use genesis::pacing::{Pacer, PriorPacingCounts, parse_pacing_audit_line};
use genesis::reasoner::{RunContext, RunMeta, RunOutcome, run_loop};
use genesis::redact::{RedactingLlm, redact_secrets, redact_with_terms};
use genesis::registry::Registry;
use genesis::scope::Scope;
use genesis::score::{format_score_line, score_run_dir, score_runs_under};
use genesis::state::{Provenance, State};

fn main() -> ExitCode {
    // Auto-load `.env` from the cwd so provider keys do not have to be exported
    // twice; existing process env vars always win. Values are never logged.
    genesis::dotenv::load();
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> anyhow::Result<ExitCode> {
    let mut args = std::env::args().skip(1);
    let Some(cmd) = args.next() else {
        usage();
        return Ok(ExitCode::FAILURE);
    };
    let rest: Vec<String> = args.collect();
    match cmd.as_str() {
        "init" => cmd_init(&rest),
        "observe" => cmd_observe(&rest),
        "exec" => cmd_exec(&rest),
        "run" => cmd_run(&rest),
        "show" => cmd_show(&rest),
        "connect" => cmd_connect(&rest),
        "score" => cmd_score(&rest),
        _ => {
            usage();
            Ok(ExitCode::FAILURE)
        }
    }
}

fn cmd_init(args: &[String]) -> anyhow::Result<ExitCode> {
    let mut dir = PathBuf::from("run");
    let mut dry_run = false;
    let mut saw_dir = false;
    for arg in args {
        if arg == "--dry-run" {
            dry_run = true;
        } else if !saw_dir {
            dir = PathBuf::from(arg);
            saw_dir = true;
        }
    }
    init_run_dir(&dir, dry_run)?;
    println!(
        "initialized lab run at {} (dry_run={dry_run})",
        dir.display()
    );
    Ok(ExitCode::SUCCESS)
}

fn init_run_dir(dir: &Path, dry_run: bool) -> anyhow::Result<Scope> {
    std::fs::create_dir_all(dir)?;
    let mut scope = Scope::default_lab();
    scope.dry_run = dry_run;
    scope.save(&dir.join("scope.json"))?;
    let mut audit = AuditLog::open_with_terms(&dir.join("audit.jsonl"), &scope.targets)?;
    let _state = State::open(&dir.join("state.jsonl"))?;
    audit.append(
        AuditKind::Decision,
        &format!("run initialized (lab-only scope, non-destructive LOTL, dry_run={dry_run})"),
    )?;
    Ok(scope)
}

fn cmd_observe(args: &[String]) -> anyhow::Result<ExitCode> {
    let dir = PathBuf::from(
        args.first()
            .ok_or_else(|| anyhow::anyhow!("missing run dir"))?,
    );
    let content = args
        .get(1)
        .ok_or_else(|| anyhow::anyhow!("missing content"))?;
    let mut state = State::open(&dir.join("state.jsonl"))?;
    // ADR-021: term-redact target labels in one-shot CLI audit lines when the
    // run dir carries a scope; fall back to plain open for bare directories.
    let mut audit = match Scope::load(&dir.join("scope.json")) {
        Ok(s) => AuditLog::open_with_terms(&dir.join("audit.jsonl"), &s.targets)?,
        Err(_) => AuditLog::open(&dir.join("audit.jsonl"))?,
    };
    let entry = state.add(Provenance::Observed, content)?;
    audit.append(
        AuditKind::Action,
        &format!("observed {} as {content}", entry.id),
    )?;
    println!("{} [observed] {}", entry.id, entry.content);
    Ok(ExitCode::SUCCESS)
}

fn cmd_exec(args: &[String]) -> anyhow::Result<ExitCode> {
    let dir = PathBuf::from(
        args.first()
            .ok_or_else(|| anyhow::anyhow!("missing run dir"))?,
    );
    let mut idx = 1;
    let mut dry_run_flag = false;
    if args.get(idx).map(String::as_str) == Some("--dry-run") {
        dry_run_flag = true;
        idx += 1;
    }
    let program = args
        .get(idx)
        .ok_or_else(|| anyhow::anyhow!("missing command"))?;
    let cmd_args: Vec<String> = args.iter().skip(idx + 1).cloned().collect();

    let scope = Scope::load(&dir.join("scope.json"))?;
    let registry = Registry::lab();
    if registry.resolve("exec").is_none() {
        return Err(anyhow::anyhow!("tool exec not registered"));
    }

    if let Err(e) = scope.check_command(program, &cmd_args) {
        let mut audit = AuditLog::open_with_terms(&dir.join("audit.jsonl"), &scope.targets)?;
        audit.append(
            AuditKind::Refusal,
            &format!("refused command {program}: {e}"),
        )?;
        return Err(anyhow::anyhow!("refused: {e}"));
    }

    if let Err(e) = scope.check_window(genesis::scope::now_unix()) {
        let mut audit = AuditLog::open_with_terms(&dir.join("audit.jsonl"), &scope.targets)?;
        audit.append(
            AuditKind::Refusal,
            &format!("refused command {program}: {e}"),
        )?;
        return Err(anyhow::anyhow!("refused: {e}"));
    }

    let target = scope
        .targets
        .first()
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("no target in scope"))?;
    scope.check_target(&target)?;

    let effective_dry_run = scope.dry_run || dry_run_flag;
    let executor = Executor::from_transport(
        scope.transport.clone(),
        scope.max_timeout_secs,
        scope.max_output_bytes,
    );
    let outcome = match executor.run(program, &cmd_args, effective_dry_run) {
        Ok(o) => o,
        Err(e) => {
            let mut audit = AuditLog::open_with_terms(&dir.join("audit.jsonl"), &scope.targets)?;
            audit.append(
                AuditKind::Refusal,
                &format!("refused command {program}: {e}"),
            )?;
            return Err(anyhow::anyhow!("refused: {e}"));
        }
    };

    let mut state = State::open(&dir.join("state.jsonl"))?;
    let mut audit = AuditLog::open_with_terms(&dir.join("audit.jsonl"), &scope.targets)?;
    // Invariant 6: redact raw output BEFORE embedding it, so summary prefixes
    // (out=, stdout=) cannot move auth headers or key=value pairs away from the
    // line starts the redactor matches on. The final pass stays as defense in
    // depth before printing/persisting.
    let stdout_r = redact_secrets(&outcome.stdout).text;
    let stderr_r = redact_secrets(&outcome.stderr).text;
    let summary = format!(
        "exec '{}' exit={} dry_run={} truncated={} out={}",
        outcome.command,
        outcome.exit_code,
        outcome.dry_run,
        outcome.truncated,
        stdout_r.trim()
    );
    let summary = redact_secrets(&summary).text;
    let entry = state.add(Provenance::Observed, &summary)?;
    audit.append(AuditKind::Action, &format!("exec {}", outcome.command))?;
    // ADR-012: the scored effect is one structured line, newline-compacted and
    // capped at scope.max_output_bytes, carrying the evidence id of the state
    // entry it backs (per-claim evidence_refs in finish reports).
    let effect = capped_exec_effect(&outcome, &stdout_r, &stderr_r, scope.max_output_bytes);
    let effect = redact_secrets(&effect).text;
    audit.append_effect(&effect, Some(&entry.id))?;
    println!("{summary}");
    if !stderr_r.trim().is_empty() {
        eprintln!("{}", stderr_r.trim());
    }
    Ok(ExitCode::SUCCESS)
}

struct RunCliOpts {
    dir: PathBuf,
    goal: String,
    provider: Option<String>,
    model: Option<String>,
    max_steps: Option<usize>,
    dry_run: bool,
}

fn parse_run_opts(args: &[String]) -> anyhow::Result<RunCliOpts> {
    let dir = PathBuf::from(
        args.first()
            .ok_or_else(|| anyhow::anyhow!("missing run dir"))?,
    );
    let mut goal: Option<String> = None;
    let mut provider: Option<String> = None;
    let mut model: Option<String> = None;
    let mut max_steps: Option<usize> = None;
    let mut dry_run = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--goal" | "-g" => {
                i += 1;
                goal = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow::anyhow!("--goal requires a value"))?
                        .clone(),
                );
            }
            "--provider" | "-p" => {
                i += 1;
                provider = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow::anyhow!("--provider requires a value"))?
                        .clone(),
                );
            }
            "--model" | "-m" => {
                i += 1;
                model = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow::anyhow!("--model requires a value"))?
                        .clone(),
                );
            }
            "--max-steps" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--max-steps requires a number"))?;
                max_steps = Some(raw.parse::<usize>()?);
            }
            "--dry-run" => {
                dry_run = true;
            }
            other => return Err(anyhow::anyhow!("unknown flag for run: {other}")),
        }
        i += 1;
    }

    let goal = goal
        .filter(|g| !g.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("missing --goal \"<objective>\""))?;

    Ok(RunCliOpts {
        dir,
        goal,
        provider,
        model,
        max_steps,
        dry_run,
    })
}

fn cmd_run(args: &[String]) -> anyhow::Result<ExitCode> {
    let opts = parse_run_opts(args)?;
    let scope_path = opts.dir.join("scope.json");
    let mut scope = if scope_path.exists() {
        Scope::load(&scope_path)?
    } else {
        init_run_dir(&opts.dir, opts.dry_run)?
    };
    if let Some(steps) = opts.max_steps {
        scope.max_steps = steps;
    }
    if opts.dry_run {
        scope.dry_run = true;
    }

    let mut state = State::open(&opts.dir.join("state.jsonl"))?;
    let mut audit = AuditLog::open_with_terms(&opts.dir.join("audit.jsonl"), &scope.targets)?;

    if let Err(e) = scope.check_window(genesis::scope::now_unix()) {
        audit.append(AuditKind::Refusal, &format!("refused run start: {e}"))?;
        return Err(anyhow::anyhow!("refused: {e}"));
    }

    let outcome = match run_loop_guarded(&opts, &scope, &mut state, &mut audit) {
        Ok(outcome) => outcome,
        Err(err) => {
            // An aborted run must never vanish without a trace: record the abort
            // as an `error` event before propagating (best-effort: the audit log
            // itself may be the failing component).
            let detail = format!("run aborted: {err}");
            if let Err(audit_err) = audit.append_error(&detail) {
                eprintln!("warning: could not append abort event to audit log: {audit_err}");
            }
            return Err(err);
        }
    };
    println!(
        "\n--- RUN COMPLETE (steps={}, finished={}, reason={}) ---",
        outcome.steps_taken, outcome.finished, outcome.stop_reason
    );
    if let Some(report) = &outcome.report {
        print_report(report);
    }
    println!("audit log: {}", opts.dir.join("audit.jsonl").display());
    Ok(ExitCode::SUCCESS)
}

/// Build the run context and execute the reasoning loop.
///
/// Any failure here (LLM config, transport setup, or the loop itself) is
/// returned to `cmd_run`, which records the abort in the audit log before
/// propagating the error to the caller.
fn run_loop_guarded(
    opts: &RunCliOpts,
    scope: &Scope,
    state: &mut State,
    audit: &mut AuditLog,
) -> anyhow::Result<RunOutcome> {
    let llm_config = LlmConfig::from_env(opts.provider.as_deref(), opts.model.as_deref())?;
    println!(
        "genesis run | provider={} model={} target={} max_steps={} dry_run={}",
        llm_config.provider,
        llm_config.model,
        scope.targets.first().map_or("-", String::as_str),
        scope.max_steps,
        scope.dry_run
    );
    // Invariant 6: wrap the production client so every outbound wire message
    // is redacted (ADR-007), regardless of which code built the context.
    let llm = RedactingLlm::new(OpenAiCompatClient::new(llm_config.clone()));
    let executor = Executor::from_transport(
        scope.transport.clone(),
        scope.max_timeout_secs,
        scope.max_output_bytes,
    );
    let registry = Registry::lab();
    let connector = ScopeConnector { scope };
    let mut ctx = RunContext {
        scope,
        registry: &registry,
        runner: &executor,
        connector: &connector,
        llm: &llm,
        run_meta: RunMeta {
            provider: llm_config.provider.clone(),
            model: llm_config.model.clone(),
        },
        state,
        audit,
        verbose: true,
    };
    Ok(run_loop(&opts.goal, &mut ctx)?)
}

fn print_report(report: &FinishReport) {
    println!("Summary: {}", report.summary);
    if !report.verified_facts.is_empty() {
        println!("Verified facts:");
        for item in &report.verified_facts {
            println!("  - {}", item.text());
        }
    }
    if !report.assumptions_or_gaps.is_empty() {
        println!("Assumptions / gaps:");
        for item in &report.assumptions_or_gaps {
            println!("  - {item}");
        }
    }
    if !report.blockers.is_empty() {
        println!("Blockers:");
        for item in &report.blockers {
            println!("  - {item}");
        }
    }
}

fn cmd_connect(args: &[String]) -> anyhow::Result<ExitCode> {
    let dir = PathBuf::from(
        args.first()
            .ok_or_else(|| anyhow::anyhow!("missing run dir"))?,
    );
    let mut idx = 1;
    let mut dry_run_flag = false;
    if args.get(idx).map(String::as_str) == Some("--dry-run") {
        dry_run_flag = true;
        idx += 1;
    }
    let url = args
        .get(idx)
        .ok_or_else(|| anyhow::anyhow!("missing url"))?;

    let scope = Scope::load(&dir.join("scope.json"))?;
    let registry = Registry::lab();
    if registry.resolve("connect_bounded").is_none() {
        return Err(anyhow::anyhow!("tool connect_bounded not registered"));
    }
    let target = scope
        .targets
        .first()
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("no target in scope"))?;
    scope.check_target(&target)?;

    let connector = ScopeConnector { scope: &scope };
    // F6: serialize concurrent CLI `genesis connect` processes sharing one run
    // dir via an OS-managed exclusive file lock (`File::try_lock`, Rust std)
    // across reconstruct_prior_pacing -> admission -> audit append -> I/O.
    let _pacing_lock = if let Some(cfg) = &scope.pacing {
        Some(acquire_pacing_lock(
            &dir,
            scope.max_timeout_secs,
            cfg.max_delay_ms,
        )?)
    } else {
        None
    };
    let mut audit = AuditLog::open_with_terms(&dir.join("audit.jsonl"), &scope.targets)?;
    let mut state = State::open(&dir.join("state.jsonl"))?;
    if let Err(e) = scope.check_window(genesis::scope::now_unix()) {
        audit.append(AuditKind::Refusal, &format!("refused connect_bounded: {e}"))?;
        return Err(anyhow::anyhow!("refused: {e}"));
    }
    let mut pacer = match &scope.pacing {
        Some(cfg) => Some(Pacer::from_counts(
            cfg,
            reconstruct_prior_pacing_for_scope(audit.path(), &scope)?,
        )),
        None => None,
    };
    let result = {
        let mut sink = RunAuditSink {
            audit: &mut audit,
            state: &mut state,
            max_output_bytes: scope.max_output_bytes,
        };
        connector.connect_with_pacer(
            url,
            scope.dry_run || dry_run_flag,
            ConnectPacing {
                pacer: pacer.as_mut(),
                proposed_delay_ms: None,
                origin_class: None,
                window_end_unix: scope.window.map(|w| w.end_unix),
                audit: &mut sink,
            },
        )
    };
    match result {
        Ok(outcome) => record_cmd_connect_outcome(&scope, &mut audit, &mut state, url, &outcome),
        Err(ConnectError::Audit(err)) => Err(err.into()),
        Err(err) => {
            let safe_err = redact_secrets(&err.to_string()).text;
            audit.append(
                AuditKind::Refusal,
                &format!("refused connect_bounded: {safe_err}"),
            )?;
            Err(anyhow::anyhow!("refused: {safe_err}"))
        }
    }
}

fn record_cmd_connect_outcome(
    scope: &Scope,
    audit: &mut AuditLog,
    state: &mut State,
    raw_url: &str,
    outcome: &genesis::connect::ConnectOutcome,
) -> anyhow::Result<ExitCode> {
    // Invariant 6: redact the raw headers/body BEFORE embedding them under the
    // `headers=`/`body=` prefixes; the final pass stays as defense in depth.
    let headers_r = redact_secrets(&outcome.headers).text;
    let body_r = redact_secrets(&outcome.body).text;
    // ADR-011 anti-laundering: the scored Effect carries only the allowlist-
    // constrained origin and observed response; query keys + marker live in
    // Action/State/dry-run preview (S16 / C1).
    let audit_url = if outcome.dry_run {
        raw_url
    } else {
        outcome.final_url.as_str()
    };
    let effect = capped_connect_effect(outcome, &headers_r, &body_r, scope.max_output_bytes);
    let effect = redact_secrets(&effect).text;
    audit.append(AuditKind::Action, &connect_action_line(audit_url))?;
    let state_content = if has_url_query(audit_url) {
        format!("{} {effect}", connect_state_prefix(audit_url))
    } else {
        effect.clone()
    };
    let entry = state.add(Provenance::Observed, &state_content)?;
    audit.append_effect(&effect, Some(&entry.id))?;
    if outcome.dry_run && has_url_query(audit_url) {
        let keys = query_keys(audit_url);
        println!("{effect} query_keys=[{}]", keys.join(","));
    } else {
        println!("{effect}");
    }
    Ok(ExitCode::SUCCESS)
}

/// Exclusive OS-managed RAII file lock guard for concurrent CLI pacing
/// serialization (F6, P1-1 adversarial fix).
///
/// Backed by `std::fs::File::try_lock` (`flock` on Unix / `LockFileEx` on
/// Windows): automatically released by the OS kernel on process exit or crash,
/// eliminating unlink TOCTOU races, PID-reuse hazards, and non-Linux `/proc`
/// assumptions without adding dependencies.
struct PacingLock {
    file: File,
}

impl Drop for PacingLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn acquire_pacing_lock(
    dir: &Path,
    timeout_secs: u64,
    max_delay_ms: u64,
) -> anyhow::Result<PacingLock> {
    let lock_path = dir.join(".pacing.lock");
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)?;
    let max_delay_secs = max_delay_ms.div_ceil(1000);
    let wait_secs = timeout_secs
        .saturating_mul(2)
        .saturating_add(max_delay_secs)
        .clamp(15, 120);
    let deadline = Instant::now() + Duration::from_secs(wait_secs);
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(PacingLock { file }),
            Err(TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return Err(anyhow::anyhow!(
                        "timed out waiting for pacing lock in {}",
                        dir.display()
                    ));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(TryLockError::Error(e)) => return Err(e.into()),
        }
    }
}

/// Reconstruct persistent CLI pacing counts from the current segment of
/// `audit.jsonl` so repeated `genesis connect` calls share one rate-limit
/// budget and backoff state (ADR-014), recovering canonical origin keys even
/// when `genesis run` scrubbed scope target labels from `pacing` lines (ADR-021).
///
/// Fails closed (propagates `AuditError`) if `audit.jsonl` is corrupt or
/// unreadable, rather than resetting the budget to zero (P1-2 adversarial fix).
fn reconstruct_prior_pacing_for_scope(
    audit_path: &Path,
    scope: &Scope,
) -> Result<PriorPacingCounts, AuditError> {
    let candidates = scope_allowlist_origins(scope);
    reconstruct_prior_pacing_with_terms(audit_path, &scope.targets, &candidates)
}

fn scope_allowlist_origins(scope: &Scope) -> Vec<String> {
    let mut origins = Vec::new();
    for raw in scope
        .connect_allowlist
        .iter()
        .chain(scope.osint_allowlist.iter())
    {
        if let Ok(parsed) = genesis::connect::parse_http_url(raw)
            && !origins.contains(&parsed.origin)
        {
            origins.push(parsed.origin);
        }
    }
    origins
}

fn reconstruct_prior_pacing_with_terms(
    audit_path: &Path,
    terms: &[String],
    candidate_origins: &[String],
) -> Result<PriorPacingCounts, AuditError> {
    let events = read_audit_all(audit_path)?;
    let start = events
        .iter()
        .rposition(|ev| {
            ev.kind == AuditKind::Decision
                && (ev.run.is_some() || ev.detail.starts_with("run started"))
        })
        .unwrap_or(0);
    let mut prior = PriorPacingCounts::default();
    let mut pending_redacted: Option<String> = None;
    for ev in &events[start..] {
        match ev.kind {
            AuditKind::Decision => {
                if let Some((origin, false)) = parse_pacing_audit_line(&ev.detail) {
                    if let Some(prev) = pending_redacted.take() {
                        attribute_redacted_pacing(&mut prior, &prev, terms, candidate_origins);
                    }
                    prior.total = prior.total.saturating_add(1);
                    if origin.contains("[REDACTED:target]")
                        || genesis::connect::parse_http_url(&origin).is_err()
                    {
                        pending_redacted = Some(origin);
                    } else {
                        let count = prior.per_origin.entry(origin).or_insert(0);
                        *count = count.saturating_add(1);
                    }
                }
            }
            AuditKind::Effect => {
                handle_effect_for_prior_pacing(
                    &ev.detail,
                    &mut prior,
                    &mut pending_redacted,
                    terms,
                    candidate_origins,
                );
            }
            AuditKind::Proposal | AuditKind::Refusal | AuditKind::Error => {
                if let Some(prev) = pending_redacted.take() {
                    attribute_redacted_pacing(&mut prior, &prev, terms, candidate_origins);
                }
            }
            AuditKind::Action | AuditKind::Report => {}
        }
    }
    if let Some(prev) = pending_redacted.take() {
        attribute_redacted_pacing(&mut prior, &prev, terms, candidate_origins);
    }
    Ok(prior)
}

fn handle_effect_for_prior_pacing(
    detail: &str,
    prior: &mut PriorPacingCounts,
    pending_redacted: &mut Option<String>,
    terms: &[String],
    candidate_origins: &[String],
) {
    if let Some((origin, status)) = parse_connect_effect_origin_status(detail) {
        if let Some(redacted) = pending_redacted.take() {
            if redact_with_terms(terms, &origin).text == redacted {
                let count = prior.per_origin.entry(origin.clone()).or_insert(0);
                *count = count.saturating_add(1);
            } else {
                attribute_redacted_pacing(prior, &redacted, terms, candidate_origins);
            }
        }
        if status == 429 || (500..600).contains(&status) {
            let count = prior.consecutive_backoffs.entry(origin).or_insert(0);
            *count = count.saturating_add(1);
        } else if status > 0 {
            prior.consecutive_backoffs.remove(&origin);
        }
    } else if let Some(err_origin) = parse_connect_error_origin(detail)
        && let Some(redacted) = pending_redacted.take()
    {
        if redact_with_terms(terms, &err_origin).text == redacted {
            let count = prior.per_origin.entry(err_origin).or_insert(0);
            *count = count.saturating_add(1);
        } else {
            attribute_redacted_pacing(prior, &redacted, terms, candidate_origins);
        }
    }
}

fn attribute_redacted_pacing(
    prior: &mut PriorPacingCounts,
    redacted_origin: &str,
    terms: &[String],
    candidate_origins: &[String],
) {
    let mut matched = false;
    for cand in candidate_origins {
        if redact_with_terms(terms, cand).text == redacted_origin {
            let count = prior.per_origin.entry(cand.clone()).or_insert(0);
            *count = count.saturating_add(1);
            matched = true;
        }
    }
    if !matched {
        let count = prior
            .per_origin
            .entry(redacted_origin.to_string())
            .or_insert(0);
        *count = count.saturating_add(1);
    }
}

fn parse_connect_error_origin(detail: &str) -> Option<String> {
    let rest = detail.strip_prefix("connect_error: ")?;
    let raw = rest.split_whitespace().next()?.trim_end_matches(':');
    genesis::connect::parse_http_url(raw).ok().map(|u| u.origin)
}

fn parse_connect_effect_origin_status(detail: &str) -> Option<(String, u16)> {
    let rest = detail.strip_prefix("connect ")?;
    if rest.starts_with("headers=") || rest.starts_with("body=") {
        return None;
    }
    let before_headers = rest.split(" headers=").next().unwrap_or(rest);
    let meta = before_headers
        .split(" body=")
        .next()
        .unwrap_or(before_headers);
    let mut origin: Option<String> = None;
    let mut status: Option<u16> = None;
    for tok in meta.split_whitespace() {
        if let Some(v) = tok.strip_prefix("origin=") {
            origin = genesis::connect::parse_http_url(v)
                .ok()
                .map(|u| u.origin)
                .or_else(|| Some(v.to_string()));
        } else if let Some(v) = tok.strip_prefix("status=") {
            status = v.parse::<u16>().ok();
        }
    }
    Some((origin?, status?))
}

fn cmd_show(args: &[String]) -> anyhow::Result<ExitCode> {
    let dir = PathBuf::from(
        args.first()
            .ok_or_else(|| anyhow::anyhow!("missing run dir"))?,
    );
    let state = State::open(&dir.join("state.jsonl"))?;
    for e in state.entries() {
        println!("{} [{:?}] {}", e.id, e.provenance, e.content);
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_score(args: &[String]) -> anyhow::Result<ExitCode> {
    let path = PathBuf::from(
        args.first()
            .ok_or_else(|| anyhow::anyhow!("missing run dir or runs parent dir"))?,
    );
    if path.join("audit.jsonl").is_file() {
        let scores = score_run_dir(&path)?;
        let base = path.display().to_string();
        let multi = scores.len() > 1;
        for (i, score) in scores.iter().enumerate() {
            let name = if multi {
                format!("{base}#{}", i + 1)
            } else {
                base.clone()
            };
            println!("{}", format_score_line(&name, score));
            for reason in &score.reasons {
                println!("  - {reason}");
            }
        }
    } else {
        for (name, score) in score_runs_under(&path)? {
            println!("{}", format_score_line(&name, &score));
            for reason in &score.reasons {
                println!("  - {reason}");
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn usage() {
    eprintln!("usage:");
    eprintln!("  genesis init <run-dir> [--dry-run]");
    eprintln!("  genesis observe <run-dir> <content>");
    eprintln!("  genesis exec <run-dir> [--dry-run] <program> [args...]");
    eprintln!(
        "  genesis run <run-dir> --goal \"<goal>\" [--provider mistral|deepseek|tokenharbor] [--model <m>] [--max-steps N] [--dry-run]"
    );
    eprintln!("  genesis show <run-dir>");
    eprintln!("  genesis connect <run-dir> [--dry-run] <url>");
    eprintln!("  genesis score <run-dir | runs-parent>");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconstruct_prior_pacing_tracks_per_origin_backoff_and_ignores_spoofed_body() {
        let dir = std::env::temp_dir().join(format!(
            "genesis-main-reconstruct-pacing-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let audit_path = dir.join("audit.jsonl");

        let audit_lines = [
            // Older run segment before `run started`: must be ignored.
            r#"{"seq":1,"ts_unix":10,"kind":"decision","detail":"pacing origin=http://a.invalid:80 class=osint actual_delay_ms=10 enforced_delay_ms=10 proposed_delay_ms=none circadian_mult=1.00 burst_pos=1 backoff_level=0 budget=1/5 origin_budget=1/5 dry_run=false"}"#,
            r#"{"seq":2,"ts_unix":10,"kind":"effect","detail":"connect origin=http://a.invalid:80 status=429 dry_run=false truncated=false headers= body=ok"}"#,
            // Current run segment.
            r#"{"seq":3,"ts_unix":20,"kind":"decision","detail":"run started","run":{"target":"x","max_steps":5,"goal":"g","provider":"p","model":"m"}}"#,
            r#"{"seq":4,"ts_unix":21,"kind":"decision","detail":"pacing origin=http://a.invalid:80 class=osint actual_delay_ms=10 enforced_delay_ms=10 proposed_delay_ms=none circadian_mult=1.00 burst_pos=1 backoff_level=0 budget=1/5 origin_budget=1/5 dry_run=false"}"#,
            r#"{"seq":5,"ts_unix":21,"kind":"effect","detail":"connect origin=http://a.invalid:80 status=429 dry_run=false truncated=false headers= body=ok"}"#,
            r#"{"seq":6,"ts_unix":22,"kind":"decision","detail":"pacing origin=http://b.invalid:80 class=osint actual_delay_ms=10 enforced_delay_ms=10 proposed_delay_ms=none circadian_mult=1.00 burst_pos=2 backoff_level=0 budget=2/5 origin_budget=1/5 dry_run=false"}"#,
            r#"{"seq":7,"ts_unix":22,"kind":"effect","detail":"connect origin=http://b.invalid:80 status=200 dry_run=false truncated=false headers= body=origin=http://b.invalid:80 status=429"}"#,
            // Dry-run decision must not increment counts.
            r#"{"seq":8,"ts_unix":23,"kind":"decision","detail":"pacing origin=http://b.invalid:80 class=osint actual_delay_ms=0 enforced_delay_ms=10 proposed_delay_ms=none circadian_mult=1.00 burst_pos=1 backoff_level=0 budget=2/5 origin_budget=1/5 dry_run=true"}"#,
        ];
        std::fs::write(&audit_path, audit_lines.join("\n") + "\n").unwrap();

        let prior = reconstruct_prior_pacing_with_terms(&audit_path, &[], &[]).unwrap();
        assert_eq!(prior.total, 2);
        assert_eq!(prior.per_origin.get("http://a.invalid:80"), Some(&1));
        assert_eq!(prior.per_origin.get("http://b.invalid:80"), Some(&1));
        assert_eq!(
            prior.consecutive_backoffs.get("http://a.invalid:80"),
            Some(&1)
        );
        assert_eq!(prior.consecutive_backoffs.get("http://b.invalid:80"), None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconstruct_prior_pacing_recovers_target_redacted_origin_from_effect_and_allowlist() {
        let dir = std::env::temp_dir().join(format!(
            "genesis-main-reconstruct-redacted-pacing-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let audit_path = dir.join("audit.jsonl");

        let audit_lines = [
            r#"{"seq":1,"ts_unix":20,"kind":"decision","detail":"run started target=[REDACTED:target]","run":{"target":"[REDACTED:target]","max_steps":5,"goal":"g","provider":"p","model":"m"}}"#,
            // Redacted pacing admission paired with an Effect carrying the canonical origin.
            r#"{"seq":2,"ts_unix":21,"kind":"decision","detail":"pacing origin=http://[REDACTED:target]:18080 class=connect actual_delay_ms=10 enforced_delay_ms=10 proposed_delay_ms=none circadian_mult=1.00 burst_pos=1 backoff_level=0 budget=1/5 origin_budget=1/2 dry_run=false [redacted x1]"}"#,
            r#"{"seq":3,"ts_unix":21,"kind":"effect","detail":"connect origin=http://localhost:18080 status=200 dry_run=false truncated=false headers= body=ok"}"#,
            // Trailing redacted pacing admission with no Effect yet (must fall back to allowlist match).
            r#"{"seq":4,"ts_unix":22,"kind":"decision","detail":"pacing origin=http://[REDACTED:target]:18080 class=connect actual_delay_ms=10 enforced_delay_ms=10 proposed_delay_ms=none circadian_mult=1.00 burst_pos=2 backoff_level=0 budget=2/5 origin_budget=2/2 dry_run=false [redacted x1]"}"#,
        ];
        std::fs::write(&audit_path, audit_lines.join("\n") + "\n").unwrap();

        let terms = vec!["localhost".to_string()];
        let candidates = vec!["http://localhost:18080".to_string()];
        let prior = reconstruct_prior_pacing_with_terms(&audit_path, &terms, &candidates).unwrap();
        assert_eq!(prior.total, 2);
        assert_eq!(prior.per_origin.get("http://localhost:18080"), Some(&2));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
