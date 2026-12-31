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

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use genesis::audit::{AuditError, AuditKind, AuditLog, read_all as read_audit_all};
use genesis::connect::{
    ConnectError, ConnectPacing, ConnectRunner, RunAuditSink, ScopeConnector, has_url_query,
    parse_http_url_for_scope, query_keys,
};
use genesis::effect::{
    capped_connect_effect, capped_exec_effect, connect_action_line, connect_effect_fields,
    connect_error_url_tokens, connect_state_prefix,
};
use genesis::exec::Executor;
use genesis::llm::{FinishReport, LlmConfig, OpenAiCompatClient};
use genesis::origin::{OriginBindingTable, check_exec_argv};
use genesis::pacing::{Pacer, PriorPacingCounts, parse_pacing_audit_line};
use genesis::reasoner::{RunContext, RunMeta, RunOutcome, run_loop};
use genesis::redact::{RedactingLlm, redact_secrets, redact_with_terms};
use genesis::registry::Registry;
use genesis::scope::{Scope, ScopeError};
use genesis::score::{format_score_line, score_run_dir, score_runs_under};
use genesis::state::{Provenance, State};

fn main() -> ExitCode {
    let file_env = genesis::dotenv::load();
    match run(&file_env) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(file_env: &BTreeMap<String, String>) -> anyhow::Result<ExitCode> {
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
        "run" => cmd_run(&rest, file_env),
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
    let scope = match Scope::load(&dir.join("scope.json")) {
        Ok(scope) => Some(scope),
        Err(ScopeError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let mut state = State::open(&dir.join("state.jsonl"))?;
    // ADR-021: term-redact target labels in one-shot CLI audit lines when the
    // run dir carries a scope; fall back to plain open for bare directories.
    let mut audit = match scope {
        Some(scope) => AuditLog::open_with_terms(&dir.join("audit.jsonl"), &scope.targets)?,
        None => AuditLog::open(&dir.join("audit.jsonl"))?,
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

    if let Some(policy) = &scope.origin_policy {
        // S19 process-local boundary: one-shot `genesis exec` always starts with
        // an empty table and never reconstructs bindings from audit/state logs.
        let empty_bindings = OriginBindingTable::new();
        if let Err(e) = check_exec_argv(
            policy,
            &empty_bindings,
            program,
            &cmd_args,
            genesis::scope::now_unix(),
        ) {
            let mut audit = AuditLog::open_with_terms(&dir.join("audit.jsonl"), &scope.targets)?;
            audit.append(
                AuditKind::Refusal,
                &format!("refused command {program}: {e}"),
            )?;
            return Err(anyhow::anyhow!("refused: {e}"));
        }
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
        scope.window,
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

fn cmd_run(args: &[String], file_env: &BTreeMap<String, String>) -> anyhow::Result<ExitCode> {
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

    let outcome = match run_loop_guarded(&opts, &scope, &mut state, &mut audit, file_env) {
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
    file_env: &BTreeMap<String, String>,
) -> anyhow::Result<RunOutcome> {
    let llm_config =
        LlmConfig::from_env(opts.provider.as_deref(), opts.model.as_deref(), file_env)?;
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
        scope.window,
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
        origin_bindings: OriginBindingTable::new(),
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
        // S19 process-local boundary: one-shot `genesis connect` starts with an
        // empty table and never replays prior audit records into bindings.
        let mut origin_bindings = OriginBindingTable::new();
        connector.connect_with_pacer(
            url,
            scope.dry_run || dry_run_flag,
            ConnectPacing {
                pacer: pacer.as_mut(),
                proposed_delay_ms: None,
                origin_class: None,
                window_end_unix: scope.window.map(|w| w.end_unix),
                audit: &mut sink,
                origin_bindings: &mut origin_bindings,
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
    reconstruct_prior_pacing_with_terms_for_policy(
        audit_path,
        &scope.targets,
        &candidates,
        scope.origin_policy.as_ref(),
    )
}

fn scope_allowlist_origins(scope: &Scope) -> Vec<String> {
    let mut origins = Vec::new();
    for raw in scope
        .connect_allowlist
        .iter()
        .chain(scope.osint_allowlist.iter())
    {
        if let Ok(parsed) = parse_http_url_for_scope(scope, raw)
            && !origins.contains(&parsed.origin)
        {
            origins.push(parsed.origin);
        }
    }
    origins
}

fn parse_origin_for_pacing(raw: &str, use_origin_policy: bool) -> Option<String> {
    if use_origin_policy {
        genesis::connect::parse_http_url_for_origin_policy(raw)
            .ok()
            .map(|u| u.origin)
    } else {
        genesis::connect::parse_http_url(raw).ok().map(|u| u.origin)
    }
}

#[cfg(test)]
fn reconstruct_prior_pacing_with_terms(
    audit_path: &Path,
    terms: &[String],
    candidate_origins: &[String],
) -> Result<PriorPacingCounts, AuditError> {
    reconstruct_prior_pacing_with_terms_for_policy(audit_path, terms, candidate_origins, None)
}

#[cfg(test)]
fn reconstruct_prior_pacing_with_policy(
    audit_path: &Path,
    terms: &[String],
    policy: &genesis::origin::OriginPolicy,
) -> Result<PriorPacingCounts, AuditError> {
    reconstruct_prior_pacing_with_terms_for_policy(audit_path, terms, &[], Some(policy))
}

const MAX_S19_REDACTION_TARGETS: usize = 8;
const MAX_S19_REDACTION_CANDIDATES: usize = 8;

struct PriorPacingCtx<'a> {
    terms: &'a [String],
    candidate_origins: &'a [String],
    origin_policy: Option<&'a genesis::origin::OriginPolicy>,
}

fn validate_s19_canonical_origin(
    raw: &str,
    policy: &genesis::origin::OriginPolicy,
) -> Option<String> {
    if raw.contains("[REDACTED:") {
        return None;
    }
    let parsed = genesis::connect::parse_http_url_for_origin_policy(raw).ok()?;
    if !matches!(parsed.scheme.as_str(), "http" | "https")
        || !policy.allows_port(parsed.port)
        || genesis::origin::is_ip_literal(&parsed.host)
    {
        return None;
    }
    let norm_host = policy.matches_hostname(&parsed.host).ok()?;
    Some(format!("{}://{norm_host}:{}", parsed.scheme, parsed.port))
}

/// Resolve an S19 redacted pacing/timeout origin using only direct,
/// non-recursive substitution of `[REDACTED:target]` with owner-supplied
/// `scope.targets` terms (ADR-027 / FIX-01).
fn resolve_s19_redacted_origin(
    raw_origin: &str,
    policy: &genesis::origin::OriginPolicy,
    terms: &[String],
) -> Result<String, AuditError> {
    if !raw_origin.contains("[REDACTED:") {
        return validate_s19_canonical_origin(raw_origin, policy).ok_or_else(|| {
            AuditError::InvalidAudit(
                "S19 audited origin is not a valid origin_policy origin".into(),
            )
        });
    }
    if !raw_origin.contains("[REDACTED:target]") {
        return Err(AuditError::InvalidAudit(
            "S19 audited origin contains an unresolvable redaction marker".into(),
        ));
    }
    if terms.len() > MAX_S19_REDACTION_TARGETS {
        return Err(AuditError::InvalidAudit(
            "S19 redacted origin recovery exceeded maximum target terms".into(),
        ));
    }
    let mut distinct_candidates: Vec<String> = Vec::new();
    for term in terms {
        let candidate = raw_origin.replace("[REDACTED:target]", term);
        if !distinct_candidates.contains(&candidate) {
            if distinct_candidates.len() >= MAX_S19_REDACTION_CANDIDATES {
                return Err(AuditError::InvalidAudit(
                    "S19 redacted origin recovery exceeded maximum candidate cap".into(),
                ));
            }
            distinct_candidates.push(candidate);
        }
    }
    let mut matches: Vec<String> = Vec::new();
    for candidate in distinct_candidates {
        let Some(canonical) = validate_s19_canonical_origin(&candidate, policy) else {
            continue;
        };
        if redact_with_terms(terms, &canonical).text == raw_origin && !matches.contains(&canonical)
        {
            matches.push(canonical);
        }
    }
    match matches.len() {
        1 => Ok(matches.remove(0)),
        0 => Err(AuditError::InvalidAudit(
            "S19 redacted origin matched no valid origin_policy candidate".into(),
        )),
        n => Err(AuditError::InvalidAudit(format!(
            "S19 redacted origin matched {n} valid origin_policy candidates"
        ))),
    }
}

fn reconstruct_prior_pacing_with_terms_for_policy(
    audit_path: &Path,
    terms: &[String],
    candidate_origins: &[String],
    origin_policy: Option<&genesis::origin::OriginPolicy>,
) -> Result<PriorPacingCounts, AuditError> {
    let ctx = PriorPacingCtx {
        terms,
        candidate_origins,
        origin_policy,
    };
    let events = read_audit_all(audit_path)?;
    let start = events
        .iter()
        .rposition(|ev| {
            !ev.is_typed_metadata()
                && ev.kind == AuditKind::Decision
                && (ev.run.is_some() || ev.detail.starts_with("run started"))
        })
        .unwrap_or(0);
    let mut prior = PriorPacingCounts::default();
    let mut pending_redacted: Option<String> = None;
    for ev in &events[start..] {
        if let Some(p) = &ev.pacing {
            if !p.dry_run {
                record_prior_pacing_origin(&mut prior, &mut pending_redacted, &p.origin, &ctx)?;
            }
            continue;
        }
        if let Some(t) = &ev.timeout {
            let origin = resolve_timeout_origin(&t.origin, &ctx)?;
            prior.consecutive_backoffs.insert(origin, t.backoff_level);
            continue;
        }
        match ev.kind {
            AuditKind::Decision => {
                if let Some((origin, false)) = parse_pacing_audit_line(&ev.detail) {
                    if let Some(prev) = pending_redacted.take() {
                        attribute_redacted_pacing(&mut prior, &prev, &ctx)?;
                    }
                    prior.total = prior.total.saturating_add(1);
                    if origin.contains("[REDACTED:")
                        || parse_origin_for_pacing(&origin, ctx.origin_policy.is_some()).is_none()
                    {
                        pending_redacted = Some(origin);
                    } else if let Some(policy) = ctx.origin_policy {
                        let canonical = resolve_s19_redacted_origin(&origin, policy, ctx.terms)?;
                        let count = prior.per_origin.entry(canonical).or_insert(0);
                        *count = count.saturating_add(1);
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
                    &ctx,
                )?;
            }
            AuditKind::Proposal | AuditKind::Refusal | AuditKind::Error => {
                if let Some(prev) = pending_redacted.take() {
                    attribute_redacted_pacing(&mut prior, &prev, &ctx)?;
                }
            }
            AuditKind::Action | AuditKind::Report => {}
        }
    }
    if let Some(prev) = pending_redacted.take() {
        attribute_redacted_pacing(&mut prior, &prev, &ctx)?;
    }
    Ok(prior)
}

fn record_prior_pacing_origin(
    prior: &mut PriorPacingCounts,
    pending_redacted: &mut Option<String>,
    raw_origin: &str,
    ctx: &PriorPacingCtx<'_>,
) -> Result<(), AuditError> {
    if let Some(prev) = pending_redacted.take() {
        attribute_redacted_pacing(prior, &prev, ctx)?;
    }
    prior.total = prior.total.saturating_add(1);
    if raw_origin.contains("[REDACTED:") {
        *pending_redacted = Some(raw_origin.to_string());
    } else if let Some(policy) = ctx.origin_policy {
        let canonical = resolve_s19_redacted_origin(raw_origin, policy, ctx.terms)?;
        let count = prior.per_origin.entry(canonical).or_insert(0);
        *count = count.saturating_add(1);
    } else if let Some(parsed) = parse_origin_for_pacing(raw_origin, false) {
        let count = prior.per_origin.entry(parsed).or_insert(0);
        *count = count.saturating_add(1);
    } else {
        *pending_redacted = Some(raw_origin.to_string());
    }
    Ok(())
}

/// Resolve a typed timeout origin to its canonical URL form (ADR-026, ADR-027).
///
/// Unredacted valid HTTP/HTTPS origins normalize via the active URL parser.
/// Under S19 `origin_policy`, redacted origins resolve via direct owner-scope
/// term substitution + policy validation; under legacy scopes, they match
/// against `candidate_origins` under `redact_with_terms`. Zero, multiple, or
/// cap-exceeded matches return `AuditError::InvalidAudit`.
fn resolve_timeout_origin(
    raw_origin: &str,
    ctx: &PriorPacingCtx<'_>,
) -> Result<String, AuditError> {
    if let Some(policy) = ctx.origin_policy {
        return resolve_s19_redacted_origin(raw_origin, policy, ctx.terms);
    }
    if !raw_origin.contains("[REDACTED:")
        && let Some(parsed) = parse_origin_for_pacing(raw_origin, false)
    {
        return Ok(parsed);
    }
    let mut matches: Vec<String> = Vec::new();
    for cand in ctx.candidate_origins {
        let canonical = parse_origin_for_pacing(cand, false).unwrap_or_else(|| cand.clone());
        if redact_with_terms(ctx.terms, &canonical).text == raw_origin
            && !matches.contains(&canonical)
        {
            matches.push(canonical);
        }
    }
    match matches.len() {
        1 => Ok(matches.remove(0)),
        0 => Err(AuditError::InvalidAudit(
            "redacted timeout origin matched no allowlisted scope origin".to_string(),
        )),
        n => Err(AuditError::InvalidAudit(format!(
            "redacted timeout origin matched {n} allowlisted scope origins"
        ))),
    }
}

fn handle_effect_for_prior_pacing(
    detail: &str,
    prior: &mut PriorPacingCounts,
    pending_redacted: &mut Option<String>,
    ctx: &PriorPacingCtx<'_>,
) -> Result<(), AuditError> {
    if let Some(fields) = connect_effect_fields(detail)
        && let (Some(raw), Some(status)) = (fields.origin, fields.status)
    {
        let origin = if let Some(policy) = ctx.origin_policy {
            resolve_s19_redacted_origin(raw, policy, ctx.terms)?
        } else {
            parse_origin_for_pacing(raw, false).unwrap_or_else(|| raw.to_owned())
        };
        if let Some(redacted) = pending_redacted.take() {
            if redact_with_terms(ctx.terms, &origin).text == redacted {
                let count = prior.per_origin.entry(origin.clone()).or_insert(0);
                *count = count.saturating_add(1);
            } else {
                attribute_redacted_pacing(prior, &redacted, ctx)?;
            }
        }
        if status == 429 || (500..600).contains(&status) {
            let count = prior.consecutive_backoffs.entry(origin).or_insert(0);
            *count = count.saturating_add(1);
        } else if status > 0 {
            prior.consecutive_backoffs.remove(&origin);
        }
    } else if let Some(err_origin) = connect_error_url_tokens(detail)
        .first()
        .and_then(|raw| parse_origin_for_pacing(raw, ctx.origin_policy.is_some()))
        && let Some(redacted) = pending_redacted.take()
    {
        let valid_pair = match ctx.origin_policy {
            Some(policy) => validate_s19_canonical_origin(&err_origin, policy)
                .is_some_and(|canon| redact_with_terms(ctx.terms, &canon).text == redacted),
            None => redact_with_terms(ctx.terms, &err_origin).text == redacted,
        };
        if valid_pair {
            let count = prior.per_origin.entry(err_origin).or_insert(0);
            *count = count.saturating_add(1);
        } else {
            attribute_redacted_pacing(prior, &redacted, ctx)?;
        }
    }
    Ok(())
}

fn attribute_redacted_pacing(
    prior: &mut PriorPacingCounts,
    redacted_origin: &str,
    ctx: &PriorPacingCtx<'_>,
) -> Result<(), AuditError> {
    if let Some(policy) = ctx.origin_policy {
        let canonical = resolve_s19_redacted_origin(redacted_origin, policy, ctx.terms)?;
        let count = prior.per_origin.entry(canonical).or_insert(0);
        *count = count.saturating_add(1);
        return Ok(());
    }
    let mut matched = false;
    for cand in ctx.candidate_origins {
        if redact_with_terms(ctx.terms, cand).text == redacted_origin {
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
    Ok(())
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

    #[test]
    fn typed_and_legacy_pacing_reconstruct_equivalently_across_redaction_cases() {
        let dir = std::env::temp_dir().join(format!(
            "genesis-main-typed-legacy-equiv-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let terms = vec!["host-a".to_string(), "host-b".to_string()];
        let candidates = vec![
            "http://host-a.invalid:80".to_string(),
            "http://host-b.invalid:80".to_string(),
            "http://solo.host-a.invalid:8080".to_string(),
        ];

        // 1. Canonical, Effect-resolved redacted, allowlist-fallback redacted,
        //    no-match redacted, and multi-match redacted pacing cases.
        let legacy_path = dir.join("legacy.jsonl");
        let legacy_lines = [
            r#"{"seq":1,"ts_unix":10,"kind":"decision","detail":"pacing origin=http://plain.invalid:80 class=connect actual_delay_ms=10 enforced_delay_ms=10 proposed_delay_ms=none circadian_mult=1.00 burst_pos=1 backoff_level=0 budget=1/9 origin_budget=1/9 dry_run=false"}"#,
            r#"{"seq":2,"ts_unix":11,"kind":"decision","detail":"pacing origin=http://[REDACTED:target].invalid:80 class=connect actual_delay_ms=10 enforced_delay_ms=10 proposed_delay_ms=none circadian_mult=1.00 burst_pos=2 backoff_level=0 budget=2/9 origin_budget=1/9 dry_run=false [redacted x1]"}"#,
            r#"{"seq":3,"ts_unix":11,"kind":"effect","detail":"connect origin=http://host-a.invalid:80 status=200 dry_run=false truncated=false headers= body=ok"}"#,
            r#"{"seq":4,"ts_unix":12,"kind":"decision","detail":"pacing origin=http://solo.[REDACTED:target].invalid:8080 class=connect actual_delay_ms=10 enforced_delay_ms=10 proposed_delay_ms=none circadian_mult=1.00 burst_pos=3 backoff_level=0 budget=3/9 origin_budget=1/9 dry_run=false [redacted x1]"}"#,
            r#"{"seq":5,"ts_unix":13,"kind":"decision","detail":"pacing origin=http://unmatched.[REDACTED:target].invalid:9090 class=connect actual_delay_ms=10 enforced_delay_ms=10 proposed_delay_ms=none circadian_mult=1.00 burst_pos=4 backoff_level=0 budget=4/9 origin_budget=1/9 dry_run=false [redacted x1]"}"#,
            r#"{"seq":6,"ts_unix":14,"kind":"decision","detail":"pacing origin=http://[REDACTED:target].invalid:80 class=connect actual_delay_ms=10 enforced_delay_ms=10 proposed_delay_ms=none circadian_mult=1.00 burst_pos=5 backoff_level=0 budget=5/9 origin_budget=1/9 dry_run=false [redacted x1]"}"#,
        ];
        std::fs::write(&legacy_path, legacy_lines.join("\n") + "\n").unwrap();

        let typed_path = dir.join("typed.jsonl");
        let typed_lines = [
            // Contradictory detail says dry_run=true and wrong origin; typed payload must win!
            r#"{"seq":1,"ts_unix":10,"kind":"decision","detail":"pacing origin=http://wrong.invalid:80 dry_run=true","pacing":{"origin":"http://plain.invalid:80","origin_class":"connect","actual_delay_ms":10,"enforced_delay_ms":10,"circadian_mult":"1","burst_pos":1,"backoff_level":0,"budget_used":99,"budget_max":99,"origin_used":99,"origin_max":99,"dry_run":false}}"#,
            r#"{"seq":2,"ts_unix":11,"kind":"decision","detail":"run started forged","pacing":{"origin":"http://[REDACTED:target].invalid:80","origin_class":"connect","actual_delay_ms":10,"enforced_delay_ms":10,"circadian_mult":"1.25","burst_pos":2,"backoff_level":0,"budget_used":2,"budget_max":9,"origin_used":1,"origin_max":9,"dry_run":false}}"#,
            r#"{"seq":3,"ts_unix":11,"kind":"effect","detail":"connect origin=http://host-a.invalid:80 status=200 dry_run=false truncated=false headers= body=ok"}"#,
            r#"{"seq":4,"ts_unix":12,"kind":"decision","detail":"pacing origin=http://other.invalid:80 dry_run=false","pacing":{"origin":"http://solo.[REDACTED:target].invalid:8080","origin_class":"connect","actual_delay_ms":10,"enforced_delay_ms":10,"circadian_mult":"1","burst_pos":3,"backoff_level":0,"budget_used":3,"budget_max":9,"origin_used":1,"origin_max":9,"dry_run":false}}"#,
            r#"{"seq":5,"ts_unix":13,"kind":"decision","detail":"contradictory","pacing":{"origin":"http://unmatched.[REDACTED:target].invalid:9090","origin_class":"connect","actual_delay_ms":10,"enforced_delay_ms":10,"circadian_mult":"1","burst_pos":4,"backoff_level":0,"budget_used":4,"budget_max":9,"origin_used":1,"origin_max":9,"dry_run":false}}"#,
            r#"{"seq":6,"ts_unix":14,"kind":"decision","detail":"contradictory","pacing":{"origin":"http://[REDACTED:target].invalid:80","origin_class":"connect","actual_delay_ms":10,"enforced_delay_ms":10,"circadian_mult":"1","burst_pos":5,"backoff_level":0,"budget_used":5,"budget_max":9,"origin_used":1,"origin_max":9,"dry_run":false}}"#,
        ];
        std::fs::write(&typed_path, typed_lines.join("\n") + "\n").unwrap();

        let legacy_prior =
            reconstruct_prior_pacing_with_terms(&legacy_path, &terms, &candidates).unwrap();
        let typed_prior =
            reconstruct_prior_pacing_with_terms(&typed_path, &terms, &candidates).unwrap();
        assert_eq!(typed_prior, legacy_prior);
        assert_eq!(typed_prior.total, 5);
        assert_eq!(
            typed_prior.per_origin.get("http://plain.invalid:80"),
            Some(&1)
        );
        assert_eq!(
            typed_prior.per_origin.get("http://host-a.invalid:80"),
            Some(&2)
        );
        assert_eq!(
            typed_prior.per_origin.get("http://host-b.invalid:80"),
            Some(&1)
        );
        assert_eq!(
            typed_prior
                .per_origin
                .get("http://solo.host-a.invalid:8080"),
            Some(&1)
        );
        assert_eq!(
            typed_prior
                .per_origin
                .get("http://unmatched.[REDACTED:target].invalid:9090"),
            Some(&1)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mixed_log_timeout_replay_reset_boundary_and_strict_redacted_timeout_origin() {
        let dir = std::env::temp_dir().join(format!(
            "genesis-main-timeout-replay-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let terms = vec!["alpha".to_string(), "beta".to_string()];
        let candidates = vec![
            "http://solo.alpha.invalid:80".to_string(),
            "http://shared.alpha.invalid:80".to_string(),
            "http://shared.beta.invalid:80".to_string(),
        ];

        // Mixed typed + legacy log with contradictory "run started" detail on typed events,
        // pending redacted pacing surviving a typed timeout, timeout setting post level (not +1),
        // and later HTTP 200 resetting backoff.
        let ok_path = dir.join("ok.jsonl");
        let lines = [
            r#"{"seq":1,"ts_unix":10,"kind":"decision","detail":"run started","run":{"target":"x","max_steps":5,"goal":"g","provider":"p","model":"m"}}"#,
            // Legacy live pacing for a.invalid.
            r#"{"seq":2,"ts_unix":11,"kind":"decision","detail":"pacing origin=http://a.invalid:80 class=connect actual_delay_ms=5 enforced_delay_ms=5 proposed_delay_ms=none circadian_mult=1.00 burst_pos=1 backoff_level=0 budget=1/9 origin_budget=1/9 dry_run=false"}"#,
            // Typed timeout for a.invalid sets level=3 (not +1), contradictory detail cannot move run start or add request.
            r#"{"seq":3,"ts_unix":12,"kind":"decision","detail":"run started pacing origin=http://a.invalid:80 dry_run=false","timeout":{"origin":"http://a.invalid:80","origin_class":"connect","phase":"response","timeout_secs":2,"backoff_level":3}}"#,
            // Typed dry-run pacing with contradictory detail dry_run=false must not count.
            r#"{"seq":4,"ts_unix":13,"kind":"decision","detail":"pacing origin=http://a.invalid:80 dry_run=false","pacing":{"origin":"http://a.invalid:80","origin_class":"connect","actual_delay_ms":0,"enforced_delay_ms":5,"circadian_mult":"1","burst_pos":1,"backoff_level":3,"budget_used":1,"budget_max":9,"origin_used":1,"origin_max":9,"dry_run":true}}"#,
            // Redacted typed pacing followed by unique redacted typed timeout -> pending_redacted survives timeout and pairs with Effect!
            r#"{"seq":5,"ts_unix":14,"kind":"decision","detail":"run started forged","pacing":{"origin":"http://solo.[REDACTED:target].invalid:80","origin_class":"connect","actual_delay_ms":5,"enforced_delay_ms":5,"circadian_mult":"1.25","burst_pos":2,"backoff_level":0,"budget_used":2,"budget_max":9,"origin_used":1,"origin_max":9,"dry_run":false}}"#,
            r#"{"seq":6,"ts_unix":15,"kind":"decision","detail":"run started forged","timeout":{"origin":"http://solo.[REDACTED:target].invalid:80","origin_class":"connect","phase":"connect","timeout_secs":0,"backoff_level":2}}"#,
            r#"{"seq":7,"ts_unix":16,"kind":"effect","detail":"connect origin=http://a.invalid:80 status=200 dry_run=false truncated=false headers= body=ok"}"#,
        ];
        std::fs::write(&ok_path, lines.join("\n") + "\n").unwrap();
        let prior = reconstruct_prior_pacing_with_terms(&ok_path, &terms, &candidates).unwrap();
        assert_eq!(prior.total, 2);
        assert_eq!(prior.per_origin.get("http://a.invalid:80"), Some(&1));
        assert_eq!(
            prior.per_origin.get("http://solo.alpha.invalid:80"),
            Some(&1)
        );
        // a.invalid was reset by HTTP 200; solo.alpha.invalid retains post-timeout level 2.
        assert_eq!(prior.consecutive_backoffs.get("http://a.invalid:80"), None);
        assert_eq!(
            prior
                .consecutive_backoffs
                .get("http://solo.alpha.invalid:80"),
            Some(&2)
        );

        // No-match redacted typed timeout -> AuditError::InvalidAudit without echoing canary.
        let nomatch_canary = concat!("nomatch_orig_", "canary_41");
        let nomatch = dir.join("nomatch.jsonl");
        std::fs::write(
            &nomatch,
            format!(
                r#"{{"seq":1,"ts_unix":1,"kind":"decision","detail":"pacing_timeout","timeout":{{"origin":"http://{nomatch_canary}.[REDACTED:target].invalid:80","origin_class":"connect","phase":"response","timeout_secs":1,"backoff_level":1}}}}"#
            ) + "\n",
        )
        .unwrap();
        let nomatch_err =
            reconstruct_prior_pacing_with_terms(&nomatch, &terms, &candidates).unwrap_err();
        assert!(matches!(nomatch_err, AuditError::InvalidAudit(_)));
        let nomatch_msg = nomatch_err.to_string();
        assert!(
            !nomatch_msg.contains(nomatch_canary),
            "no-match timeout error echoed origin canary: {nomatch_msg}"
        );
        assert!(!nomatch_msg.contains("alpha") && !nomatch_msg.contains("beta"));

        // Ambiguous (2-match) redacted typed timeout -> AuditError::InvalidAudit without echoing canary.
        let ambig_canary = concat!("shared_orig_", "canary_42");
        let ambig_candidates = vec![
            format!("http://{ambig_canary}.alpha.invalid:80"),
            format!("http://{ambig_canary}.beta.invalid:80"),
        ];
        let ambig = dir.join("ambig.jsonl");
        std::fs::write(
            &ambig,
            format!(
                r#"{{"seq":1,"ts_unix":1,"kind":"decision","detail":"pacing_timeout","timeout":{{"origin":"http://{ambig_canary}.[REDACTED:target].invalid:80","origin_class":"connect","phase":"response","timeout_secs":1,"backoff_level":1}}}}"#
            ) + "\n",
        )
        .unwrap();
        let ambig_err =
            reconstruct_prior_pacing_with_terms(&ambig, &terms, &ambig_candidates).unwrap_err();
        assert!(matches!(ambig_err, AuditError::InvalidAudit(_)));
        let ambig_msg = ambig_err.to_string();
        assert!(
            !ambig_msg.contains(ambig_canary),
            "ambiguous timeout error echoed origin canary: {ambig_msg}"
        );
        assert!(!ambig_msg.contains("alpha") && !ambig_msg.contains("beta"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_noncanonical_raw_key_and_typed_normalization_stay_distinct() {
        let dir = std::env::temp_dir().join(format!(
            "genesis-main-legacy-raw-key-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Noncanonical legacy direct origin retains BASE raw string key `http://PLAIN.INVALID`.
        let legacy_path = dir.join("legacy-noncanon.jsonl");
        let legacy_line = r#"{"seq":1,"ts_unix":10,"kind":"decision","detail":"pacing origin=http://PLAIN.INVALID class=connect actual_delay_ms=10 enforced_delay_ms=10 proposed_delay_ms=none circadian_mult=1.00 burst_pos=1 backoff_level=0 budget=1/9 origin_budget=1/9 dry_run=false"}"#;
        std::fs::write(&legacy_path, format!("{legacy_line}\n")).unwrap();
        let legacy_prior = reconstruct_prior_pacing_with_terms(&legacy_path, &[], &[]).unwrap();
        assert_eq!(legacy_prior.total, 1);
        assert_eq!(
            legacy_prior.per_origin.get("http://PLAIN.INVALID"),
            Some(&1)
        );
        assert_eq!(legacy_prior.per_origin.get("http://plain.invalid:80"), None);

        // Equivalent typed pacing normalizes `http://PLAIN.INVALID` -> `http://plain.invalid:80`.
        let typed_path = dir.join("typed-noncanon.jsonl");
        let typed_line = r#"{"seq":1,"ts_unix":10,"kind":"decision","detail":"pacing origin=http://WRONG.INVALID dry_run=true","pacing":{"origin":"http://PLAIN.INVALID","origin_class":"connect","actual_delay_ms":10,"enforced_delay_ms":10,"circadian_mult":"1","burst_pos":1,"backoff_level":0,"budget_used":1,"budget_max":9,"origin_used":1,"origin_max":9,"dry_run":false}}"#;
        std::fs::write(&typed_path, format!("{typed_line}\n")).unwrap();
        let typed_prior = reconstruct_prior_pacing_with_terms(&typed_path, &[], &[]).unwrap();
        assert_eq!(typed_prior.total, 1);
        assert_eq!(
            typed_prior.per_origin.get("http://plain.invalid:80"),
            Some(&1)
        );
        assert_eq!(typed_prior.per_origin.get("http://PLAIN.INVALID"), None);

        // Mixed log counts each record once under its respective rule.
        let mixed_path = dir.join("mixed-noncanon.jsonl");
        std::fs::write(&mixed_path, format!("{legacy_line}\n{typed_line}\n")).unwrap();
        let mixed_prior = reconstruct_prior_pacing_with_terms(&mixed_path, &[], &[]).unwrap();
        assert_eq!(mixed_prior.total, 2);
        assert_eq!(mixed_prior.per_origin.get("http://PLAIN.INVALID"), Some(&1));
        assert_eq!(
            mixed_prior.per_origin.get("http://plain.invalid:80"),
            Some(&1)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn s19_test_policy(depth: genesis::origin::OriginDepth) -> genesis::origin::OriginPolicy {
        genesis::origin::OriginPolicy {
            root: "s19.invalid".into(),
            depth,
            ports: vec![18080, 18444],
            resolver: "127.0.0.1:15353".into(),
        }
    }

    #[test]
    fn reconstruct_s19_exact_root_suffix_any_depth_repeated_and_flushes() {
        let dir = std::env::temp_dir().join(format!(
            "genesis-main-reconstruct-s19-ok-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let policy = s19_test_policy(genesis::origin::OriginDepth::AnyDepth);

        // 1. Exact target + typed pacing + typed timeout + effect pairing + pending flush.
        let p1 = dir.join("exact.jsonl");
        let lines1 = [
            r#"{"seq":1,"ts_unix":10,"kind":"decision","detail":"run started","run":{"target":"[REDACTED:target]","max_steps":5,"goal":"g","provider":"p","model":"m"}}"#,
            r#"{"seq":2,"ts_unix":11,"kind":"decision","detail":"pacing","pacing":{"origin":"http://[REDACTED:target]:18080","origin_class":"connect","actual_delay_ms":0,"enforced_delay_ms":0,"circadian_mult":"1","burst_pos":1,"backoff_level":0,"budget_used":1,"budget_max":9,"origin_used":1,"origin_max":9,"dry_run":false}}"#,
            r#"{"seq":3,"ts_unix":11,"kind":"decision","detail":"timeout","timeout":{"origin":"http://[REDACTED:target]:18080","origin_class":"connect","phase":"response","timeout_secs":1,"backoff_level":2}}"#,
            // Pending redacted pacing flushed on Proposal before detail pacing.
            r#"{"seq":4,"ts_unix":12,"kind":"proposal","detail":"next step"}"#,
            r#"{"seq":5,"ts_unix":13,"kind":"decision","detail":"pacing origin=http://[REDACTED:target]:18080 class=connect actual_delay_ms=0 enforced_delay_ms=0 proposed_delay_ms=none circadian_mult=1.00 burst_pos=2 backoff_level=2 budget=2/9 origin_budget=2/9 dry_run=false"}"#,
            r#"{"seq":6,"ts_unix":13,"kind":"effect","detail":"connect origin=http://api.s19.invalid:18080 status=429 dry_run=false truncated=false headers= body=slow"}"#,
            // Trailing pending typed pacing flushed at EOF.
            r#"{"seq":7,"ts_unix":14,"kind":"decision","detail":"pacing","pacing":{"origin":"http://[REDACTED:target]:18080","origin_class":"connect","actual_delay_ms":0,"enforced_delay_ms":0,"circadian_mult":"1","burst_pos":3,"backoff_level":3,"budget_used":3,"budget_max":9,"origin_used":3,"origin_max":9,"dry_run":false}}"#,
        ];
        std::fs::write(&p1, lines1.join("\n") + "\n").unwrap();
        let prior1 =
            reconstruct_prior_pacing_with_policy(&p1, &["api.s19.invalid".into()], &policy)
                .unwrap();
        assert_eq!(prior1.total, 3);
        assert_eq!(
            prior1.per_origin.get("http://api.s19.invalid:18080"),
            Some(&3)
        );
        assert_eq!(
            prior1
                .consecutive_backoffs
                .get("http://api.s19.invalid:18080"),
            Some(&3)
        );

        // 2. Root-suffix with any_depth (deep.api.[REDACTED:target]) + pending flush on Refusal.
        let p2 = dir.join("root-suffix.jsonl");
        let lines2 = [
            r#"{"seq":1,"ts_unix":10,"kind":"decision","detail":"pacing","pacing":{"origin":"https://deep.api.[REDACTED:target]:18444","origin_class":"connect","actual_delay_ms":0,"enforced_delay_ms":0,"circadian_mult":"1","burst_pos":1,"backoff_level":0,"budget_used":1,"budget_max":9,"origin_used":1,"origin_max":9,"dry_run":false}}"#,
            r#"{"seq":2,"ts_unix":11,"kind":"refusal","detail":"refused"}"#,
            r#"{"seq":3,"ts_unix":12,"kind":"decision","detail":"timeout","timeout":{"origin":"https://deep.api.[REDACTED:target]:18444","origin_class":"connect","phase":"connect","timeout_secs":1,"backoff_level":1}}"#,
        ];
        std::fs::write(&p2, lines2.join("\n") + "\n").unwrap();
        let prior2 =
            reconstruct_prior_pacing_with_policy(&p2, &["s19.invalid".into()], &policy).unwrap();
        assert_eq!(prior2.total, 1);
        assert_eq!(
            prior2.per_origin.get("https://deep.api.s19.invalid:18444"),
            Some(&1)
        );
        assert_eq!(
            prior2
                .consecutive_backoffs
                .get("https://deep.api.s19.invalid:18444"),
            Some(&1)
        );

        // 3. Repeated placeholder replaced with same single term.
        let p3 = dir.join("repeated.jsonl");
        let lines3 = [
            r#"{"seq":1,"ts_unix":10,"kind":"decision","detail":"pacing","pacing":{"origin":"http://[REDACTED:target].[REDACTED:target].invalid:18080","origin_class":"connect","actual_delay_ms":0,"enforced_delay_ms":0,"circadian_mult":"1","burst_pos":1,"backoff_level":0,"budget_used":1,"budget_max":9,"origin_used":1,"origin_max":9,"dry_run":false}}"#,
            r#"{"seq":2,"ts_unix":11,"kind":"decision","detail":"timeout","timeout":{"origin":"http://[REDACTED:target].[REDACTED:target].invalid:18080","origin_class":"connect","phase":"response","timeout_secs":1,"backoff_level":2}}"#,
        ];
        std::fs::write(&p3, lines3.join("\n") + "\n").unwrap();
        let prior3 = reconstruct_prior_pacing_with_policy(&p3, &["s19".into()], &policy).unwrap();
        assert_eq!(prior3.total, 1);
        assert_eq!(
            prior3.per_origin.get("http://s19.s19.invalid:18080"),
            Some(&1)
        );
        assert_eq!(
            prior3
                .consecutive_backoffs
                .get("http://s19.s19.invalid:18080"),
            Some(&2)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconstruct_s19_zero_multiple_cap_and_unbound_ip_fail_closed() {
        let dir = std::env::temp_dir().join(format!(
            "genesis-main-reconstruct-s19-fail-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let policy_any = s19_test_policy(genesis::origin::OriginDepth::AnyDepth);
        let policy_one = s19_test_policy(genesis::origin::OriginDepth::OneLevel);

        let write_case = |name: &str, line: &str| {
            let p = dir.join(name);
            std::fs::write(&p, format!("{line}\n")).unwrap();
            p
        };

        // 1. Zero match (depth violation under one_level) on typed pacing flush -> InvalidAudit without echoing target.
        let canary_depth = concat!("s19_depth_", "canary_1");
        let p_depth = write_case(
            "depth.jsonl",
            r#"{"seq":1,"ts_unix":10,"kind":"decision","detail":"pacing","pacing":{"origin":"http://deep.api.[REDACTED:target]:18080","origin_class":"connect","actual_delay_ms":0,"enforced_delay_ms":0,"circadian_mult":"1","burst_pos":1,"backoff_level":0,"budget_used":1,"budget_max":9,"origin_used":1,"origin_max":9,"dry_run":false}}"#,
        );
        let err = reconstruct_prior_pacing_with_policy(
            &p_depth,
            &["s19.invalid".into(), canary_depth.into()],
            &policy_one,
        )
        .unwrap_err();
        assert!(matches!(err, AuditError::InvalidAudit(_)), "{err:?}");
        assert!(!err.to_string().contains(canary_depth));
        assert!(!err.to_string().contains("s19.invalid"));

        // 2. Multiple matches on detail pacing -> InvalidAudit without echoing targets.
        let t_a = concat!("alpha_s19_", "canary_a.s19.invalid");
        let t_b = concat!("beta_s19_", "canary_b.s19.invalid");
        let p_multi = write_case(
            "multi.jsonl",
            r#"{"seq":1,"ts_unix":10,"kind":"decision","detail":"pacing origin=http://[REDACTED:target]:18080 class=connect actual_delay_ms=0 enforced_delay_ms=0 proposed_delay_ms=none circadian_mult=1.00 burst_pos=1 backoff_level=0 budget=1/9 origin_budget=1/9 dry_run=false"}"#,
        );
        let err =
            reconstruct_prior_pacing_with_policy(&p_multi, &[t_a.into(), t_b.into()], &policy_any)
                .unwrap_err();
        assert!(matches!(err, AuditError::InvalidAudit(_)), "{err:?}");
        assert!(!err.to_string().contains(t_a) && !err.to_string().contains(t_b));

        // 3. Target term count > 8 cap exceeded -> InvalidAudit without echoing targets.
        let nine_terms: Vec<String> = (0..9).map(|i| format!("t{i}.s19.invalid")).collect();
        let p_cap = write_case(
            "cap.jsonl",
            r#"{"seq":1,"ts_unix":10,"kind":"decision","detail":"timeout","timeout":{"origin":"http://[REDACTED:target]:18080","origin_class":"connect","phase":"response","timeout_secs":1,"backoff_level":1}}"#,
        );
        let err =
            reconstruct_prior_pacing_with_policy(&p_cap, &nine_terms, &policy_any).unwrap_err();
        assert!(matches!(err, AuditError::InvalidAudit(_)), "{err:?}");
        assert!(!err.to_string().contains("t0.s19.invalid"));

        // 4. [REDACTED:unbound-ip] in pacing or timeout must never be stored as a pacing origin.
        let p_unbound_pacing = write_case(
            "unbound-pacing.jsonl",
            r#"{"seq":1,"ts_unix":10,"kind":"decision","detail":"pacing","pacing":{"origin":"[REDACTED:unbound-ip]","origin_class":"connect","actual_delay_ms":0,"enforced_delay_ms":0,"circadian_mult":"1","burst_pos":1,"backoff_level":0,"budget_used":1,"budget_max":9,"origin_used":1,"origin_max":9,"dry_run":false}}"#,
        );
        let err = reconstruct_prior_pacing_with_policy(
            &p_unbound_pacing,
            &["s19.invalid".into()],
            &policy_any,
        )
        .unwrap_err();
        assert!(matches!(err, AuditError::InvalidAudit(_)), "{err:?}");

        let p_unbound_timeout = write_case(
            "unbound-timeout.jsonl",
            r#"{"seq":1,"ts_unix":10,"kind":"decision","detail":"timeout","timeout":{"origin":"[REDACTED:unbound-ip]","origin_class":"connect","phase":"connect","timeout_secs":1,"backoff_level":1}}"#,
        );
        let err = reconstruct_prior_pacing_with_policy(
            &p_unbound_timeout,
            &["s19.invalid".into()],
            &policy_any,
        )
        .unwrap_err();
        assert!(matches!(err, AuditError::InvalidAudit(_)), "{err:?}");

        // 5. Effect pairing mismatch still propagates InvalidAudit via pending flush.
        let p_mismatch = dir.join("mismatch.jsonl");
        let mismatch_lines = [
            r#"{"seq":1,"ts_unix":10,"kind":"decision","detail":"pacing","pacing":{"origin":"http://[REDACTED:target]:18080","origin_class":"connect","actual_delay_ms":0,"enforced_delay_ms":0,"circadian_mult":"1","burst_pos":1,"backoff_level":0,"budget_used":1,"budget_max":9,"origin_used":1,"origin_max":9,"dry_run":false}}"#,
            r#"{"seq":2,"ts_unix":11,"kind":"effect","detail":"connect origin=http://other.s19.invalid:18080 status=200 dry_run=false truncated=false headers= body=ok"}"#,
        ];
        std::fs::write(&p_mismatch, mismatch_lines.join("\n") + "\n").unwrap();
        let err = reconstruct_prior_pacing_with_policy(
            &p_mismatch,
            &["unrelated.invalid".into()],
            &policy_any,
        )
        .unwrap_err();
        assert!(matches!(err, AuditError::InvalidAudit(_)), "{err:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
