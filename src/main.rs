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
    ConnectError, ConnectPacing, ConnectRunner, RunAuditSink, ScopeConnector, strip_url_query,
};
use genesis::effect::{capped_connect_effect, capped_exec_effect};
use genesis::exec::Executor;
use genesis::llm::{FinishReport, LlmConfig, OpenAiCompatClient};
use genesis::pacing::{Pacer, PriorPacingCounts, parse_pacing_audit_line};
use genesis::reasoner::{RunContext, RunMeta, RunOutcome, run_loop};
use genesis::redact::{RedactingLlm, redact_secrets};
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
    let mut audit = AuditLog::open(&dir.join("audit.jsonl"))?;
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
    let mut audit = AuditLog::open(&dir.join("audit.jsonl"))?;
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
        let mut audit = AuditLog::open(&dir.join("audit.jsonl"))?;
        audit.append(
            AuditKind::Refusal,
            &format!("refused command {program}: {e}"),
        )?;
        return Err(anyhow::anyhow!("refused: {e}"));
    }

    if let Err(e) = scope.check_window(genesis::scope::now_unix()) {
        let mut audit = AuditLog::open(&dir.join("audit.jsonl"))?;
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
            let mut audit = AuditLog::open(&dir.join("audit.jsonl"))?;
            audit.append(
                AuditKind::Refusal,
                &format!("refused command {program}: {e}"),
            )?;
            return Err(anyhow::anyhow!("refused: {e}"));
        }
    };

    let mut state = State::open(&dir.join("state.jsonl"))?;
    let mut audit = AuditLog::open(&dir.join("audit.jsonl"))?;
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
    let mut audit = AuditLog::open(&opts.dir.join("audit.jsonl"))?;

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
    let mut audit = AuditLog::open(&dir.join("audit.jsonl"))?;
    let mut state = State::open(&dir.join("state.jsonl"))?;
    if let Err(e) = scope.check_window(genesis::scope::now_unix()) {
        audit.append(AuditKind::Refusal, &format!("refused connect_bounded: {e}"))?;
        return Err(anyhow::anyhow!("refused: {e}"));
    }
    let mut pacer = match &scope.pacing {
        Some(cfg) => Some(Pacer::from_counts(
            cfg,
            reconstruct_prior_pacing(audit.path())?,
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
        Ok(outcome) => {
            // Invariant 6: redact the raw headers/body BEFORE embedding them
            // under the `headers=`/`body=` prefixes; the final pass stays as
            // defense in depth.
            let headers_r = redact_secrets(&outcome.headers).text;
            let body_r = redact_secrets(&outcome.body).text;
            // ADR-011 anti-laundering: the scored Effect must not carry the
            // caller-supplied URL (only the allowlist-constrained origin and the
            // observed response); the query-stripped final hop URL stays in Action
            // below (P1-4). ADR-012: one structured line, newline-compacted and
            // capped at scope.max_output_bytes, carrying the evidence id of the
            // state entry added before the audit append.
            let safe_final_url = strip_url_query(&outcome.final_url);
            let effect =
                capped_connect_effect(&outcome, &headers_r, &body_r, scope.max_output_bytes);
            let effect = redact_secrets(&effect).text;
            audit.append(
                AuditKind::Action,
                &format!("connect_bounded {safe_final_url}"),
            )?;
            let entry = state.add(Provenance::Observed, &effect)?;
            audit.append_effect(&effect, Some(&entry.id))?;
            println!("{effect}");
            Ok(ExitCode::SUCCESS)
        }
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
/// budget and backoff state (ADR-014).
///
/// Fails closed (propagates `AuditError`) if `audit.jsonl` is corrupt or
/// unreadable, rather than resetting the budget to zero (P1-2 adversarial fix).
fn reconstruct_prior_pacing(audit_path: &Path) -> Result<PriorPacingCounts, AuditError> {
    let events = read_audit_all(audit_path)?;
    let start = events
        .iter()
        .rposition(|ev| {
            ev.kind == AuditKind::Decision
                && (ev.run.is_some() || ev.detail.starts_with("run started"))
        })
        .unwrap_or(0);
    let mut prior = PriorPacingCounts::default();
    for ev in &events[start..] {
        if ev.kind == AuditKind::Decision
            && let Some((origin, false)) = parse_pacing_audit_line(&ev.detail)
        {
            prior.total = prior.total.saturating_add(1);
            let count = prior.per_origin.entry(origin).or_insert(0);
            *count = count.saturating_add(1);
        } else if ev.kind == AuditKind::Effect
            && let Some(status) = parse_connect_effect_status(&ev.detail)
        {
            if status == 429 || (500..600).contains(&status) {
                prior.consecutive_backoffs = prior.consecutive_backoffs.saturating_add(1);
            } else if status > 0 {
                prior.consecutive_backoffs = 0;
            }
        }
    }
    Ok(prior)
}

fn parse_connect_effect_status(detail: &str) -> Option<u16> {
    if !detail.starts_with("connect ") {
        return None;
    }
    detail
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("status="))
        .and_then(|s| s.parse::<u16>().ok())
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
