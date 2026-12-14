//! Genesis CLI.
//!
//! Commands:
//!   genesis init <run-dir>
//!   genesis observe <run-dir> <content>
//!   genesis exec <run-dir> <command> [args...]
//!   genesis show <run-dir>

use std::path::PathBuf;
use std::process::ExitCode;

use genesis::audit::{AuditKind, AuditLog};
use genesis::exec::Executor;
use genesis::registry::Registry;
use genesis::scope::Scope;
use genesis::state::{Provenance, State};

fn main() -> ExitCode {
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
    match cmd.as_str() {
        "init" => cmd_init(&mut args),
        "observe" => cmd_observe(&mut args),
        "exec" => cmd_exec(&mut args),
        "show" => cmd_show(&mut args),
        _ => {
            usage();
            Ok(ExitCode::FAILURE)
        }
    }
}

fn next_arg(args: &mut impl Iterator<Item = String>, what: &str) -> anyhow::Result<String> {
    args.next().ok_or_else(|| anyhow::anyhow!("missing {what}"))
}

fn run_dir(args: &mut impl Iterator<Item = String>) -> anyhow::Result<PathBuf> {
    Ok(PathBuf::from(next_arg(args, "run dir")?))
}

fn cmd_init(args: &mut impl Iterator<Item = String>) -> anyhow::Result<ExitCode> {
    let dir = PathBuf::from(args.next().unwrap_or_else(|| "run".to_string()));
    std::fs::create_dir_all(&dir)?;
    let scope = Scope::default_lab();
    scope.save(&dir.join("scope.json"))?;
    let mut audit = AuditLog::open(&dir.join("audit.jsonl"))?;
    let _state = State::open(&dir.join("state.jsonl"))?;
    audit.append(
        AuditKind::Decision,
        "run initialized (lab-only scope, dry-run on)",
    )?;
    println!("initialized lab run at {}", dir.display());
    Ok(ExitCode::SUCCESS)
}

fn cmd_observe(args: &mut impl Iterator<Item = String>) -> anyhow::Result<ExitCode> {
    let dir = run_dir(args)?;
    let content = next_arg(args, "content")?;
    let mut state = State::open(&dir.join("state.jsonl"))?;
    let mut audit = AuditLog::open(&dir.join("audit.jsonl"))?;
    let entry = state.add(Provenance::Observed, &content)?;
    audit.append(
        AuditKind::Action,
        &format!("observed {} as {content}", entry.id),
    )?;
    println!("{} [observed] {}", entry.id, entry.content);
    Ok(ExitCode::SUCCESS)
}

fn cmd_exec(args: &mut impl Iterator<Item = String>) -> anyhow::Result<ExitCode> {
    let dir = run_dir(args)?;
    let command = next_arg(args, "command")?;
    let rest: Vec<String> = args.collect();
    let scope = Scope::load(&dir.join("scope.json"))?;
    let registry = Registry::lab();
    if registry.resolve("lab_exec").is_none() {
        return Err(anyhow::anyhow!("tool lab_exec not registered"));
    }
    // Deterministic envelope: the invocation (command + args) must pass the allowlist.
    if let Err(e) = scope.check_invocation(&command, &rest) {
        let mut audit = AuditLog::open(&dir.join("audit.jsonl"))?;
        audit.append(
            AuditKind::Refusal,
            &format!("refused command {command}: {e}"),
        )?;
        return Err(anyhow::anyhow!("refused: {e}"));
    }
    // The target is bound from scope, never supplied by the caller.
    let target = scope
        .targets
        .first()
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("no target in scope"))?;
    scope.check_target(&target)?;
    let executor = Executor::new(&target, scope.max_timeout_secs);
    let outcome = executor.run(&command, &rest, scope.dry_run)?;
    let mut state = State::open(&dir.join("state.jsonl"))?;
    let mut audit = AuditLog::open(&dir.join("audit.jsonl"))?;
    let summary = format!(
        "exec '{}' exit={} dry_run={} out={}",
        outcome.command,
        outcome.exit_code,
        outcome.dry_run,
        outcome.stdout.trim()
    );
    state.add(Provenance::Observed, &summary)?;
    audit.append(AuditKind::Action, &format!("exec {}", outcome.command))?;
    audit.append(
        AuditKind::Effect,
        &format!(
            "exit={} timed_out={} stdout={}",
            outcome.exit_code,
            outcome.timed_out,
            outcome.stdout.trim()
        ),
    )?;
    println!("{summary} (dry_run={})", outcome.dry_run);
    Ok(ExitCode::SUCCESS)
}

fn cmd_show(args: &mut impl Iterator<Item = String>) -> anyhow::Result<ExitCode> {
    let dir = run_dir(args)?;
    let state = State::open(&dir.join("state.jsonl"))?;
    for e in state.entries() {
        println!("{} [{:?}] {}", e.id, e.provenance, e.content);
    }
    Ok(ExitCode::SUCCESS)
}

fn usage() {
    eprintln!("usage: genesis <init|observe|exec|show> <run-dir> [args...]");
}
