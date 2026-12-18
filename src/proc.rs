//! Child process construction with an explicit environment boundary.

use std::process::Command;

pub(crate) fn isolated_command(program: &str, pass_through: &[&str]) -> Command {
    let mut command = Command::new(program);
    command.env_clear();
    for name in pass_through {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// Monotonic counter so each probe invocation gets a unique temp directory,
    /// even when multiple tests run in parallel probing the same variable.
    static PROBE_COUNTER: AtomicU32 = AtomicU32::new(0);

    /// Presence of a variable in the spawned child's environment. The probe
    /// protocol reports presence or absence only, never an environment value,
    /// so no value can leak into markers, logs, or test output.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Presence {
        Present,
        Absent,
    }

    impl Presence {
        fn marker(self) -> &'static str {
            match self {
                Presence::Present => "PRESENT",
                Presence::Absent => "ABSENT",
            }
        }
    }

    /// Probe entry point: when spawned as a child with `GENESIS_ENV_PROBE` set,
    /// write exactly `PRESENT` or `ABSENT` (never a value) to the marker file at
    /// `GENESIS_ENV_PROBE_OUT` and exit 0 in both cases. The marker is created
    /// with `create_new(true)`, so a stale file can never satisfy a probe; any
    /// marker creation or write failure exits 1. Runs as a no-op during normal
    /// test execution (probe vars not set).
    #[test]
    fn env_probe_entry() {
        let (Ok(target), Ok(out_path)) = (
            std::env::var("GENESIS_ENV_PROBE"),
            std::env::var("GENESIS_ENV_PROBE_OUT"),
        ) else {
            return;
        };
        let marker = if std::env::var_os(&target).is_some() {
            Presence::Present.marker()
        } else {
            Presence::Absent.marker()
        };
        let written = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&out_path)
            .and_then(|mut file| file.write_all(marker.as_bytes()));
        if written.is_ok() {
            std::process::exit(0);
        }
        std::process::exit(1);
    }

    /// Create a unique temporary directory for one probe invocation, retrying
    /// on `AlreadyExists`. A stale directory is never reused.
    fn create_probe_dir() -> Result<PathBuf, String> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..128 {
            let counter = PROBE_COUNTER.fetch_add(1, Ordering::SeqCst);
            let dir = base.join(format!("genesis-probe-{pid}-{counter}"));
            match std::fs::create_dir(&dir) {
                Ok(()) => return Ok(dir),
                Err(e) => {
                    if e.kind() != std::io::ErrorKind::AlreadyExists {
                        return Err(format!("probe directory creation failed: {e}"));
                    }
                    // AlreadyExists: retry with a fresh unique name.
                }
            }
        }
        Err("probe directory creation exhausted retries".to_string())
    }

    /// Spawn a real child process (re-invoking this test binary) and verify
    /// that `target_var` matches `expected` in the child's actual environment.
    ///
    /// The child writes exactly `PRESENT` or `ABSENT` to a marker file inside a
    /// fresh unique directory and exits 0 in both cases. This parent requires
    /// BOTH a successful exit status AND the exact expected marker: exit 1
    /// without a valid marker is always `Err`, never absence. Every spawn,
    /// directory creation, marker creation, write, read, status, and cleanup
    /// anomaly returns `Err`, and callers MUST treat `Err` as a test failure —
    /// a probe crash is NOT evidence that the variable is absent.
    ///
    /// This is the load-bearing helper: `Command::get_envs()` only reports
    /// explicitly-set variables and excludes inherited ones, so it cannot
    /// detect a missing `env_clear()`. Only a real spawned child proves the
    /// environment boundary. The protocol returns presence or absence only,
    /// never an environment value. The only test-harness carve-outs are
    /// `GENESIS_ENV_PROBE`, `GENESIS_ENV_PROBE_OUT`, and, on Windows only when
    /// required for process launch, `SYSTEMROOT` — infrastructure, never an
    /// addition to a production allowlist.
    fn spawn_env_probe(
        target_var: &str,
        allowlist: &[&str],
        expected: Presence,
    ) -> Result<Presence, String> {
        const PROBE_VAR: &str = "GENESIS_ENV_PROBE";
        const PROBE_OUT: &str = "GENESIS_ENV_PROBE_OUT";
        let exe_path = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
        let exe = exe_path
            .to_str()
            .ok_or_else(|| "exe path is not valid UTF-8".to_string())?;
        let dir = create_probe_dir()?;
        let marker_path = dir.join("marker");

        let mut full_allowlist = allowlist.to_vec();
        full_allowlist.push(PROBE_VAR);
        full_allowlist.push(PROBE_OUT);
        // The probe child is a Windows process and needs SYSTEMROOT to start,
        // regardless of what the test is verifying. Test-harness infrastructure
        // only, never part of a production allowlist.
        #[cfg(windows)]
        full_allowlist.push("SYSTEMROOT");

        let run_result = isolated_command(exe, &full_allowlist)
            .env(PROBE_VAR, target_var)
            .env(PROBE_OUT, &marker_path)
            .args(["--exact", "proc::tests::env_probe_entry", "--nocapture"])
            .output()
            .map_err(|e| format!("probe child failed to spawn: {e}"))
            .and_then(|output| {
                if !output.status.success() {
                    // Exit 1 (or any non-success status) without a valid marker
                    // is always Err, never absence.
                    return Err(match output.status.code() {
                        Some(code) => format!("probe child exited with code {code}"),
                        None => "probe child killed by signal".to_string(),
                    });
                }
                let marker = std::fs::read_to_string(&marker_path)
                    .map_err(|e| format!("probe marker unreadable after successful exit: {e}"))?;
                let observed = match marker.as_str() {
                    "PRESENT" => Presence::Present,
                    "ABSENT" => Presence::Absent,
                    // Never echo marker content into errors or logs.
                    _ => return Err("probe marker has invalid content".to_string()),
                };
                if observed != expected {
                    return Err(format!(
                        "probe observed {observed:?} but the test expected {expected:?}"
                    ));
                }
                Ok(observed)
            });

        // Cleanup anomalies are Err as well: a probe that cannot clean up after
        // itself fails the test instead of leaving stale state behind. A missing
        // marker file (the probe already failed) is not a cleanup anomaly.
        let cleanup_result = std::fs::remove_file(&marker_path)
            .or_else(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    Ok(())
                } else {
                    Err(e)
                }
            })
            .map_err(|e| format!("probe marker cleanup failed: {e}"))
            .and_then(|()| {
                std::fs::remove_dir(&dir)
                    .map_err(|e| format!("probe directory cleanup failed: {e}"))
            });

        match run_result {
            Err(e) => Err(e),
            Ok(presence) => cleanup_result.map(|()| presence),
        }
    }

    #[test]
    fn child_strips_path_outside_allowlist() {
        // PATH is always present in the parent. With PATH not allowlisted, the
        // spawned child must not see it. This test fails if env_clear() is
        // removed from isolated_command (mutation proof). A missing PATH
        // fixture fails the test; it never skips.
        assert!(
            std::env::var_os("PATH").is_some(),
            "PATH fixture missing in test parent"
        );
        spawn_env_probe("PATH", &["HOME"], Presence::Absent)
            .unwrap_or_else(|e| panic!("probe infrastructure error: {e}"));
    }

    #[test]
    fn child_empty_allowlist_strips_path() {
        // With an empty allowlist, even PATH must not reach the child. Fails if
        // env_clear() is removed (mutation proof). Never skips.
        assert!(
            std::env::var_os("PATH").is_some(),
            "PATH fixture missing in test parent"
        );
        spawn_env_probe("PATH", &[], Presence::Absent)
            .unwrap_or_else(|e| panic!("probe infrastructure error: {e}"));
    }

    #[test]
    fn child_passes_allowlisted_path() {
        // Real spawned-child evidence that an allowlisted variable reaches the
        // child. Fails if the allowlisted pass-through is disabled (mutation
        // proof). Presence only, never the value. Never skips.
        assert!(
            std::env::var_os("PATH").is_some(),
            "PATH fixture missing in test parent"
        );
        spawn_env_probe("PATH", &["PATH"], Presence::Present)
            .unwrap_or_else(|e| panic!("probe infrastructure error: {e}"));
    }

    #[test]
    fn passes_the_parent_value_for_an_allowlisted_variable() {
        // Command::get_envs() reports only explicitly set variables and excludes
        // inherited ones; it is NOT clearing or inheritance evidence. Real
        // spawned-child evidence lives in child_passes_allowlisted_path and the
        // two strip tests. Here get_envs() only verifies that the allowlisted
        // pass-through explicitly sets the parent's exact value. A missing PATH
        // fixture fails the test; it never skips.
        let parent_path = std::env::var("PATH").expect("PATH fixture missing in test parent");
        let command = isolated_command("genesis-probe-noop", &["PATH"]);
        let explicitly_set = command.get_envs().any(|(name, value)| {
            name == std::ffi::OsStr::new("PATH")
                && value == Some(std::ffi::OsStr::new(parent_path.as_str()))
        });
        assert!(
            explicitly_set,
            "allowlisted PATH was not explicitly set to the parent value"
        );
    }
}
