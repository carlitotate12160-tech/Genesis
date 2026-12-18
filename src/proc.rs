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

    /// Probe entry point: when spawned as a child with `GENESIS_ENV_PROBE` set,
    /// write the named variable's value to the file at `GENESIS_ENV_PROBE_OUT`
    /// and exit 0, or exit 1 if the variable is absent. Runs as a no-op during
    /// normal test execution (probe vars not set).
    #[test]
    fn env_probe_entry() {
        let (Ok(target), Ok(out_path)) = (
            std::env::var("GENESIS_ENV_PROBE"),
            std::env::var("GENESIS_ENV_PROBE_OUT"),
        ) else {
            return;
        };
        match std::env::var(&target) {
            Ok(value) => {
                let _ = std::fs::write(&out_path, value);
                std::process::exit(0);
            }
            Err(_) => std::process::exit(1),
        }
    }

    /// Spawn a real child process (re-invoking this test binary) and report
    /// whether `target_var` is present in the child's actual environment.
    /// Returns `Some(value)` if present, `None` if absent.
    ///
    /// This is the load-bearing helper: `Command::get_envs()` only reports
    /// explicitly-set variables and excludes inherited ones, so it cannot
    /// detect a missing `env_clear()`. Only a real spawned child proves the
    /// environment boundary. The probe writes its result to a temp file to
    /// avoid interleaving with test-harness stdout.
    fn spawn_env_probe(target_var: &str, allowlist: &[&str]) -> Option<String> {
        const PROBE_VAR: &str = "GENESIS_ENV_PROBE";
        const PROBE_OUT: &str = "GENESIS_ENV_PROBE_OUT";
        let exe = std::env::current_exe().expect("current test executable");
        let out_path =
            std::env::temp_dir().join(format!("genesis-probe-{}-{target_var}", std::process::id()));
        let mut full_allowlist = allowlist.to_vec();
        full_allowlist.push(PROBE_VAR);
        full_allowlist.push(PROBE_OUT);
        // The probe child is a Windows process and needs SYSTEMROOT to start,
        // regardless of what the test is verifying. This is infrastructure,
        // not part of the allowlist under test.
        #[cfg(windows)]
        full_allowlist.push("SYSTEMROOT");
        let output = isolated_command(exe.to_str().expect("exe path as utf-8"), &full_allowlist)
            .env(PROBE_VAR, target_var)
            .env(PROBE_OUT, &out_path)
            .args(["--exact", "proc::tests::env_probe_entry", "--nocapture"])
            .output()
            .expect("spawn probe child");
        let result = if output.status.success() {
            std::fs::read_to_string(&out_path).ok()
        } else {
            None
        };
        let _ = std::fs::remove_file(&out_path);
        result
    }

    #[test]
    fn strips_a_present_variable_outside_the_allowlist() {
        // PATH is always present in the parent. With PATH not allowlisted,
        // the spawned child must not see it. This test fails if env_clear()
        // is removed from isolated_command (mutation proof).
        assert!(std::env::var_os("PATH").is_some());
        let result = spawn_env_probe("PATH", &["HOME"]);
        assert!(
            result.is_none(),
            "PATH leaked to child despite not being allowlisted: {result:?}"
        );
    }

    #[test]
    fn passes_the_parent_value_for_an_allowlisted_variable() {
        let parent_path = std::env::var("PATH").expect("test harness has PATH");
        let result = spawn_env_probe("PATH", &["PATH"]);
        assert_eq!(
            result.as_deref(),
            Some(parent_path.as_str()),
            "allowlisted PATH did not reach the child with the parent value"
        );
    }

    #[test]
    fn empty_allowlist_sets_no_variables() {
        // With an empty allowlist, even PATH must not reach the child.
        assert!(std::env::var_os("PATH").is_some());
        let result = spawn_env_probe("PATH", &[]);
        assert!(
            result.is_none(),
            "PATH leaked to child with empty allowlist: {result:?}"
        );
    }

    /// Four-path negative control: a sentinel variable that is present in the
    /// parent but absent from every production allowlist must not reach any
    /// child process. Covers all four production child paths:
    ///   1. SSH direct        (`exec::SSH_ALLOWLIST`)
    ///   2. SSH `SshLab` chain  (`exec::SSH_LAB_ALLOWLIST` — includes `ProxyCommand`)
    ///   3. Docker direct     (`exec::DOCKER_ALLOWLIST`)
    ///   4. Curl LLM client   (`llm::CURL_ALLOWLIST`)
    ///
    /// The sentinel is `COMPUTERNAME` on Windows and `USER` on Unix — both are
    /// always set by the OS and appear in no allowlist.
    #[test]
    fn negative_control_no_sentinel_leaks_on_any_production_path() {
        #[cfg(windows)]
        const SENTINEL: &str = "COMPUTERNAME";
        #[cfg(not(windows))]
        const SENTINEL: &str = "USER";

        assert!(
            std::env::var_os(SENTINEL).is_some(),
            "sentinel {SENTINEL} must be present in the parent for this control to be meaningful"
        );

        let paths: &[(&str, &[&str])] = &[
            ("ssh-direct", crate::exec::SSH_ALLOWLIST),
            ("ssh-lab", crate::exec::SSH_LAB_ALLOWLIST),
            ("docker-direct", crate::exec::DOCKER_ALLOWLIST),
            ("curl", crate::llm::CURL_ALLOWLIST),
        ];

        for (name, allowlist) in paths {
            assert!(
                !allowlist.contains(&SENTINEL),
                "sentinel {SENTINEL} must not be in the {name} allowlist for this control to be meaningful"
            );
            let result = spawn_env_probe(SENTINEL, allowlist);
            assert!(
                result.is_none(),
                "NEGATIVE CONTROL FAIL: sentinel {SENTINEL} leaked through {name} path: {result:?}"
            );
            eprintln!("NEGATIVE CONTROL OK: {name} — sentinel {SENTINEL} absent");
        }
    }
}
