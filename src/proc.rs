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

    #[test]
    fn strips_a_present_variable_outside_the_allowlist() {
        // Use the inherited PATH as a sentinel without mutating it.
        assert!(std::env::var_os("PATH").is_some());
        let command = isolated_command("unused", &["HOME"]);
        assert!(command.get_envs().all(|(name, _)| name != "PATH"));
    }

    #[test]
    fn passes_the_parent_value_for_an_allowlisted_variable() {
        let parent_path = std::env::var_os("PATH").expect("test harness has PATH");
        let command = isolated_command("unused", &["PATH"]);
        assert!(
            command
                .get_envs()
                .eq([("PATH".as_ref(), Some(parent_path.as_os_str()))])
        );
    }

    #[test]
    fn empty_allowlist_sets_no_variables() {
        let command = isolated_command("unused", &[]);
        assert!(command.get_envs().next().is_none());
    }
}
