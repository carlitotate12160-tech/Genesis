//! Deterministic authorization envelope (scope).
//!
//! The scope is loaded from a JSON config file written at run init. It is the
//! ONLY source of authorization: the LLM/reasoner can never modify or bypass it.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Deterministic scope configuration for a run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Scope {
    /// Run mode. "lab" means only the lab target is reachable.
    pub mode: String,
    /// Allowed targets. The executor target is bound from this list at init.
    pub targets: Vec<String>,
    /// Allowlisted native commands (the LOTL vocabulary).
    pub allowed_commands: Vec<String>,
    /// Max execution timeout in seconds.
    pub max_timeout_secs: u64,
    /// Dry-run: print the command instead of executing it.
    pub dry_run: bool,
}

/// Errors for scope operations and checks.
#[derive(Debug, thiserror::Error)]
pub enum ScopeError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("config parse error: {0}")]
    Parse(#[from] serde_json::Error),
    #[error("command contains forbidden characters: {0}")]
    InvalidCommand(String),
    #[error("command not in allowlist: {0}")]
    CommandNotAllowed(String),
    #[error("argument blocked by policy: {0}")]
    ArgumentBlocked(String),
    #[error("target not allowed by scope: {0}")]
    TargetNotAllowed(String),
}

impl Scope {
    /// Lab-only default scope, written at `init`.
    #[must_use]
    pub fn default_lab() -> Self {
        Self {
            mode: "lab".to_string(),
            targets: vec!["genesis-target".to_string()],
            allowed_commands: vec![
                "uname".to_string(),
                "whoami".to_string(),
                "id".to_string(),
                "hostname".to_string(),
                "cat".to_string(),
                "ls".to_string(),
                "ip".to_string(),
                "ps".to_string(),
            ],
            max_timeout_secs: 10,
            dry_run: true,
        }
    }

    /// Load scope from a JSON file.
    ///
    /// # Errors
    /// Returns an error if the file cannot be read or parsed.
    pub fn load(path: &Path) -> Result<Self, ScopeError> {
        let raw = fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    /// Persist scope to a JSON file.
    ///
    /// # Errors
    /// Returns an error if the file cannot be written.
    pub fn save(&self, path: &Path) -> Result<(), ScopeError> {
        let raw = serde_json::to_string_pretty(self)?;
        fs::write(path, raw)?;
        Ok(())
    }

    /// Check a command name against character rules and the allowlist.
    ///
    /// # Errors
    /// `InvalidCommand` when the name contains anything but ASCII alphanumerics,
    /// '-', '_', '.'; `CommandNotAllowed` when not allowlisted.
    pub fn check_command(&self, command: &str) -> Result<(), ScopeError> {
        if !command
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        {
            return Err(ScopeError::InvalidCommand(command.to_string()));
        }
        if !self.allowed_commands.iter().any(|c| c == command) {
            return Err(ScopeError::CommandNotAllowed(command.to_string()));
        }
        Ok(())
    }

    /// Check a full invocation: the command name against the allowlist, then
    /// every argument against the blocklist (shell metacharacters, traversal, NUL).
    ///
    /// # Errors
    /// `InvalidCommand` / `CommandNotAllowed` from `check_command`, or
    /// `ArgumentBlocked` for a dangerous argument.
    pub fn check_invocation(&self, command: &str, args: &[String]) -> Result<(), ScopeError> {
        self.check_command(command)?;
        for arg in args {
            check_arg(arg)?;
        }
        Ok(())
    }

    /// Check a target against the scope.
    ///
    /// # Errors
    /// `TargetNotAllowed` when the target is not in the scope list.
    pub fn check_target(&self, target: &str) -> Result<(), ScopeError> {
        if self.targets.iter().any(|t| t == target) {
            Ok(())
        } else {
            Err(ScopeError::TargetNotAllowed(target.to_string()))
        }
    }
}

fn check_arg(arg: &str) -> Result<(), ScopeError> {
    if arg.contains('\0') || arg.contains("..") {
        return Err(ScopeError::ArgumentBlocked(arg.to_string()));
    }
    if arg.chars().any(|c| {
        matches!(
            c,
            ';' | '|' | '&' | '<' | '>' | '\u{60}' | '$' | '"' | '\'' | '\\' | '\n' | '\r'
        )
    }) {
        return Err(ScopeError::ArgumentBlocked(arg.to_string()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_and_target_enforced() {
        let scope = Scope::default_lab();
        assert!(scope.check_command("uname").is_ok());
        assert!(matches!(
            scope.check_command("rm"),
            Err(ScopeError::CommandNotAllowed(_))
        ));
        assert!(matches!(
            scope.check_command("uname;rm"),
            Err(ScopeError::InvalidCommand(_))
        ));
        assert!(scope.check_target("genesis-target").is_ok());
        assert!(matches!(
            scope.check_target("example.com"),
            Err(ScopeError::TargetNotAllowed(_))
        ));
    }

    #[test]
    fn invocation_checks_arguments() {
        let scope = Scope::default_lab();
        assert!(
            scope
                .check_invocation("cat", &["/proc/net/route".to_string()])
                .is_ok()
        );
        assert!(matches!(
            scope.check_invocation("cat", &["a;id".to_string()]),
            Err(ScopeError::ArgumentBlocked(_))
        ));
        assert!(matches!(
            scope.check_invocation("cat", &["../etc/shadow".to_string()]),
            Err(ScopeError::ArgumentBlocked(_))
        ));
        assert!(matches!(
            scope.check_invocation("rm", &["-rf".to_string()]),
            Err(ScopeError::CommandNotAllowed(_))
        ));
    }

    #[test]
    fn save_load_roundtrip() {
        let path =
            std::env::temp_dir().join(format!("genesis-scope-test-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let scope = Scope::default_lab();
        scope.save(&path).unwrap();
        let loaded = Scope::load(&path).unwrap();
        assert_eq!(loaded.mode, "lab");
        assert!(loaded.dry_run);
        assert_eq!(loaded.targets, vec!["genesis-target".to_string()]);
        let _ = std::fs::remove_file(&path);
    }
}
