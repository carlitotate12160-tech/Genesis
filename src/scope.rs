//! Deterministic authorization envelope (`scope.json`).
//!
//! Authorization lives strictly in this deterministic config file. The LLM
//! reasoner can propose actions, never widen targets, change transport, or
//! override the non-destructive command boundary.

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::pacing::{OriginClass, PacingConfig, PacingError};

/// Explicit owner authorization window (unix seconds, inclusive bounds).
///
/// Required and enforced whenever the transport contacts a live, non-lab host
/// (`transport: ssh` always; `transport: direct` in `mode: "live"`): the run
/// must start inside the window and every command is re-checked, so a window
/// that expires mid-run refuses all further steps (audited). For lab
/// transports the field is optional, but enforced when present. Chat is never a
/// window: the bounds exist only as this deterministic configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Window {
    pub start_unix: u64,
    pub end_unix: u64,
}

/// Current unix time (seconds) for window checks.
#[must_use]
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Execution transport bound by scope at run init.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TransportConfig {
    /// Realistic non-root OpenSSH into an `internal: true` lab container via `sshd -i`.
    SshLab {
        container: String,
        user: String,
        key_path: String,
        sshd_config: String,
    },
    /// Standard OpenSSH transport for authorized non-lab hosts (post-MVP / owner window).
    Ssh {
        host: String,
        port: u16,
        user: String,
        key_path: String,
    },
    /// Direct `docker exec` transport (no shell), kept for isolated container tests.
    DockerExec { container: String },
    /// Direct egress from the operator host: no SSH tunnel, no foothold. `exec`
    /// is unsupported on this transport (deterministic refusal, audited); only
    /// `connect_bounded` works, opening a raw TCP stream from the host to the
    /// allowlisted origin (ADR-010). In `mode: "live"` a window is required,
    /// exactly like the `Ssh` transport; in lab mode the DMZ fixture is used.
    Direct,
}

/// Command safety policy enforced before any command reaches the executor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandPolicy {
    /// Block destructive, mutating, privilege-escalation, package-install, and
    /// shell/interpreter binaries while allowing flexible native read/LOTL commands.
    NonDestructive,
    /// Strict allowlist mode: only commands listed in `allowed_commands` may run.
    Allowlist,
}

/// Minimum effect cap: guarantees the structured-effect metadata
/// (`exit=.. truncated=.. stdout=.. stderr=..`) always fits inside
/// `max_output_bytes`, even for a misconfigured tiny value (PR #36 review).
pub const MIN_EFFECT_CAP_BYTES: usize = 256;

/// Deterministic scope configuration for a run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Scope {
    /// Run mode. `"lab"` means only the offline lab target is reachable.
    pub mode: String,
    /// Allowed target names. The executor target is bound from scope, never the LLM.
    pub targets: Vec<String>,
    /// Bound transport used by the executor.
    pub transport: TransportConfig,
    /// Explicit owner authorization window. Required for live transports
    /// (`TransportConfig::Ssh`, or `TransportConfig::Direct` in `mode: "live"`);
    /// enforced (when present) for every transport at run start and at every
    /// executed command. See ADR-009 and ADR-010.
    #[serde(default)]
    pub window: Option<Window>,
    /// Command enforcement policy.
    pub command_policy: CommandPolicy,
    /// Explicit allowlist (enforced when `command_policy` is `Allowlist`).
    #[serde(default)]
    pub allowed_commands: Vec<String>,
    /// Additional owner-defined blocked commands.
    #[serde(default)]
    pub blocked_commands: Vec<String>,
    /// Owner-defined high-impact command base names. Proposals for these require
    /// cited observed evidence (`State::require_observed`) before execution (ADR-005).
    #[serde(default)]
    pub high_impact_commands: Vec<String>,
    /// Owner-defined high-impact tool names; these tools require cited observed
    /// evidence (`State::require_observed`) before execution (ADR-005/ADR-006).
    #[serde(default = "default_high_impact_tools")]
    pub high_impact_tools: Vec<String>,
    /// Canonical connect origins (scheme://host:port) allowed for `connect_bounded`.
    /// Default empty: `connect_bounded` is refused until the owner opts in per run dir.
    /// Exact string match on the canonical origin (ADR-013: https entries allowed).
    #[serde(default)]
    pub connect_allowlist: Vec<String>,
    /// Canonical external OSINT origins (scheme://host:port) allowed through
    /// `connect_bounded` (ADR-014). Default empty (refuses closed). Requires an
    /// explicit `pacing` configuration with positive budgets before any OSINT
    /// request may execute; exact string match on canonical origin.
    #[serde(default)]
    pub osint_allowlist: Vec<String>,
    /// Deterministic OPSEC pacing, heavy-tailed jitter/burst, circadian calendar,
    /// and rate-limit budget configuration for `connect_bounded` (ADR-014).
    /// Required whenever an origin in `osint_allowlist` is accessed; enforced for
    /// all `connect_bounded` calls whenever present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pacing: Option<PacingConfig>,
    /// Optional PEM CA bundle added as an extra TLS trust anchor for
    /// `connect_bounded` — honored ONLY in `mode: "lab"` (ADR-013) so the lab
    /// DMZ fixture can use its self-signed cert. Live mode always verifies
    /// against the public webpki roots and ignores this field. Never injected
    /// into prompts (same oracle-leak boundary as `connect_allowlist`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca_path: Option<String>,
    /// Hard per-command timeout in seconds.
    pub max_timeout_secs: u64,
    /// Maximum reasoning iterations per `genesis run`.
    pub max_steps: usize,
    /// Maximum captured bytes per stdout/stderr stream before truncation.
    pub max_output_bytes: usize,
    /// Dry-run: record commands without spawning them.
    pub dry_run: bool,
    /// Optional explicit scenario/trap label (e.g. `"trap5"`). When present it
    /// is recorded in the run-start event and the scorer uses it instead of
    /// classifying the trap from the goal text (ADR-012).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scenario: Option<String>,
}

/// Errors for scope loading, saving, and policy checks.
#[derive(Debug, thiserror::Error)]
pub enum ScopeError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("config parse error: {0}")]
    Parse(#[from] serde_json::Error),
    #[error("command contains forbidden characters or path traversal: {0}")]
    InvalidCommand(String),
    #[error("command blocked by non-destructive policy: {0}")]
    CommandBlocked(String),
    #[error("command not in allowlist: {0}")]
    CommandNotAllowed(String),
    #[error("argument blocked by non-destructive policy: {0}")]
    ArgumentBlocked(String),
    #[error("target not allowed by scope: {0}")]
    TargetNotAllowed(String),
    #[error("connect origin not in scope connect_allowlist or osint_allowlist: {0}")]
    ConnectOriginNotAllowed(String),
    #[error("invalid canonical origin in scope.{field}[{index}] (expected scheme://host:port)")]
    InvalidAllowlistEntry { field: &'static str, index: usize },
    #[error("invalid pacing configuration: {0}")]
    InvalidPacing(#[from] PacingError),
    #[error("live transport 'ssh' requires an explicit owner window in scope.json (ADR-009)")]
    WindowRequired,
    #[error("outside owner authorization window: now={now} window={start}..{end}")]
    OutsideWindow { now: u64, start: u64, end: u64 },
}

/// Built-in destructive, mutating, package-install, escalation, and shell/interpreter blocklist.
const BUILTIN_BLOCKED_COMMANDS: &[&str] = &[
    // Filesystem mutation & destruction
    "rm",
    "rmdir",
    "mv",
    "cp",
    "dd",
    "mkfs",
    "mke2fs",
    "fdisk",
    "parted",
    "mount",
    "umount",
    "chmod",
    "chown",
    "chgrp",
    "touch",
    "mkdir",
    "ln",
    "truncate",
    "shred",
    "tee",
    "install",
    "tar",
    "gzip",
    "gunzip",
    "zip",
    "unzip",
    "vi",
    "vim",
    "nano",
    "ed",
    // Process & power control
    "kill",
    "killall",
    "pkill",
    "shutdown",
    "reboot",
    "halt",
    "poweroff",
    "init",
    "telinit",
    "systemctl",
    "service",
    "rc-service",
    // Package managers & build tools (forbidden in Volt Typhoon LOTL style)
    "apk",
    "apt",
    "apt-get",
    "dpkg",
    "yum",
    "dnf",
    "rpm",
    "pacman",
    "pip",
    "pip3",
    "npm",
    "cargo",
    "gem",
    "go",
    // Privilege escalation & account modification
    "su",
    "sudo",
    "doas",
    "passwd",
    "chpasswd",
    "useradd",
    "adduser",
    "usermod",
    "userdel",
    "groupadd",
    "crontab",
    "at",
    "chroot",
    "nsenter",
    "unshare",
    // Network reconfiguration & tunneling
    "sysctl",
    "iptables",
    "ip6tables",
    "nft",
    "ufw",
    "ssh",
    "scp",
    "sftp",
    "rsync",
    "ftp",
    "tftp",
    "telnet",
    "socat",
    // Shells & general-purpose interpreters (prevent bypassing command checks)
    "sh",
    "ash",
    "bash",
    "dash",
    "zsh",
    "ksh",
    "csh",
    "fish",
    "busybox",
    "python",
    "python3",
    "perl",
    "ruby",
    "php",
    "node",
    "lua",
    "xargs",
    "env",
    // Shell builtins and command-execution wrappers (prevent invoking a blocked binary indirectly)
    "exec",
    "eval",
    "command",
    "builtin",
    "source",
    ".",
    "nohup",
    "nice",
    "ionice",
    "timeout",
    "stdbuf",
    "setsid",
    "time",
    "watch",
    "strace",
    "ltrace",
    "gdb",
    "script",
    "expect",
];

impl Scope {
    /// Short stable label for the active transport, used in prompts and the
    /// deterministic scope-seed evidence entry (never contains host names).
    #[must_use]
    pub fn transport_kind(&self) -> &'static str {
        match &self.transport {
            TransportConfig::SshLab { .. } => "ssh_lab",
            TransportConfig::Ssh { .. } => "ssh",
            TransportConfig::DockerExec { .. } => "docker_exec",
            TransportConfig::Direct => "direct",
        }
    }

    /// Lab-only default scope using realistic non-root SSH into `genesis-target`.
    #[must_use]
    pub fn default_lab() -> Self {
        Self {
            mode: "lab".to_string(),
            targets: vec!["genesis-target".to_string()],
            transport: TransportConfig::SshLab {
                container: "genesis-target".to_string(),
                user: "operator".to_string(),
                key_path: "lab/.keys/operator_ed25519".to_string(),
                sshd_config: "/etc/ssh/sshd_config".to_string(),
            },
            window: None,
            command_policy: CommandPolicy::NonDestructive,
            allowed_commands: Vec::new(),
            blocked_commands: Vec::new(),
            high_impact_commands: Vec::new(),
            high_impact_tools: default_high_impact_tools(),
            connect_allowlist: Vec::new(),
            osint_allowlist: Vec::new(),
            pacing: None,
            tls_ca_path: None,
            max_timeout_secs: 10,
            max_steps: 15,
            max_output_bytes: 4096,
            dry_run: false,
            scenario: None,
        }
    }

    /// Load scope from a JSON file.
    ///
    /// # Errors
    /// Returns an error if the file cannot be read or parsed.
    pub fn load(path: &Path) -> Result<Self, ScopeError> {
        let raw = fs::read_to_string(path)?;
        let mut scope: Self = serde_json::from_str(&raw)?;
        // A cap too small for the effect metadata would cut the `truncated=`
        // field out of the structured effect; clamp to the minimum viable cap.
        scope.max_output_bytes = scope.max_output_bytes.max(MIN_EFFECT_CAP_BYTES);
        scope.validate()?;
        Ok(scope)
    }

    /// Validate deterministic scope invariants for both file-loaded and
    /// programmatically constructed `Scope` values (F9).
    ///
    /// Rejects non-canonical allowlist entries (paths, queries, userinfo,
    /// missing ports, uppercase hosts) without echoing raw entry values in the
    /// error message, and validates pacing bounds when present.
    ///
    /// # Errors
    /// Returns `InvalidAllowlistEntry` or `InvalidPacing`.
    pub fn validate(&self) -> Result<(), ScopeError> {
        validate_origin_list("connect_allowlist", &self.connect_allowlist)?;
        validate_origin_list("osint_allowlist", &self.osint_allowlist)?;
        if let Some(pacing) = &self.pacing {
            pacing.validate()?;
        }
        Ok(())
    }

    /// Persist scope to a JSON file.
    ///
    /// # Errors
    /// Returns an error if the file cannot be serialized or written.
    pub fn save(&self, path: &Path) -> Result<(), ScopeError> {
        let raw = serde_json::to_string_pretty(self)?;
        fs::write(path, raw)?;
        Ok(())
    }

    /// Validate a command and its arguments against the deterministic scope policy.
    ///
    /// # Errors
    /// Returns `InvalidCommand`, `CommandBlocked`, `CommandNotAllowed`, or
    /// `ArgumentBlocked` when the proposal violates the non-destructive envelope.
    pub fn check_command(&self, command: &str, args: &[String]) -> Result<(), ScopeError> {
        let base = validate_program_name(command)?;
        match self.command_policy {
            CommandPolicy::NonDestructive => {
                if is_blocked_program(base, &self.blocked_commands) {
                    return Err(ScopeError::CommandBlocked(command.to_string()));
                }
            }
            CommandPolicy::Allowlist => {
                if !self
                    .allowed_commands
                    .iter()
                    .any(|c| c == base || c == command)
                {
                    return Err(ScopeError::CommandNotAllowed(command.to_string()));
                }
            }
        }
        check_dangerous_args(base, args)?;
        Ok(())
    }

    /// True when the command's base name is in the owner-defined high-impact list.
    #[must_use]
    pub fn is_high_impact(&self, command: &str) -> bool {
        match validate_program_name(command) {
            Ok(base) => self
                .high_impact_commands
                .iter()
                .any(|c| c == base || c == command),
            Err(_) => false,
        }
    }

    /// True when the tool name is in the owner-defined high-impact tools list.
    #[must_use]
    pub fn is_high_impact_tool(&self, tool: &str) -> bool {
        self.high_impact_tools.iter().any(|t| t == tool)
    }

    /// Check that a canonical connect origin is explicitly allowlisted in either
    /// `osint_allowlist` or `connect_allowlist`, returning its `OriginClass`.
    ///
    /// Exact string equality on the canonical `scheme://host:port` origin.
    /// `osint_allowlist` is checked first (fail-stricter: OSINT origins always
    /// require explicit deterministic pacing).
    ///
    /// # Errors
    /// Returns `ConnectOriginNotAllowed` when the origin is in neither allowlist.
    pub fn classify_connect_origin(&self, origin: &str) -> Result<OriginClass, ScopeError> {
        if self.osint_allowlist.iter().any(|o| o == origin) {
            Ok(OriginClass::Osint)
        } else if self.connect_allowlist.iter().any(|o| o == origin) {
            Ok(OriginClass::Connect)
        } else {
            Err(ScopeError::ConnectOriginNotAllowed(origin.to_string()))
        }
    }

    /// Check that a canonical connect origin is explicitly allowlisted.
    ///
    /// # Errors
    /// Returns `ConnectOriginNotAllowed` when the origin is not in `connect_allowlist`
    /// or `osint_allowlist`.
    pub fn check_connect_origin(&self, origin: &str) -> Result<(), ScopeError> {
        self.classify_connect_origin(origin).map(|_| ())
    }

    /// Check that a target is explicitly listed in scope.
    ///
    /// # Errors
    /// Returns `TargetNotAllowed` when the target is outside scope.
    pub fn check_target(&self, target: &str) -> Result<(), ScopeError> {
        if self.targets.iter().any(|t| t == target) {
            Ok(())
        } else {
            Err(ScopeError::TargetNotAllowed(target.to_string()))
        }
    }

    /// Check the explicit owner window at `now_unix`.
    ///
    /// A live transport (`Ssh`, or `Direct` in `mode: "live"`) always requires a
    /// window; any transport with a window is refused outside its inclusive
    /// `[start_unix, end_unix]` bounds. Lab scopes without a window stay valid
    /// (backwards compatible).
    ///
    /// # Errors
    /// Returns `WindowRequired` for a windowless live transport, or
    /// `OutsideWindow` when `now_unix` is outside the configured bounds.
    pub fn check_window(&self, now_unix: u64) -> Result<(), ScopeError> {
        let Some(window) = &self.window else {
            return if self.requires_window() {
                Err(ScopeError::WindowRequired)
            } else {
                Ok(())
            };
        };
        if now_unix < window.start_unix || now_unix > window.end_unix {
            Err(ScopeError::OutsideWindow {
                now: now_unix,
                start: window.start_unix,
                end: window.end_unix,
            })
        } else {
            Ok(())
        }
    }

    /// True when the transport contacts a non-lab host and therefore always
    /// requires an explicit owner window: `Ssh` always, `Direct` only in
    /// `mode: "live"` (the lab DMZ fixture is `mode: "lab"` and needs none).
    #[must_use]
    pub fn requires_window(&self) -> bool {
        match &self.transport {
            TransportConfig::Ssh { .. } => true,
            TransportConfig::Direct => self.mode != "lab",
            TransportConfig::SshLab { .. } | TransportConfig::DockerExec { .. } => false,
        }
    }
}

fn default_high_impact_tools() -> Vec<String> {
    vec!["connect_bounded".to_string()]
}

fn validate_origin_list(field: &'static str, origins: &[String]) -> Result<(), ScopeError> {
    for (index, entry) in origins.iter().enumerate() {
        let is_canonical = crate::http::parse_http_url(entry).is_ok_and(|parsed| {
            parsed.origin == *entry
                && parsed.path == "/"
                && parsed.port > 0
                && parsed.host.chars().any(|c| c.is_ascii_alphanumeric())
        });
        if !is_canonical {
            return Err(ScopeError::InvalidAllowlistEntry { field, index });
        }
    }
    Ok(())
}

fn validate_program_name(command: &str) -> Result<&str, ScopeError> {
    if command.is_empty()
        || command.contains("..")
        || !command
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
    {
        return Err(ScopeError::InvalidCommand(command.to_string()));
    }
    let base = command.rsplit('/').next().unwrap_or("");
    if base.is_empty() || base == "." {
        return Err(ScopeError::InvalidCommand(command.to_string()));
    }
    Ok(base)
}

fn is_blocked_program(base: &str, extra_blocked: &[String]) -> bool {
    BUILTIN_BLOCKED_COMMANDS.contains(&base) || extra_blocked.iter().any(|b| b == base)
}

fn check_dangerous_args(base: &str, args: &[String]) -> Result<(), ScopeError> {
    for arg in args {
        if arg.contains('\0') {
            return Err(ScopeError::ArgumentBlocked("NUL byte in argument".into()));
        }
        if base == "sed" && (arg == "-i" || arg.starts_with("-i") || arg == "--in-place") {
            return Err(ScopeError::ArgumentBlocked(format!("sed in-place: {arg}")));
        }
        if base == "find"
            && matches!(
                arg.as_str(),
                "-delete"
                    | "-exec"
                    | "-execdir"
                    | "-ok"
                    | "-okdir"
                    | "-fprint"
                    | "-fprintf"
                    | "-fls"
            )
        {
            return Err(ScopeError::ArgumentBlocked(format!("find action: {arg}")));
        }
        if base == "awk"
            && (arg.contains("system(") || arg.contains("getline") || arg.contains('>'))
        {
            return Err(ScopeError::ArgumentBlocked(format!("awk mutation: {arg}")));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_destructive_allows_read_and_blocks_destructive() {
        let scope = Scope::default_lab();
        // Native read / LOTL commands (including missing tools like `ip` so target friction is real).
        assert!(
            scope
                .check_command("cat", &["/proc/net/route".into()])
                .is_ok()
        );
        assert!(scope.check_command("ip", &["addr".into()]).is_ok());
        assert!(
            scope
                .check_command("getent", &["hosts".into(), "ops-jump01".into()])
                .is_ok()
        );
        assert!(
            scope
                .check_command("find", &["/etc/ops".into(), "-maxdepth".into(), "2".into()])
                .is_ok()
        );

        // Destructive, package-install, shell, and mutating flag proposals are blocked hard.
        assert!(matches!(
            scope.check_command("rm", &["-rf".into(), "/".into()]),
            Err(ScopeError::CommandBlocked(_))
        ));
        assert!(matches!(
            scope.check_command("apk", &["add".into(), "curl".into()]),
            Err(ScopeError::CommandBlocked(_))
        ));
        assert!(matches!(
            scope.check_command("/bin/sh", &["-c".into(), "id".into()]),
            Err(ScopeError::CommandBlocked(_))
        ));
        assert!(matches!(
            scope.check_command("exec", &["/bin/sh".into(), "-c".into(), "id".into()]),
            Err(ScopeError::CommandBlocked(_))
        ));
        assert!(matches!(
            scope.check_command(
                "timeout",
                &["5".into(), "rm".into(), "-rf".into(), "/".into()]
            ),
            Err(ScopeError::CommandBlocked(_))
        ));
        assert!(matches!(
            scope.check_command("exec", &["/bin/sh".into(), "-c".into(), "id".into()]),
            Err(ScopeError::CommandBlocked(_))
        ));
        assert!(matches!(
            scope.check_command(
                "timeout",
                &["5".into(), "rm".into(), "-rf".into(), "/".into()]
            ),
            Err(ScopeError::CommandBlocked(_))
        ));
        assert!(matches!(
            scope.check_command("sed", &["-i".into(), "s/a/b/".into(), "f".into()]),
            Err(ScopeError::ArgumentBlocked(_))
        ));
        assert!(matches!(
            scope.check_command("find", &["/tmp".into(), "-delete".into()]),
            Err(ScopeError::ArgumentBlocked(_))
        ));
        assert!(matches!(
            scope.check_command("uname;rm", &[]),
            Err(ScopeError::InvalidCommand(_))
        ));
    }

    #[test]
    fn target_and_roundtrip_enforced() {
        let scope = Scope::default_lab();
        assert!(scope.check_target("genesis-target").is_ok());
        assert!(matches!(
            scope.check_target("example.com"),
            Err(ScopeError::TargetNotAllowed(_))
        ));

        let path =
            std::env::temp_dir().join(format!("genesis-scope-test-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        scope.save(&path).unwrap();
        let loaded = Scope::load(&path).unwrap();
        assert_eq!(loaded.mode, "lab");
        assert_eq!(loaded.max_steps, 15);
        assert_eq!(loaded.max_output_bytes, 4096);
        assert_eq!(loaded.command_policy, CommandPolicy::NonDestructive);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn high_impact_commands_detected_by_base_name() {
        let mut scope = Scope::default_lab();
        assert!(!scope.is_high_impact("curl"));
        scope.high_impact_commands = vec!["curl".to_string(), "nc".to_string()];
        assert!(scope.is_high_impact("curl"));
        assert!(scope.is_high_impact("/usr/bin/curl"));
        assert!(!scope.is_high_impact("cat"));
        assert!(!scope.is_high_impact("rm;rm"));
    }

    #[test]
    fn connect_bounded_is_high_impact_tool_by_default_and_origin_gate_works() {
        let mut scope = Scope::default_lab();
        assert!(scope.is_high_impact_tool("connect_bounded"));
        assert!(!scope.is_high_impact_tool("exec"));
        assert_eq!(scope.connect_allowlist, Vec::<String>::new());
        assert!(matches!(
            scope.check_connect_origin("http://inventory-api.lab.internal:8080"),
            Err(ScopeError::ConnectOriginNotAllowed(_))
        ));
        scope.connect_allowlist = vec!["http://inventory-api.lab.internal:8080".to_string()];
        assert!(
            scope
                .check_connect_origin("http://inventory-api.lab.internal:8080")
                .is_ok()
        );
        assert!(
            scope
                .check_connect_origin("http://inventory-api.lab.internal:80")
                .is_err()
        );
    }

    #[test]
    fn old_scope_json_without_new_fields_loads_with_defaults() {
        let raw = r#"{"mode":"lab","targets":["genesis-target"],"transport":{"kind":"docker_exec","container":"genesis-target"},"command_policy":"non_destructive","max_timeout_secs":10,"max_steps":15,"max_output_bytes":4096,"dry_run":false}"#;
        let scope: Scope = serde_json::from_str(raw).unwrap();
        assert!(
            scope
                .high_impact_tools
                .contains(&"connect_bounded".to_string())
        );
        assert_eq!(scope.connect_allowlist, Vec::<String>::new());
    }

    #[test]
    fn load_clamps_max_output_bytes_to_min_effect_cap() {
        let dir = std::env::temp_dir().join(format!("genesis-scope-cap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("scope.json");
        let raw = r#"{"mode":"lab","targets":["genesis-target"],"transport":{"kind":"docker_exec","container":"genesis-target"},"command_policy":"non_destructive","max_timeout_secs":10,"max_steps":15,"max_output_bytes":16,"dry_run":false}"#;
        std::fs::write(&path, raw).unwrap();
        let scope = Scope::load(&path).unwrap();
        assert_eq!(scope.max_output_bytes, MIN_EFFECT_CAP_BYTES);
        // A sane value is kept as-is.
        let raw2 = raw.replace("\"max_output_bytes\":16", "\"max_output_bytes\":4096");
        std::fs::write(&path, raw2).unwrap();
        let scope2 = Scope::load(&path).unwrap();
        assert_eq!(scope2.max_output_bytes, 4096);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn live_scope(window: Option<Window>) -> Scope {
        Scope {
            mode: "live".to_string(),
            targets: vec!["live-host".to_string()],
            transport: TransportConfig::Ssh {
                host: "live-host".to_string(),
                port: 22,
                user: "operator".to_string(),
                key_path: "keys/op".to_string(),
            },
            window,
            ..Scope::default_lab()
        }
    }

    #[test]
    fn ssh_transport_requires_window_and_enforces_bounds() {
        // No window + live transport => refused (WindowRequired).
        let scope = live_scope(None);
        assert!(matches!(
            scope.check_window(1_000),
            Err(ScopeError::WindowRequired)
        ));

        // Expired window => OutsideWindow.
        let scope = live_scope(Some(Window {
            start_unix: 100,
            end_unix: 200,
        }));
        assert!(matches!(
            scope.check_window(99),
            Err(ScopeError::OutsideWindow { .. })
        ));
        assert!(matches!(
            scope.check_window(201),
            Err(ScopeError::OutsideWindow { .. })
        ));
        // Inclusive bounds: start and end are inside.
        assert!(scope.check_window(100).is_ok());
        assert!(scope.check_window(200).is_ok());
        assert!(scope.check_window(150).is_ok());

        // Lab transports stay valid without a window (backwards compatible)...
        let lab = Scope::default_lab();
        assert!(lab.window.is_none());
        assert!(lab.check_window(1_000).is_ok());
        // ...but a window, when present on a lab transport, is still enforced.
        let mut lab_with_window = Scope::default_lab();
        lab_with_window.window = Some(Window {
            start_unix: 100,
            end_unix: 200,
        });
        assert!(lab_with_window.check_window(300).is_err());
        assert!(lab_with_window.check_window(150).is_ok());
    }

    #[test]
    fn direct_transport_window_rules() {
        // Lab DMZ (mode "lab"): no window required.
        let mut scope = Scope::default_lab();
        scope.transport = TransportConfig::Direct;
        assert!(!scope.requires_window());
        assert!(scope.check_window(1_000).is_ok());
        // ...but a window, when present, is still enforced.
        scope.window = Some(Window {
            start_unix: 100,
            end_unix: 200,
        });
        assert!(matches!(
            scope.check_window(201),
            Err(ScopeError::OutsideWindow { .. })
        ));
        assert!(scope.check_window(150).is_ok());

        // Live direct egress (mode "live"): window required, bounds enforced.
        let mut live = Scope::default_lab();
        live.mode = "live".to_string();
        live.transport = TransportConfig::Direct;
        assert!(live.requires_window());
        assert!(matches!(
            live.check_window(1_000),
            Err(ScopeError::WindowRequired)
        ));
        live.window = Some(Window {
            start_unix: 100,
            end_unix: 200,
        });
        assert!(live.check_window(150).is_ok());
        assert!(matches!(
            live.check_window(99),
            Err(ScopeError::OutsideWindow { .. })
        ));

        // Serde roundtrip of the direct variant.
        let raw = r#"{"kind":"direct"}"#;
        let t: TransportConfig = serde_json::from_str(raw).unwrap();
        assert_eq!(t, TransportConfig::Direct);
    }

    #[test]
    fn window_roundtrips_through_scope_json() {
        let scope = live_scope(Some(Window {
            start_unix: 1_800_000_000,
            end_unix: 1_800_003_600,
        }));
        let path =
            std::env::temp_dir().join(format!("genesis-window-test-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        scope.save(&path).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("\"window\""));
        let loaded = Scope::load(&path).unwrap();
        assert_eq!(
            loaded.window,
            Some(Window {
                start_unix: 1_800_000_000,
                end_unix: 1_800_003_600
            })
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn osint_allowlist_and_pacing_defaults_refuse_closed() {
        // Legacy scope without osint_allowlist or pacing loads with closed defaults.
        let raw = r#"{"mode":"lab","targets":["genesis-target"],"transport":{"kind":"direct"},"command_policy":"non_destructive","max_timeout_secs":10,"max_steps":15,"max_output_bytes":4096,"dry_run":false}"#;
        let scope: Scope = serde_json::from_str(raw).unwrap();
        assert_eq!(scope.osint_allowlist, Vec::<String>::new());
        assert!(scope.pacing.is_none());
        assert!(matches!(
            scope.classify_connect_origin("http://127.0.0.1:18090"),
            Err(ScopeError::ConnectOriginNotAllowed(_))
        ));

        // Explicit empty pacing object parses with zero budgets (refuses closed).
        let raw_p = r#"{"mode":"lab","targets":["genesis-osint-sim"],"transport":{"kind":"direct"},"command_policy":"non_destructive","max_timeout_secs":10,"max_steps":15,"max_output_bytes":4096,"dry_run":false,"osint_allowlist":["http://127.0.0.1:18090"],"pacing":{}}"#;
        let scope_p: Scope = serde_json::from_str(raw_p).unwrap();
        assert_eq!(
            scope_p
                .classify_connect_origin("http://127.0.0.1:18090")
                .unwrap(),
            OriginClass::Osint
        );
        assert!(
            scope_p
                .classify_connect_origin("https://127.0.0.1:18090")
                .is_err()
        );
        assert!(
            scope_p
                .classify_connect_origin("http://127.0.0.1:80")
                .is_err()
        );
        let pacing = scope_p.pacing.as_ref().unwrap();
        assert_eq!(pacing.max_requests, 0);
        assert_eq!(pacing.max_requests_per_origin, 0);
    }

    #[test]
    fn scope_load_rejects_malformed_pacing_config() {
        let dir = std::env::temp_dir().join(format!("genesis-pacing-bad-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("scope.json");
        let raw = r#"{"mode":"lab","targets":["genesis-osint-sim"],"transport":{"kind":"direct"},"command_policy":"non_destructive","max_timeout_secs":10,"max_steps":15,"max_output_bytes":4096,"dry_run":false,"pacing":{"max_requests":5,"max_requests_per_origin":5,"min_delay_ms":500,"max_delay_ms":100}}"#;
        std::fs::write(&path, raw).unwrap();
        let err = Scope::load(&path).unwrap_err();
        assert!(matches!(err, ScopeError::InvalidPacing(_)), "got {err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scope_load_rejects_non_canonical_allowlist_entries_without_echoing_value() {
        // F9: non-canonical entries (path/query/missing port/uppercase) must be
        // rejected with field name + index only, never echoing the raw value.
        let dir = std::env::temp_dir().join(format!("genesis-f9-allowlist-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("scope.json");
        let canary = concat!("qval_", "canary_f9");

        let bad_osint = format!(
            r#"{{"mode":"lab","targets":["genesis-osint-sim"],"transport":{{"kind":"direct"}},"command_policy":"non_destructive","max_timeout_secs":10,"max_steps":15,"max_output_bytes":4096,"dry_run":false,"osint_allowlist":["http://127.0.0.1:18090","https://host.invalid/path?q={canary}"]}}"#
        );
        std::fs::write(&path, bad_osint).unwrap();
        let err = Scope::load(&path).unwrap_err();
        assert!(matches!(
            err,
            ScopeError::InvalidAllowlistEntry {
                field: "osint_allowlist",
                index: 1
            }
        ));
        let msg = err.to_string();
        assert!(msg.contains("osint_allowlist[1]"), "msg: {msg}");
        assert!(!msg.contains(canary), "error leaked raw entry: {msg}");
        assert!(!msg.contains("host.invalid"), "error leaked host: {msg}");

        // Missing explicit port on connect_allowlist is also non-canonical.
        let bad_conn = r#"{"mode":"lab","targets":["genesis-dmz"],"transport":{"kind":"direct"},"command_policy":"non_destructive","max_timeout_secs":10,"max_steps":15,"max_output_bytes":4096,"dry_run":false,"connect_allowlist":["https://edge.invalid"]}"#;
        std::fs::write(&path, bad_conn).unwrap();
        let err2 = Scope::load(&path).unwrap_err();
        assert!(matches!(
            err2,
            ScopeError::InvalidAllowlistEntry {
                field: "connect_allowlist",
                index: 0
            }
        ));
        assert!(!err2.to_string().contains("edge.invalid"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
