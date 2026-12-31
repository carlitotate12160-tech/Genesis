//! Deterministic authorization envelope (`scope.json`).
//!
//! Authorization lives strictly in this deterministic config file. The LLM
//! reasoner can propose actions, never widen targets, change transport, or
//! override the non-destructive command boundary.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub use crate::origin::is_ip_literal;
use crate::origin::{OriginError, OriginPolicy, parse_canonical_ip};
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

/// The inclusive last second ends at the next whole second. Subtract in
/// Duration space so even dates outside `SystemTime`'s range are safe.
pub(crate) fn remaining_window(window: Option<Window>, now: SystemTime) -> Option<Duration> {
    window.map(|w| {
        let cutoff = Duration::from_secs(w.end_unix).saturating_add(Duration::from_secs(1));
        cutoff.saturating_sub(now.duration_since(UNIX_EPOCH).unwrap_or_default())
    })
}

/// Timeout payload only. Enforcement always uses the full precision budget.
pub(crate) fn timeout_secs_ceil(duration: Duration) -> u64 {
    let ms = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
    ms.div_ceil(1000)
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
        /// Owner-declared known-host file for direct SSH.
        #[serde(default)]
        known_hosts_path: String,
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

/// Default TCP + TLS connect timeout in milliseconds (S17 / R1).
pub const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 5_000;

/// Known offline dirty-lab container names (`lab/docker-compose.yml`).
pub const LAB_CONTAINERS: &[&str] = &[
    "genesis-target",
    "genesis-internal-svc",
    "genesis-dmz",
    "genesis-osint-sim",
];

/// Closed run mode controlling lab-only allowances vs live-host guards (S17).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeMode {
    Lab,
    Live,
}

impl ScopeMode {
    /// Canonical lowercase string form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lab => "lab",
            Self::Live => "live",
        }
    }

    /// Parse a closed mode string.
    ///
    /// # Errors
    /// Returns `ScopeError::InvalidMode` on any value other than `"lab"` or `"live"`.
    pub fn parse(raw: &str) -> Result<Self, ScopeError> {
        match raw {
            "lab" => Ok(Self::Lab),
            "live" => Ok(Self::Live),
            other => Err(ScopeError::InvalidMode(other.to_string())),
        }
    }
}

/// Deterministic scope configuration for a run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Scope {
    /// Scope schema version, defaulting to version 1 for older files.
    #[serde(default = "legacy_schema_version")]
    pub schema_version: u32,
    /// Run mode (`"lab"` or `"live"`). Deserialized via the closed [`ScopeMode`]
    /// enum so unknown values fail at parse time while preserving the string field.
    #[serde(deserialize_with = "deserialize_closed_mode")]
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
    /// Optional lab-only origin policy and explicit DNS resolver (S19 / ADR-027).
    /// Omitted when `None` so existing saved scopes stay unchanged. Rejected in
    /// live mode, on non-lab transports, or alongside non-empty allowlists.
    /// Since ADR-028 it may be combined only with the exact
    /// `scenario: "s19_origin_dns"` label; every other scenario value
    /// (including case variants) is refused with `InvalidOriginPolicy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_policy: Option<OriginPolicy>,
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
    /// Hard per-command timeout in seconds (also default response timeout for
    /// `connect_bounded` when an origin has no `response_timeout_ms` entry).
    pub max_timeout_secs: u64,
    /// TCP + TLS connect timeout in milliseconds for `connect_bounded` (default 5000, S17).
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    /// Optional per-origin HTTP response timeout overrides in milliseconds
    /// (canonical `scheme://host:port` -> ms, S17). Origins not present fall
    /// back to `max_timeout_secs`.
    #[serde(default)]
    pub response_timeout_ms: BTreeMap<String, u64>,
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

/// The single approved strict live-W3 scenario label (ADR-029). Exact and
/// case-sensitive on both `Scope.scenario` and `RunInfo.scenario`; every
/// other value (legacy labels, case variants, near-miss spellings) keeps its
/// previous validation and classification behavior.
pub(crate) const W3_OSINT_LIVE_SCENARIO_LABEL: &str = "w3_osint_live";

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
    #[error("invalid scope mode '{0}' (expected 'lab' or 'live')")]
    InvalidMode(String),
    #[error("invalid target/transport consistency: {0}")]
    InvalidTargetTransport(String),
    #[error(
        "invalid canonical origin in scope.response_timeout_ms[{index}] (expected scheme://host:port)"
    )]
    InvalidResponseTimeoutOrigin { index: usize },
    #[error("canonical scope serialization failed: {0}")]
    CanonicalSerialize(String),
    #[error("invalid origin_policy configuration (S19): {0}")]
    InvalidOriginPolicy(String),
    #[error("origin policy refused connect (S19): {0}")]
    OriginPolicyRefused(#[from] OriginError),
    #[error("invalid live scenario scope configuration (ADR-029): {0}")]
    InvalidLiveScenario(&'static str),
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

const fn legacy_schema_version() -> u32 {
    1
}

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
            schema_version: 2,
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
            origin_policy: None,
            pacing: None,
            tls_ca_path: None,
            max_timeout_secs: 10,
            connect_timeout_ms: DEFAULT_CONNECT_TIMEOUT_MS,
            response_timeout_ms: BTreeMap::new(),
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
    /// programmatically constructed `Scope` values (F9, S17).
    ///
    /// Enforces the closed `mode` enum, rejects non-canonical allowlist and
    /// `response_timeout_ms` origin entries without echoing raw values, validates
    /// pacing bounds when present, and checks `targets` ↔ `transport` consistency.
    ///
    /// # Errors
    /// Returns `InvalidMode`, `InvalidAllowlistEntry`,
    /// `InvalidResponseTimeoutOrigin`, `InvalidPacing`, `InvalidTargetTransport`,
    /// `InvalidOriginPolicy`, or `InvalidLiveScenario` (the exact
    /// `w3_osint_live` label only, ADR-029).
    pub fn validate(&self) -> Result<(), ScopeError> {
        if !matches!(self.schema_version, 1 | 2) {
            return Err(ScopeError::InvalidTargetTransport(
                "schema_version must be 1 or 2".into(),
            ));
        }
        validate_direct_ssh_fields(&self.transport)?;
        let mode = ScopeMode::parse(&self.mode)?;
        validate_origin_list("connect_allowlist", &self.connect_allowlist)?;
        validate_origin_list("osint_allowlist", &self.osint_allowlist)?;
        validate_response_timeouts(&self.response_timeout_ms)?;
        if let Some(pacing) = &self.pacing {
            pacing.validate()?;
        }
        validate_targets_transport(mode, &self.targets, &self.transport)?;
        if let Some(policy) = &self.origin_policy {
            validate_origin_policy(self, mode, policy)?;
        }
        // ADR-029: only the exact `w3_osint_live` label carries the additional
        // live-scope invariants; every other scenario value keeps its previous
        // validation behavior.
        if self.scenario.as_deref() == Some(W3_OSINT_LIVE_SCENARIO_LABEL) {
            validate_live_w3_scenario(self, mode)?;
        }
        Ok(())
    }

    /// Parsed closed [`ScopeMode`] for this scope.
    ///
    /// # Errors
    /// Returns `ScopeError::InvalidMode` if `mode` is not `"lab"` or `"live"`.
    pub fn mode_enum(&self) -> Result<ScopeMode, ScopeError> {
        ScopeMode::parse(&self.mode)
    }

    /// TCP + TLS connect timeout duration for `connect_bounded`.
    #[must_use]
    pub const fn connect_timeout(&self) -> Duration {
        Duration::from_millis(self.connect_timeout_ms)
    }

    /// HTTP response timeout duration for `origin`, using `response_timeout_ms`
    /// when configured or falling back to `max_timeout_secs` (current behavior).
    #[must_use]
    pub fn response_timeout(&self, origin: &str) -> Duration {
        self.response_timeout_ms.get(origin).copied().map_or_else(
            || Duration::from_secs(self.max_timeout_secs),
            Duration::from_millis,
        )
    }

    /// Canonical (sorted-key, whitespace-free) JSON representation of this scope.
    ///
    /// # Errors
    /// Returns `ScopeError::CanonicalSerialize` if serialization fails.
    pub fn canonical_json(&self) -> Result<String, ScopeError> {
        let val = serde_json::to_value(self)
            .map_err(|e| ScopeError::CanonicalSerialize(e.to_string()))?;
        let mut out = String::new();
        write_canonical_value(&val, &mut out)?;
        Ok(out)
    }

    /// Deterministic lowercase hex SHA-256 over the canonical scope serialization.
    ///
    /// # Errors
    /// Returns `ScopeError::CanonicalSerialize` if canonical serialization fails.
    pub fn sha256(&self) -> Result<String, ScopeError> {
        let canon = self.canonical_json()?;
        Ok(sha256_hex(canon.as_bytes()))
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
        if let Some(policy) = &self.origin_policy {
            let parsed = crate::url::parse_http_url_for_origin_policy(origin).map_err(|e| {
                ScopeError::OriginPolicyRefused(OriginError::InvalidHostname(e.to_string()))
            })?;
            if parsed.origin != origin || parsed.path != "/" {
                return Err(ScopeError::OriginPolicyRefused(
                    OriginError::InvalidHostname(
                        "expected canonical scheme://host:port origin".into(),
                    ),
                ));
            }
            if !policy.allows_port(parsed.port) {
                return Err(ScopeError::OriginPolicyRefused(
                    OriginError::PortNotAllowed { port: parsed.port },
                ));
            }
            if is_ip_literal(&parsed.host) {
                if !matches!(parse_canonical_ip(&parsed.host), Some(IpAddr::V4(_))) {
                    return Err(ScopeError::OriginPolicyRefused(
                        OriginError::InvalidHostname("IPv6 literals are not supported".into()),
                    ));
                }
                return Ok(OriginClass::Connect);
            }
            let _ = policy.matches_hostname(&parsed.host)?;
            return Ok(OriginClass::Connect);
        }
        if self.osint_allowlist.iter().any(|o| o == origin) {
            Ok(OriginClass::Osint)
        } else if self.connect_allowlist.iter().any(|o| o == origin) {
            Ok(OriginClass::Connect)
        } else {
            Err(ScopeError::ConnectOriginNotAllowed(origin.to_string()))
        }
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

const fn default_connect_timeout_ms() -> u64 {
    DEFAULT_CONNECT_TIMEOUT_MS
}

fn deserialize_closed_mode<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let mode = ScopeMode::deserialize(deserializer)?;
    Ok(mode.as_str().to_string())
}

fn is_canonical_origin(entry: &str) -> bool {
    crate::url::parse_http_url(entry).is_ok_and(|parsed| {
        parsed.origin == *entry
            && parsed.path == "/"
            && parsed.port > 0
            && parsed.host.chars().any(|c| c.is_ascii_alphanumeric())
    })
}

fn validate_origin_list(field: &'static str, origins: &[String]) -> Result<(), ScopeError> {
    for (index, entry) in origins.iter().enumerate() {
        if !is_canonical_origin(entry) {
            return Err(ScopeError::InvalidAllowlistEntry { field, index });
        }
    }
    Ok(())
}

fn validate_response_timeouts(map: &BTreeMap<String, u64>) -> Result<(), ScopeError> {
    for (index, origin) in map.keys().enumerate() {
        if !is_canonical_origin(origin) {
            return Err(ScopeError::InvalidResponseTimeoutOrigin { index });
        }
    }
    Ok(())
}

pub(crate) fn validate_direct_ssh_fields(transport: &TransportConfig) -> Result<(), ScopeError> {
    let TransportConfig::Ssh {
        host,
        port,
        user,
        key_path,
        known_hosts_path,
    } = transport
    else {
        return Ok(());
    };
    let invalid = |field| ScopeError::InvalidTargetTransport(format!("ssh {field} is invalid"));
    if host.contains(['/', '@'])
        || host.is_empty()
        || host.starts_with('-')
        || host.chars().any(|c| c.is_control() || c.is_whitespace())
        || !(is_ip_literal(host) || is_valid_live_hostname(host))
    {
        return Err(invalid("host"));
    }
    let mut user = user.bytes();
    if !user
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        || !user.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(invalid("user"));
    }
    if *port == 0 {
        return Err(invalid("port"));
    }
    for (field, path) in [
        ("key_path", key_path),
        ("known_hosts_path", known_hosts_path),
    ] {
        if path.is_empty()
            || path.chars().any(|c| c.is_control() || c.is_whitespace())
            || path.contains(['%', '\'', '"', '\\', '#'])
            || path.contains("${")
            || path.starts_with('~')
            || path.eq_ignore_ascii_case("none")
        {
            return Err(invalid(field));
        }
        #[cfg(windows)]
        if !valid_windows_ssh_path(path) {
            return Err(invalid(field));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn valid_windows_ssh_path(path: &str) -> bool {
    let segments = match path.as_bytes() {
        [drive, b':', b'/', ..] if drive.is_ascii_alphabetic() => &path[3..],
        _ => path,
    };
    segments
        .split('/')
        .all(|segment| !segment.is_empty() && !segment.contains(':') && !segment.ends_with('.'))
}

fn validate_targets_transport(
    mode: ScopeMode,
    targets: &[String],
    transport: &TransportConfig,
) -> Result<(), ScopeError> {
    if targets.is_empty() {
        return Err(ScopeError::InvalidTargetTransport(
            "targets must not be empty".into(),
        ));
    }
    for target in targets {
        if target.is_empty() || target.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(ScopeError::InvalidTargetTransport(
                "target entries must be non-empty without whitespace or control characters".into(),
            ));
        }
    }
    match transport {
        TransportConfig::DockerExec { container } => {
            if mode != ScopeMode::Lab {
                return Err(ScopeError::InvalidTargetTransport(
                    "docker_exec transport is only valid in mode 'lab'".into(),
                ));
            }
            if !LAB_CONTAINERS.contains(&container.as_str()) {
                return Err(ScopeError::InvalidTargetTransport(format!(
                    "docker_exec container '{container}' must be a known lab container"
                )));
            }
            for target in targets {
                if !LAB_CONTAINERS.contains(&target.as_str()) {
                    return Err(ScopeError::InvalidTargetTransport(format!(
                        "docker_exec target '{target}' must be a known lab container"
                    )));
                }
                if target != container {
                    return Err(ScopeError::InvalidTargetTransport(format!(
                        "docker_exec target '{target}' must match bound container '{container}'"
                    )));
                }
            }
        }
        TransportConfig::SshLab { container, .. } => {
            if mode != ScopeMode::Lab {
                return Err(ScopeError::InvalidTargetTransport(
                    "ssh_lab transport is only valid in mode 'lab'".into(),
                ));
            }
            if !LAB_CONTAINERS.contains(&container.as_str()) {
                return Err(ScopeError::InvalidTargetTransport(format!(
                    "ssh_lab container '{container}' must be a known lab container"
                )));
            }
            for target in targets {
                if !LAB_CONTAINERS.contains(&target.as_str()) {
                    return Err(ScopeError::InvalidTargetTransport(format!(
                        "ssh_lab target '{target}' must be a known lab container"
                    )));
                }
                if target != container {
                    return Err(ScopeError::InvalidTargetTransport(format!(
                        "ssh_lab target '{target}' must match bound container '{container}'"
                    )));
                }
            }
        }
        TransportConfig::Direct => {
            if mode == ScopeMode::Live {
                for target in targets {
                    if !is_valid_live_hostname(target) {
                        return Err(ScopeError::InvalidTargetTransport(format!(
                            "direct live target '{target}' must be a hostname, never an IP literal"
                        )));
                    }
                }
            }
        }
        TransportConfig::Ssh { .. } => {}
    }
    Ok(())
}

fn validate_origin_policy(
    scope: &Scope,
    mode: ScopeMode,
    policy: &OriginPolicy,
) -> Result<(), ScopeError> {
    policy
        .validate()
        .map_err(|e| ScopeError::InvalidOriginPolicy(e.to_string()))?;
    if mode != ScopeMode::Lab {
        return Err(ScopeError::InvalidOriginPolicy(
            "origin_policy is only permitted in mode 'lab'".into(),
        ));
    }
    if !matches!(
        scope.transport,
        TransportConfig::Direct | TransportConfig::SshLab { .. }
    ) {
        return Err(ScopeError::InvalidOriginPolicy(
            "origin_policy is only permitted on lab 'direct' or 'ssh_lab' transports".into(),
        ));
    }
    if !scope.connect_allowlist.is_empty() || !scope.osint_allowlist.is_empty() {
        return Err(ScopeError::InvalidOriginPolicy(
            "origin_policy cannot be combined with connect_allowlist or osint_allowlist".into(),
        ));
    }
    // ADR-028: the single approved exception is the exact pair
    // `origin_policy` + `scenario == "s19_origin_dns"` (strict scenario
    // scoring). Every other scenario value — including case variants and the
    // empty string — stays refused; the message never echoes the raw label.
    if let Some(scenario) = &scope.scenario
        && scenario != "s19_origin_dns"
    {
        return Err(ScopeError::InvalidOriginPolicy(
            "origin_policy cannot be combined with scope.scenario (only the exact 's19_origin_dns' label is permitted, ADR-028)".into(),
        ));
    }
    Ok(())
}

/// ADR-029: additional invariants for the exact `w3_osint_live` scenario
/// label, called from `Scope::validate()` only for that exact label. Requires
/// `mode == "live"`, the `Direct` transport, a non-empty `osint_allowlist`,
/// present pacing (already validated above by `PacingConfig::validate`), and
/// a structurally valid owner window (`start_unix <= end_unix`; scoring never
/// calls `check_window`, so an expired but structurally valid historical
/// window still rescores offline). All messages are static and sanitized:
/// they never echo raw labels, origins, targets, query values, or
/// credentials. Legacy labels and near-miss variants never reach this
/// validator and keep their previous behavior.
fn validate_live_w3_scenario(scope: &Scope, mode: ScopeMode) -> Result<(), ScopeError> {
    if mode != ScopeMode::Live {
        return Err(ScopeError::InvalidLiveScenario(
            "the exact live OSINT scenario requires mode 'live'",
        ));
    }
    if !matches!(scope.transport, TransportConfig::Direct) {
        return Err(ScopeError::InvalidLiveScenario(
            "the exact live OSINT scenario requires the 'direct' transport",
        ));
    }
    if scope.osint_allowlist.is_empty() {
        return Err(ScopeError::InvalidLiveScenario(
            "the exact live OSINT scenario requires a non-empty osint_allowlist",
        ));
    }
    if scope.pacing.is_none() {
        return Err(ScopeError::InvalidLiveScenario(
            "the exact live OSINT scenario requires an explicit pacing configuration",
        ));
    }
    match &scope.window {
        Some(window) if window.start_unix <= window.end_unix => Ok(()),
        Some(_) => Err(ScopeError::InvalidLiveScenario(
            "the exact live OSINT scenario requires start_unix <= end_unix",
        )),
        None => Err(ScopeError::InvalidLiveScenario(
            "the exact live OSINT scenario requires an explicit owner window",
        )),
    }
}

fn is_valid_live_hostname(raw: &str) -> bool {
    if is_ip_literal(raw) {
        return false;
    }
    let host = raw.strip_suffix('.').unwrap_or(raw);
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn write_canonical_value(val: &serde_json::Value, out: &mut String) -> Result<(), ScopeError> {
    match val {
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => {
            let encoded = serde_json::to_string(val)
                .map_err(|e| ScopeError::CanonicalSerialize(e.to_string()))?;
            out.push_str(&encoded);
        }
        serde_json::Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_value(item, out)?;
            }
            out.push(']');
        }
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(&str, &serde_json::Value)> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            entries.sort_by_key(|(k, _)| *k);
            out.push('{');
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let encoded_key = serde_json::to_string(k)
                    .map_err(|e| ScopeError::CanonicalSerialize(e.to_string()))?;
                out.push_str(&encoded_key);
                out.push(':');
                write_canonical_value(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut words = [0u32; 64];
    for (idx, word) in words[..16].iter_mut().enumerate() {
        let off = idx * 4;
        *word = u32::from_be_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
    }
    for idx in 16..64 {
        let s0 = words[idx - 15].rotate_right(7)
            ^ words[idx - 15].rotate_right(18)
            ^ (words[idx - 15] >> 3);
        let s1 = words[idx - 2].rotate_right(17)
            ^ words[idx - 2].rotate_right(19)
            ^ (words[idx - 2] >> 10);
        words[idx] = words[idx - 16]
            .wrapping_add(s0)
            .wrapping_add(words[idx - 7])
            .wrapping_add(s1);
    }
    let [
        mut va,
        mut vb,
        mut vc,
        mut vd,
        mut ve,
        mut vf,
        mut vg,
        mut vh,
    ] = *state;
    for idx in 0..64 {
        let s1 = ve.rotate_right(6) ^ ve.rotate_right(11) ^ ve.rotate_right(25);
        let ch = (ve & vf) ^ ((!ve) & vg);
        let temp1 = vh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[idx])
            .wrapping_add(words[idx]);
        let s0 = va.rotate_right(2) ^ va.rotate_right(13) ^ va.rotate_right(22);
        let maj = (va & vb) ^ (va & vc) ^ (vb & vc);
        let temp2 = s0.wrapping_add(maj);

        vh = vg;
        vg = vf;
        vf = ve;
        ve = vd.wrapping_add(temp1);
        vd = vc;
        vc = vb;
        vb = va;
        va = temp1.wrapping_add(temp2);
    }
    state[0] = state[0].wrapping_add(va);
    state[1] = state[1].wrapping_add(vb);
    state[2] = state[2].wrapping_add(vc);
    state[3] = state[3].wrapping_add(vd);
    state[4] = state[4].wrapping_add(ve);
    state[5] = state[5].wrapping_add(vf);
    state[6] = state[6].wrapping_add(vg);
    state[7] = state[7].wrapping_add(vh);
}

/// FIPS 180-4 SHA-256 over arbitrary bytes, returned as 64 lowercase hex chars.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let mut state: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let (blocks, _) = padded.as_chunks::<64>();
    for block in blocks {
        sha256_compress(&mut state, block);
    }

    let mut hex = String::with_capacity(64);
    for word in state {
        let _ = write!(hex, "{word:08x}");
    }
    hex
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
            scope.classify_connect_origin("http://inventory-api.lab.internal:8080"),
            Err(ScopeError::ConnectOriginNotAllowed(_))
        ));
        scope.connect_allowlist = vec!["http://inventory-api.lab.internal:8080".to_string()];
        assert!(
            scope
                .classify_connect_origin("http://inventory-api.lab.internal:8080")
                .is_ok()
        );
        assert!(
            scope
                .classify_connect_origin("http://inventory-api.lab.internal:80")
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
                known_hosts_path: "keys/known_hosts".to_string(),
            },
            window,
            ..Scope::default_lab()
        }
    }

    #[test]
    fn ssh_scope_validates_file_and_programmatic_values() {
        let dir = std::env::temp_dir().join(format!("genesis-scope-pin-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("scope.json");
        let mut scope = live_scope(None);
        for version in [1, 2] {
            scope.schema_version = version;
            scope.validate().unwrap();
            scope.save(&path).unwrap();
            let loaded = Scope::load(&path).unwrap();
            assert_eq!(loaded.schema_version, version);
            assert_eq!(loaded.transport, scope.transport);
        }
        for version in [0, 3] {
            let mut invalid = scope.clone();
            invalid.schema_version = version;
            assert_ssh_scope_rejection(&invalid, &path, "schema_version");
        }
        for (field, value) in [
            ("host", ""),
            ("host", " "),
            ("host", "has space"),
            ("host", "host\u{7}"),
            ("host", "-leading"),
            ("host", "host..invalid"),
            ("user", ""),
            ("user", "u@host"),
            ("key_path", ""),
            ("key_path", "key\u{7}"),
            ("known_hosts_path", ""),
            ("known_hosts_path", "pin\u{7}"),
        ] {
            let mut invalid = scope.clone();
            let TransportConfig::Ssh {
                host,
                user,
                key_path,
                known_hosts_path,
                ..
            } = &mut invalid.transport
            else {
                unreachable!();
            };
            *match field {
                "host" => host,
                "user" => user,
                "key_path" => key_path,
                "known_hosts_path" => known_hosts_path,
                _ => unreachable!(),
            } = value.into();
            assert_ssh_scope_rejection(&invalid, &path, field);
        }
        let TransportConfig::Ssh { port, .. } = &mut scope.transport else {
            unreachable!();
        };
        *port = 0;
        assert_ssh_scope_rejection(&scope, &path, "port");
        #[cfg(windows)]
        check_ssh_scope_path_matrix(
            &path,
            &[
                "C:/keys/op",
                "c:/Keys/Op",
                "keys/op",
                ".ssh/known_hosts",
                "keys/known_hosts.primary",
            ],
            &[
                "/known_hosts",
                "//server/share/known_hosts",
                "//?/C:/known_hosts",
                "//./C:/known_hosts",
                "C:known_hosts",
                "C:\\",
                "C:/",
                "C:/keys//known_hosts",
                "C:/keys/",
                "./known_hosts",
                "../known_hosts",
                "keys/./known_hosts",
                "keys/../known_hosts",
                "keys//known_hosts",
                "keys/",
                "keys:stream",
                "C:/keys:stream",
                "keys./known_hosts",
                "keys/known_hosts.",
                "C:/keys./known_hosts",
                "C:/keys/known_hosts.",
            ],
        );
        #[cfg(not(windows))]
        check_ssh_scope_path_matrix(&path, &["/home/operator/known_hosts"], &[]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn check_ssh_scope_path_matrix(file: &Path, accepted: &[&str], rejected: &[&str]) {
        for (field, key) in [("key_path", true), ("known_hosts_path", false)] {
            for (&value, valid) in accepted
                .iter()
                .map(|path| (path, true))
                .chain(rejected.iter().map(|path| (path, false)))
            {
                let mut scope = live_scope(None);
                let TransportConfig::Ssh {
                    key_path,
                    known_hosts_path,
                    ..
                } = &mut scope.transport
                else {
                    unreachable!();
                };
                *(if key { key_path } else { known_hosts_path }) = value.into();
                scope.save(file).unwrap();
                if valid {
                    scope.validate().unwrap();
                    assert_eq!(Scope::load(file).unwrap().transport, scope.transport);
                } else {
                    let expected = format!("ssh {field} is invalid");
                    for result in [scope.validate(), Scope::load(file).map(|_| ())] {
                        assert!(
                            matches!(result, Err(ScopeError::InvalidTargetTransport(reason)) if reason == expected)
                        );
                    }
                }
            }
        }
    }

    fn assert_ssh_scope_rejection(scope: &Scope, path: &Path, field: &str) {
        let expected = scope.validate().unwrap_err().to_string();
        assert!(expected.contains(field));
        std::fs::write(path, serde_json::to_vec(scope).unwrap()).unwrap();
        assert_eq!(Scope::load(path).unwrap_err().to_string(), expected);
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
    fn scope_window_deadline_math_preserves_inclusive_bounds() {
        let mut scope = Scope::default_lab();
        let cutoff = UNIX_EPOCH + Duration::from_secs(21);
        assert_eq!(remaining_window(scope.window, cutoff), None);
        scope.window = Some(Window {
            start_unix: 10,
            end_unix: 20,
        });
        assert!(scope.check_window(9).is_err());
        scope.check_window(10).unwrap();
        scope.check_window(20).unwrap();
        assert!(scope.check_window(21).is_err());
        for delta in [
            Duration::from_nanos(100),
            Duration::from_micros(999),
            Duration::from_secs(1),
        ] {
            assert_eq!(remaining_window(scope.window, cutoff - delta), Some(delta));
            assert_eq!(
                remaining_window(scope.window, cutoff + delta),
                Some(Duration::ZERO)
            );
        }
        assert_eq!(remaining_window(scope.window, cutoff), Some(Duration::ZERO));
        let json = serde_json::to_value(&scope).unwrap();
        assert_eq!(
            json["window"],
            serde_json::json!({"start_unix":10, "end_unix":20})
        );
        assert_eq!(
            serde_json::from_value::<Scope>(json).unwrap().window,
            scope.window
        );
        for (us, secs) in [
            (0, 0),
            (1, 0),
            (999, 0),
            (1000, 1),
            (1_000_000, 1),
            (1_000_999, 1),
            (1_001_000, 2),
        ] {
            assert_eq!(timeout_secs_ceil(Duration::from_micros(us)), secs);
        }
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

    #[test]
    fn timeout_split_fields_default_and_roundtrip() {
        let raw = r#"{"mode":"lab","targets":["genesis-target"],"transport":{"kind":"docker_exec","container":"genesis-target"},"command_policy":"non_destructive","max_timeout_secs":10,"max_steps":15,"max_output_bytes":4096,"dry_run":false}"#;
        let scope: Scope = serde_json::from_str(raw).unwrap();
        assert_eq!(scope.connect_timeout_ms, 5000);
        assert!(scope.response_timeout_ms.is_empty());
        assert_eq!(scope.connect_timeout(), Duration::from_millis(5000));
        assert_eq!(
            scope.response_timeout("https://example.invalid:443"),
            Duration::from_secs(10)
        );

        let raw_custom = r#"{"mode":"lab","targets":["genesis-dmz"],"transport":{"kind":"direct"},"command_policy":"non_destructive","max_timeout_secs":10,"connect_timeout_ms":2500,"response_timeout_ms":{"https://ct.invalid:443":60000},"max_steps":15,"max_output_bytes":4096,"dry_run":false}"#;
        let custom: Scope = serde_json::from_str(raw_custom).unwrap();
        custom.validate().unwrap();
        assert_eq!(custom.connect_timeout_ms, 2500);
        assert_eq!(custom.connect_timeout(), Duration::from_millis(2500));
        assert_eq!(
            custom.response_timeout("https://ct.invalid:443"),
            Duration::from_millis(60_000)
        );
        assert_eq!(
            custom.response_timeout("https://other.invalid:443"),
            Duration::from_secs(10)
        );

        // Non-canonical origin in response_timeout_ms fails validate() without echoing raw key.
        let mut bad = custom;
        let canary = concat!("rt_canary_", "secret");
        bad.response_timeout_ms
            .insert(format!("https://ct.invalid/path?q={canary}"), 60_000);
        let err = bad.validate().unwrap_err();
        assert!(matches!(
            err,
            ScopeError::InvalidResponseTimeoutOrigin { .. }
        ));
        assert!(!err.to_string().contains(canary));
    }

    #[test]
    fn closed_mode_enum_accepts_lab_live_and_rejects_unknown() {
        for ok in ["lab", "live"] {
            let parsed = ScopeMode::parse(ok).unwrap();
            assert_eq!(parsed.as_str(), ok);
        }
        for bad in ["staging", "prod", "LAB", "Live", ""] {
            let raw = format!(
                r#"{{"mode":"{bad}","targets":["genesis-target"],"transport":{{"kind":"direct"}},"command_policy":"non_destructive","max_timeout_secs":10,"max_steps":15,"max_output_bytes":4096,"dry_run":false}}"#
            );
            let err = serde_json::from_str::<Scope>(&raw).unwrap_err();
            assert!(
                err.to_string().contains("unknown variant"),
                "mode={bad} err={err}"
            );
            let mut scope = Scope::default_lab();
            scope.mode = bad.to_string();
            assert!(matches!(scope.validate(), Err(ScopeError::InvalidMode(_))));
        }
    }

    #[test]
    fn targets_transport_consistency_enforced() {
        // Direct live target as IP literal (including IPv4-mapped, shorthand, hex, trailing dot) -> error.
        for ip_target in [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "::1",
            "[::1]",
            "::ffff:127.0.0.1",
            "127.1",
            "0x7f000001",
            "2130706433",
            "127.0.0.1.",
        ] {
            let mut s = Scope::default_lab();
            s.mode = "live".into();
            s.transport = TransportConfig::Direct;
            s.targets = vec![ip_target.into()];
            assert!(
                matches!(s.validate(), Err(ScopeError::InvalidTargetTransport(_))),
                "expected IP target '{ip_target}' to be rejected on Direct live"
            );
        }

        // Direct live with hostname (including 63-byte label) succeeds; 64-byte label fails.
        let label63 = "a".repeat(63);
        let label64 = "a".repeat(64);
        for host in [
            "example.com",
            "api.example.com.",
            "live-host",
            &format!("{label63}.example.com"),
        ] {
            let mut s = Scope::default_lab();
            s.mode = "live".into();
            s.transport = TransportConfig::Direct;
            s.targets = vec![host.into()];
            assert!(s.validate().is_ok(), "host '{host}' should pass");
        }
        let mut s64 = Scope::default_lab();
        s64.mode = "live".into();
        s64.transport = TransportConfig::Direct;
        s64.targets = vec![format!("{label64}.example.com")];
        assert!(matches!(
            s64.validate(),
            Err(ScopeError::InvalidTargetTransport(_))
        ));

        // docker_exec / ssh_lab target mismatched with bound container -> error.
        let mut d_mismatch = Scope::default_lab();
        d_mismatch.transport = TransportConfig::DockerExec {
            container: "genesis-target".into(),
        };
        d_mismatch.targets = vec!["genesis-dmz".into()];
        assert!(matches!(
            d_mismatch.validate(),
            Err(ScopeError::InvalidTargetTransport(_))
        ));
        let mut sl_mismatch = Scope::default_lab();
        sl_mismatch.targets = vec!["genesis-dmz".into()];
        assert!(matches!(
            sl_mismatch.validate(),
            Err(ScopeError::InvalidTargetTransport(_))
        ));

        // docker_exec with non-lab target or container, or in live mode -> error.
        let mut d1 = Scope::default_lab();
        d1.transport = TransportConfig::DockerExec {
            container: "genesis-target".into(),
        };
        d1.targets = vec!["example.com".into()];
        assert!(matches!(
            d1.validate(),
            Err(ScopeError::InvalidTargetTransport(_))
        ));

        let mut d2 = Scope::default_lab();
        d2.transport = TransportConfig::DockerExec {
            container: "arbitrary-ctr".into(),
        };
        assert!(matches!(
            d2.validate(),
            Err(ScopeError::InvalidTargetTransport(_))
        ));

        let mut d3 = Scope::default_lab();
        d3.mode = "live".into();
        d3.transport = TransportConfig::DockerExec {
            container: "genesis-target".into(),
        };
        assert!(matches!(
            d3.validate(),
            Err(ScopeError::InvalidTargetTransport(_))
        ));

        // ssh_lab in live mode -> error.
        let mut sl = Scope::default_lab();
        sl.mode = "live".into();
        assert!(matches!(
            sl.validate(),
            Err(ScopeError::InvalidTargetTransport(_))
        ));
    }

    #[test]
    fn sha256_matches_nist_vectors_and_scope_sha256_is_canonical() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );

        // Two scope JSON strings with different key ordering, whitespace, and omitted defaults
        // must produce identical canonical JSON and identical scope_sha256.
        let raw_a = r#"{
            "dry_run": false,
            "mode": "lab",
            "targets": ["genesis-dmz"],
            "transport": {"kind": "direct"},
            "command_policy": "non_destructive",
            "max_timeout_secs": 10,
            "max_steps": 15,
            "max_output_bytes": 4096
        }"#;
        let raw_b = r#"{"mode":"lab","max_output_bytes":4096,"max_steps":15,"max_timeout_secs":10,"connect_timeout_ms":5000,"response_timeout_ms":{},"command_policy":"non_destructive","transport":{"kind":"direct"},"targets":["genesis-dmz"],"dry_run":false}"#;
        let a: Scope = serde_json::from_str(raw_a).unwrap();
        let b: Scope = serde_json::from_str(raw_b).unwrap();
        assert_eq!(a.canonical_json().unwrap(), b.canonical_json().unwrap());
        assert_eq!(a.sha256().unwrap(), b.sha256().unwrap());
        assert_eq!(a.sha256().unwrap().len(), 64);

        // Changing any field alters scope_sha256.
        let mut c = a.clone();
        c.connect_timeout_ms = 2500;
        assert_ne!(a.sha256().unwrap(), c.sha256().unwrap());

        let mut d = a.clone();
        d.response_timeout_ms
            .insert("https://ct.invalid:443".into(), 60_000);
        assert_ne!(a.sha256().unwrap(), d.sha256().unwrap());
    }

    #[test]
    fn origin_policy_scope_validation_and_legacy_omission() {
        use crate::origin::{OriginDepth, OriginPolicy};

        // Legacy scopes omit `origin_policy` when serialized.
        let legacy = Scope::default_lab();
        let legacy_json = serde_json::to_string(&legacy).unwrap();
        assert!(!legacy_json.contains("origin_policy"));

        let policy = OriginPolicy {
            root: "s19.invalid".into(),
            depth: OriginDepth::AnyDepth,
            ports: vec![18080, 18444],
            resolver: "127.0.0.1:15353".into(),
        };

        // Valid on lab Direct and lab SshLab.
        let mut s_direct = Scope::default_lab();
        s_direct.transport = TransportConfig::Direct;
        s_direct.origin_policy = Some(policy.clone());
        assert!(s_direct.validate().is_ok());
        assert_eq!(
            s_direct
                .classify_connect_origin("https://api.s19.invalid:18444")
                .unwrap(),
            OriginClass::Connect
        );
        assert_eq!(
            s_direct
                .classify_connect_origin("https://127.0.0.1:18444")
                .unwrap(),
            OriginClass::Connect
        );
        assert!(matches!(
            s_direct.classify_connect_origin("https://evil-s19.invalid:18444"),
            Err(ScopeError::OriginPolicyRefused(
                OriginError::OutOfScope { .. }
            ))
        ));

        let mut s_ssh_lab = Scope::default_lab();
        s_ssh_lab.origin_policy = Some(policy.clone());
        assert!(s_ssh_lab.validate().is_ok());

        // Rejected in live mode, on Ssh (even in lab mode with window), on DockerExec,
        // and alongside non-empty connect_allowlist or osint_allowlist.
        let mut s_live = s_direct.clone();
        s_live.mode = "live".into();
        s_live.targets = vec!["api.s19.invalid".into()];
        assert!(matches!(
            s_live.validate(),
            Err(ScopeError::InvalidOriginPolicy(_))
        ));

        let mut s_ssh = s_direct.clone();
        s_ssh.transport = TransportConfig::Ssh {
            host: "127.0.0.1".into(),
            port: 2222,
            user: "operator".into(),
            key_path: "keys/op".into(),
            known_hosts_path: "keys/kh".into(),
        };
        s_ssh.window = Some(Window {
            start_unix: 1,
            end_unix: u64::MAX - 1,
        });
        assert!(matches!(
            s_ssh.validate(),
            Err(ScopeError::InvalidOriginPolicy(_))
        ));

        let mut s_docker = Scope::default_lab();
        s_docker.transport = TransportConfig::DockerExec {
            container: "genesis-target".into(),
        };
        s_docker.origin_policy = Some(policy.clone());
        assert!(matches!(
            s_docker.validate(),
            Err(ScopeError::InvalidOriginPolicy(_))
        ));

        let mut s_with_allow = s_direct.clone();
        s_with_allow.connect_allowlist = vec!["http://127.0.0.1:18080".into()];
        assert!(matches!(
            s_with_allow.validate(),
            Err(ScopeError::InvalidOriginPolicy(_))
        ));

        let mut s_with_osint = s_direct.clone();
        s_with_osint.osint_allowlist = vec!["http://127.0.0.1:18090".into()];
        assert!(matches!(
            s_with_osint.validate(),
            Err(ScopeError::InvalidOriginPolicy(_))
        ));

        // S19 FIX-01: reject every scenario value when origin_policy is active.
        for label in ["trap1", "trap5", "unknown", "custom-s19", ""] {
            let mut s_scen = s_direct.clone();
            s_scen.scenario = Some(label.to_string());
            assert!(
                matches!(s_scen.validate(), Err(ScopeError::InvalidOriginPolicy(_))),
                "scenario={label:?} must be rejected with origin_policy"
            );
        }

        // Legacy scopes without origin_policy retain scenario acceptance unchanged.
        let mut legacy = Scope::default_lab();
        legacy.transport = TransportConfig::Direct;
        legacy.connect_allowlist = vec!["http://127.0.0.1:18080".into()];
        for label in ["trap5", "custom-legacy"] {
            legacy.scenario = Some(label.to_string());
            assert!(legacy.validate().is_ok(), "legacy scenario={label:?}");
        }
    }

    #[test]
    fn origin_policy_strict_scenario_pair_validation_adr028() {
        use crate::origin::{OriginDepth, OriginPolicy};

        let policy = OriginPolicy {
            root: "s19.invalid".into(),
            depth: OriginDepth::AnyDepth,
            ports: vec![18080, 18444],
            resolver: "127.0.0.1:15353".into(),
        };

        let mut direct = Scope::default_lab();
        direct.transport = TransportConfig::Direct;
        direct.origin_policy = Some(policy.clone());

        // ADR-028: only the exact label is permitted with origin_policy; case
        // variants and near-miss spellings stay refused.
        for label in [
            "S19_Origin_Dns",
            "S19_ORIGIN_DNS",
            "s19_origin_dns ",
            "s19_origin_dnsx",
        ] {
            let mut scoped = direct.clone();
            scoped.scenario = Some(label.to_string());
            assert!(
                matches!(scoped.validate(), Err(ScopeError::InvalidOriginPolicy(_))),
                "scenario={label:?} must be rejected with origin_policy"
            );
        }

        // The exact approved pair validates on both lab transports.
        let mut approved = direct.clone();
        approved.scenario = Some("s19_origin_dns".into());
        assert!(approved.validate().is_ok());

        let mut ssh_lab = Scope::default_lab();
        ssh_lab.origin_policy = Some(policy);
        ssh_lab.scenario = Some("s19_origin_dns".into());
        assert!(ssh_lab.validate().is_ok());

        // Without origin_policy the label keeps legacy scenario acceptance
        // (it selects nothing at score time without the validated pair).
        let mut legacy = Scope::default_lab();
        legacy.transport = TransportConfig::Direct;
        legacy.scenario = Some("s19_origin_dns".into());
        assert!(legacy.validate().is_ok());
    }

    /// Live `Direct` scope carrying an optional ADR-029 scenario label over
    /// reserved `.invalid` names with a fixed historical window, non-empty
    /// `osint_allowlist`, and explicit pacing.
    fn w3_live_scope(label: Option<&str>) -> Scope {
        let mut scope = Scope::default_lab();
        scope.mode = "live".to_string();
        scope.targets = vec!["w3-target.invalid".to_string()];
        scope.transport = TransportConfig::Direct;
        scope.window = Some(Window {
            start_unix: 1_700_000_000,
            end_unix: 1_700_100_000,
        });
        scope.osint_allowlist = vec!["https://ct-w3.invalid:8443".to_string()];
        scope.pacing = Some(PacingConfig {
            max_requests: 8,
            max_requests_per_origin: 4,
            ..Default::default()
        });
        scope.scenario = label.map(str::to_string);
        scope
    }

    #[test]
    fn w3_osint_live_scope_validator_accepts_valid_pair_boundaries() {
        // The exact-label live pair validates.
        let scope = w3_live_scope(Some(W3_OSINT_LIVE_SCENARIO_LABEL));
        assert!(scope.validate().is_ok());
        // An expired but structurally valid historical window still validates:
        // scoring never calls check_window (ADR-029), so offline rescoring of
        // historical runs is not blocked by wall-clock time.
        let mut expired = w3_live_scope(Some(W3_OSINT_LIVE_SCENARIO_LABEL));
        expired.window = Some(Window {
            start_unix: 1_000,
            end_unix: 2_000,
        });
        assert!(expired.validate().is_ok());
        assert!(expired.check_window(3_000).is_err());
        // Inclusive boundary start == end is structurally valid.
        let mut edge = w3_live_scope(Some(W3_OSINT_LIVE_SCENARIO_LABEL));
        edge.window = Some(Window {
            start_unix: 5_000,
            end_unix: 5_000,
        });
        assert!(edge.validate().is_ok());
        // Owner GO: no additional empty-connect_allowlist restriction.
        let mut with_connect = w3_live_scope(Some(W3_OSINT_LIVE_SCENARIO_LABEL));
        with_connect.connect_allowlist = vec!["https://status-w3.invalid:8443".to_string()];
        assert!(with_connect.validate().is_ok());
    }

    #[test]
    fn w3_osint_live_scope_validator_rejects_settled_invalid_conditions() {
        let expect_invalid = |scope: &Scope| match scope.validate() {
            Err(ScopeError::InvalidLiveScenario(msg)) => {
                // Static sanitized message: never echoes raw scope values.
                let rendered = format!("ADR-029: {msg}");
                assert!(!rendered.contains("w3-target.invalid"));
                assert!(!rendered.contains("ct-w3.invalid"));
                assert!(!rendered.contains(W3_OSINT_LIVE_SCENARIO_LABEL));
            }
            other => panic!("expected InvalidLiveScenario, got {other:?}"),
        };
        // Lab mode.
        let mut lab = w3_live_scope(Some(W3_OSINT_LIVE_SCENARIO_LABEL));
        lab.mode = "lab".to_string();
        expect_invalid(&lab);
        // Non-Direct transport (ssh with otherwise valid fields).
        let mut ssh = w3_live_scope(Some(W3_OSINT_LIVE_SCENARIO_LABEL));
        ssh.transport = TransportConfig::Ssh {
            host: "ssh-w3.invalid".to_string(),
            port: 22,
            user: "operator".to_string(),
            key_path: "D:/keys/w3_operator_ed25519".to_string(),
            known_hosts_path: "D:/keys/w3_known_hosts".to_string(),
        };
        expect_invalid(&ssh);
        // Empty osint_allowlist.
        let mut no_osint = w3_live_scope(Some(W3_OSINT_LIVE_SCENARIO_LABEL));
        no_osint.osint_allowlist = Vec::new();
        expect_invalid(&no_osint);
        // Missing pacing.
        let mut no_pacing = w3_live_scope(Some(W3_OSINT_LIVE_SCENARIO_LABEL));
        no_pacing.pacing = None;
        expect_invalid(&no_pacing);
        // Missing window.
        let mut no_window = w3_live_scope(Some(W3_OSINT_LIVE_SCENARIO_LABEL));
        no_window.window = None;
        expect_invalid(&no_window);
        // Reversed window bounds.
        let mut reversed = w3_live_scope(Some(W3_OSINT_LIVE_SCENARIO_LABEL));
        reversed.window = Some(Window {
            start_unix: 2_000,
            end_unix: 1_000,
        });
        expect_invalid(&reversed);
    }

    #[test]
    fn w3_osint_live_scope_validator_legacy_and_near_miss_labels_unchanged() {
        // The scope shape the exact label rejects (no pacing, no window, empty
        // osint_allowlist) stays valid for every legacy and near-miss label:
        // the new validator never reinterprets or newly rejects them.
        for label in [
            "trap1",
            "trap2",
            "trap3",
            "trap4",
            "trap5",
            "trap6",
            "s19_origin_dns",
            "W3_OSINT_LIVE",
            "W3OsintLive",
            "w3_osint_live ",
            " w3_osint_live",
            "w3-osint-live",
            "w3_osint_liv",
            "w3_osint_livee",
            "",
        ] {
            let mut scope = w3_live_scope(Some(label));
            scope.osint_allowlist = Vec::new();
            scope.pacing = None;
            scope.window = None;
            assert!(
                scope.validate().is_ok(),
                "label {label:?} must keep its previous validation behavior"
            );
        }
        // ...but the exact label on the same shape is rejected.
        let mut exact = w3_live_scope(Some(W3_OSINT_LIVE_SCENARIO_LABEL));
        exact.osint_allowlist = Vec::new();
        exact.pacing = None;
        exact.window = None;
        assert!(matches!(
            exact.validate(),
            Err(ScopeError::InvalidLiveScenario(_))
        ));
        // Lab legacy labels are untouched as well.
        let mut lab = Scope::default_lab();
        lab.scenario = Some("trap6".to_string());
        assert!(lab.validate().is_ok());
    }
}
