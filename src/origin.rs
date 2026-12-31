//! Lab origin policy, canonical name/IP normalization, process-local DNS
//! binding table, and generic exec IP-argument gate (S19 / ADR-027).
//!
//! Leaf module: must not import `scope`, `url`, `connect`, `reasoner`, or `main`.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::ops::Range;

use hickory_proto::rr::Name;
use serde::{Deserialize, Serialize};

/// Shared decimal and hexadecimal integer threshold for Section 4.4 exec
/// argument ambiguity (`0x1000000` == `16_777_216`). Values strictly below
/// this boundary are ordinary numeric arguments; values at or above it (or
/// overflowing `u64`) refuse as `S19_EXEC_IP_AMBIGUOUS`.
pub const EXEC_NUMERIC_IP_THRESHOLD: u64 = 16_777_216;

/// Allowed hostname label depth under `OriginPolicy.root`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginDepth {
    /// Exact root only.
    RootOnly,
    /// Root plus exactly one leading label.
    OneLevel,
    /// Root plus any number of leading labels (0 or more).
    AnyDepth,
}

impl OriginDepth {
    /// Canonical lowercase `snake_case` representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RootOnly => "root_only",
            Self::OneLevel => "one_level",
            Self::AnyDepth => "any_depth",
        }
    }
}

/// Deterministic lab-only origin policy and explicit DNS resolver (ADR-027).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginPolicy {
    pub root: String,
    pub depth: OriginDepth,
    pub ports: Vec<u16>,
    pub resolver: String,
}

/// Errors produced by S19 origin normalization, policy checks, DNS bindings,
/// and the generic exec IP-argument gate.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OriginError {
    #[error("S19_POLICY_INVALID: {0}")]
    InvalidPolicy(String),
    #[error("S19_HOSTNAME_INVALID: {0}")]
    InvalidHostname(String),
    #[error("S19_ORIGIN_OUT_OF_SCOPE: host '{host}' is not under root '{root}'")]
    OutOfScope { host: String, root: String },
    #[error("S19_ORIGIN_DEPTH_EXCEEDED: host '{host}' violates depth '{depth}' for root '{root}'")]
    DepthMismatch {
        host: String,
        root: String,
        depth: &'static str,
    },
    #[error("S19_PORT_NOT_ALLOWED: port {port} is not allowed by origin_policy")]
    PortNotAllowed { port: u16 },
    #[error("S19_UNBOUND_IP: ip {ip} has no active DNS binding")]
    UnboundIp { ip: Ipv4Addr },
    #[error("S19_BINDING_EXPIRED: DNS binding for ip {ip} has expired")]
    BindingExpired { ip: Ipv4Addr },
    #[error("S19_AMBIGUOUS_BINDING: ip {ip} matches {count} active logical hostnames")]
    AmbiguousBinding { ip: Ipv4Addr, count: usize },
    #[error(
        "S19_EXEC_MIXED_ORIGIN: argv binds to multiple logical hostnames ('{first}', '{second}')"
    )]
    MixedOriginBinding { first: String, second: String },
    #[error("S19_EXEC_IP_UNSUPPORTED: {0}")]
    ExecIpUnsupported(String),
    #[error("S19_EXEC_IP_AMBIGUOUS: {0}")]
    ExecIpAmbiguous(String),
    #[error("S19_BINDING_INVALID: {0}")]
    InvalidBinding(String),
}

/// True when `raw` represents an IPv4 or IPv6 literal (including bracketed
/// IPv6, IPv4-mapped IPv6, trailing dots, and shorthand/octal/hex IPv4 forms).
#[must_use]
pub fn is_ip_literal(raw: &str) -> bool {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return false;
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let without_zone = unbracketed
        .split_once('%')
        .map_or(unbracketed, |(addr, _)| addr);
    if without_zone.parse::<IpAddr>().is_ok() {
        return true;
    }
    if without_zone.contains(':') {
        return true;
    }
    let labels: Vec<&str> = without_zone.split('.').collect();
    (1..=4).contains(&labels.len()) && labels.iter().all(|l| is_numeric_ipv4_label(l))
}

fn is_numeric_ipv4_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if let Some(hex) = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
    {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    label.bytes().all(|b| b.is_ascii_digit())
}

/// Canonical whole-string IP address parser shared across scope, URL, and exec
/// checks (single source of truth).
///
/// Recognizes standard IPv4/IPv6 (including bracketed IPv6, IPv4-mapped IPv6,
/// and optional single trailing dot) plus POSIX `inet_aton` numeric, hex,
/// octal, and shortened 1..=4 part IPv4 forms.
#[must_use]
pub fn parse_canonical_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.ends_with("..") {
        return None;
    }
    let no_dot = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if no_dot.is_empty() {
        return None;
    }
    let bracketed = no_dot.starts_with('[') || no_dot.ends_with(']');
    let unbracketed = if bracketed {
        no_dot.strip_prefix('[')?.strip_suffix(']')?
    } else {
        no_dot
    };
    let without_zone = if unbracketed.contains(':') {
        unbracketed
            .split_once('%')
            .map_or(unbracketed, |(addr, _)| addr)
    } else {
        unbracketed
    };
    if let Ok(ip) = without_zone.parse::<IpAddr>() {
        if bracketed && !matches!(ip, IpAddr::V6(_)) {
            return None;
        }
        return Some(ip);
    }
    if bracketed || without_zone.contains(':') {
        return None;
    }
    parse_inet_aton_ipv4(without_zone).map(IpAddr::V4)
}

fn parse_inet_aton_part(part: &str) -> Option<u64> {
    if part.is_empty() {
        return None;
    }
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        return u64::from_str_radix(hex, 16).ok();
    }
    if part.len() > 1 && part.starts_with('0') {
        if !part.bytes().all(|b| matches!(b, b'0'..=b'7')) {
            return None;
        }
        return u64::from_str_radix(part, 8).ok();
    }
    if !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse::<u64>().ok()
}

fn parse_inet_aton_ipv4(raw: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = raw.split('.').collect();
    if !(1..=4).contains(&parts.len()) {
        return None;
    }
    let mut vals = [0u64; 4];
    for (idx, part) in parts.iter().enumerate() {
        vals[idx] = parse_inet_aton_part(part)?;
    }
    let combined: u32 = match parts.len() {
        1 => u32::try_from(vals[0]).ok()?,
        2 => {
            if vals[0] > 0xff || vals[1] > 0x00ff_ffff {
                return None;
            }
            (u32::try_from(vals[0]).ok()? << 24) | u32::try_from(vals[1]).ok()?
        }
        3 => {
            if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff {
                return None;
            }
            (u32::try_from(vals[0]).ok()? << 24)
                | (u32::try_from(vals[1]).ok()? << 16)
                | u32::try_from(vals[2]).ok()?
        }
        4 => {
            if vals.iter().any(|&v| v > 0xff) {
                return None;
            }
            (u32::try_from(vals[0]).ok()? << 24)
                | (u32::try_from(vals[1]).ok()? << 16)
                | (u32::try_from(vals[2]).ok()? << 8)
                | u32::try_from(vals[3]).ok()?
        }
        _ => return None,
    };
    Some(Ipv4Addr::from(combined))
}

/// Strict canonical 4-decimal-octet IPv4 validator for Section 4.4 Rule #1,
/// canonicalizing valid candidates through the shared [`parse_canonical_ip`].
#[must_use]
fn parse_strict_exec_ipv4(candidate: &str) -> Option<Ipv4Addr> {
    let mut count = 0usize;
    for octet in candidate.split('.') {
        count += 1;
        if count > 4
            || octet.is_empty()
            || octet.len() > 3
            || !octet.bytes().all(|b| b.is_ascii_digit())
            || (octet.len() > 1 && octet.starts_with('0'))
        {
            return None;
        }
        if octet.parse::<u8>().is_err() {
            return None;
        }
    }
    if count != 4 {
        return None;
    }
    match parse_canonical_ip(candidate) {
        Some(IpAddr::V4(v4)) => Some(v4),
        _ => None,
    }
}

/// Normalize a hostname with `hickory-proto` (`Name::from_utf8` + `to_ascii`):
/// IDNA/punycode conversion, ASCII lowercase, and removal of one optional
/// trailing root dot. Rejects empty interior labels, invalid IDNA/STD3 names,
/// and IP literals.
///
/// # Errors
/// Returns `OriginError::InvalidHostname`.
pub fn normalize_hostname(raw: &str) -> Result<String, OriginError> {
    if raw.is_empty()
        || raw.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '@' | '/' | ':' | '[' | ']')
        })
    {
        return Err(OriginError::InvalidHostname(
            "hostname contains empty, whitespace, control, or delimiter characters".into(),
        ));
    }
    if raw.starts_with('.') || raw.contains("..") {
        return Err(OriginError::InvalidHostname(
            "hostname contains empty interior or leading label".into(),
        ));
    }
    let stripped = raw.strip_suffix('.').unwrap_or(raw);
    if stripped.is_empty() {
        return Err(OriginError::InvalidHostname("empty hostname".into()));
    }
    if is_ip_literal(stripped) {
        return Err(OriginError::InvalidHostname(
            "IP literal is not a hostname".into(),
        ));
    }
    let parsed = Name::from_utf8(stripped)
        .map_err(|e| OriginError::InvalidHostname(format!("IDNA/DNS name parse failed: {e}")))?;
    let ascii = parsed.to_ascii();
    let canonical = ascii
        .strip_suffix('.')
        .unwrap_or(&ascii)
        .to_ascii_lowercase();
    if canonical.is_empty() || canonical.len() > 253 {
        return Err(OriginError::InvalidHostname(
            "normalized hostname length out of range".into(),
        ));
    }
    for label in canonical.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(OriginError::InvalidHostname(
                "hostname failed STD3 label validation".into(),
            ));
        }
    }
    if is_ip_literal(&canonical) {
        return Err(OriginError::InvalidHostname(
            "normalized hostname resolved to IP literal".into(),
        ));
    }
    Ok(canonical)
}

impl OriginPolicy {
    /// Validate policy syntax and lab-only loopback IPv4 resolver bounds.
    ///
    /// # Errors
    /// Returns `OriginError::InvalidPolicy` or `OriginError::InvalidHostname`.
    pub fn validate(&self) -> Result<(), OriginError> {
        let _ = self.normalized_root()?;
        if self.ports.is_empty() {
            return Err(OriginError::InvalidPolicy(
                "origin_policy.ports must not be empty".into(),
            ));
        }
        let mut seen = BTreeSet::new();
        for &port in &self.ports {
            if port == 0 {
                return Err(OriginError::InvalidPolicy(
                    "origin_policy.ports must not contain port 0".into(),
                ));
            }
            if !seen.insert(port) {
                return Err(OriginError::InvalidPolicy(format!(
                    "origin_policy.ports contains duplicate port {port}"
                )));
            }
        }
        let _ = self.resolver_addr()?;
        Ok(())
    }

    /// Return the normalized lowercase ASCII root hostname.
    ///
    /// # Errors
    /// Returns `OriginError::InvalidHostname`.
    pub fn normalized_root(&self) -> Result<String, OriginError> {
        normalize_hostname(&self.root)
    }

    /// Parse and validate the explicit IPv4 loopback resolver address.
    ///
    /// # Errors
    /// Returns `OriginError::InvalidPolicy` if not a valid `127.0.0.0/8:port` IPv4 socket address.
    pub fn resolver_addr(&self) -> Result<SocketAddrV4, OriginError> {
        let trimmed = self.resolver.trim();
        let addr: SocketAddrV4 = trimmed.parse().map_err(|_| {
            OriginError::InvalidPolicy(
                "origin_policy.resolver must be an explicit IPv4 loopback SocketAddr (127.0.0.0/8:port)"
                    .into(),
            )
        })?;
        if !addr.ip().is_loopback() || addr.port() == 0 {
            return Err(OriginError::InvalidPolicy(
                "origin_policy.resolver must be a non-zero port on IPv4 loopback 127.0.0.0/8"
                    .into(),
            ));
        }
        Ok(addr)
    }

    /// True when `port` is explicitly permitted by `self.ports`.
    #[must_use]
    pub fn allows_port(&self, port: u16) -> bool {
        port > 0 && self.ports.contains(&port)
    }

    /// True when `hostname` normalizes under `self.root` on whole labels
    /// (independent of `self.depth`), e.g. for third-party NS checks.
    ///
    /// # Errors
    /// Returns `OriginError::InvalidHostname`.
    pub fn is_same_root(&self, hostname: &str) -> Result<bool, OriginError> {
        let norm_root = self.normalized_root()?;
        let norm_host = normalize_hostname(hostname)?;
        let root_labels: Vec<&str> = norm_root.split('.').collect();
        let host_labels: Vec<&str> = norm_host.split('.').collect();
        Ok(host_labels.len() >= root_labels.len()
            && host_labels[host_labels.len() - root_labels.len()..] == root_labels[..])
    }

    /// Normalize `hostname` and check both whole-label root membership and
    /// configured `depth`.
    ///
    /// # Errors
    /// Returns `OriginError::InvalidHostname`, `OriginError::OutOfScope`, or
    /// `OriginError::DepthMismatch`.
    pub fn matches_hostname(&self, hostname: &str) -> Result<String, OriginError> {
        let norm_root = self.normalized_root()?;
        let norm_host = normalize_hostname(hostname)?;
        let root_labels: Vec<&str> = norm_root.split('.').collect();
        let host_labels: Vec<&str> = norm_host.split('.').collect();
        if host_labels.len() < root_labels.len()
            || host_labels[host_labels.len() - root_labels.len()..] != root_labels[..]
        {
            return Err(OriginError::OutOfScope {
                host: norm_host,
                root: norm_root,
            });
        }
        let extra = host_labels.len() - root_labels.len();
        let depth_ok = match self.depth {
            OriginDepth::RootOnly => extra == 0,
            OriginDepth::OneLevel => extra == 1,
            OriginDepth::AnyDepth => true,
        };
        if !depth_ok {
            return Err(OriginError::DepthMismatch {
                host: norm_host,
                root: norm_root,
                depth: self.depth.as_str(),
            });
        }
        Ok(norm_host)
    }
}

/// One process-local DNS binding entry tying an originally requested logical
/// hostname to a resolved IPv4 address and its audited DNS evidence ids.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginBinding {
    pub logical_hostname: String,
    pub ip: Ipv4Addr,
    pub evidence_ids: Vec<String>,
    pub resolver: SocketAddrV4,
    pub observed_at_unix: u64,
    pub expires_at_unix: u64,
}

impl OriginBinding {
    /// Compute the deterministic expiry timestamp (exclusive upper bound) from
    /// observation time, effective DNS TTL, and optional inclusive owner window end.
    ///
    /// Returns `None` when `ttl == 0` or the resulting expiry is not strictly
    /// after `observed_at_unix`.
    #[must_use]
    pub fn compute_expiry(
        observed_at_unix: u64,
        ttl: u32,
        window_end_unix: Option<u64>,
    ) -> Option<u64> {
        if ttl == 0 {
            return None;
        }
        let ttl_expiry = observed_at_unix.saturating_add(u64::from(ttl));
        let expiry = match window_end_unix {
            Some(end) => ttl_expiry.min(end.saturating_add(1)),
            None => ttl_expiry,
        };
        (expiry > observed_at_unix).then_some(expiry)
    }

    /// True when this binding has not yet expired at `now_unix`.
    #[must_use]
    pub const fn is_active(&self, now_unix: u64) -> bool {
        now_unix < self.expires_at_unix
    }
}

/// Process-local DNS binding table owned by one `genesis run` context.
///
/// Never persisted, never global, and never reconstructed from `audit.jsonl` or
/// `state.jsonl` across processes.
#[derive(Debug, Default)]
pub struct OriginBindingTable {
    bindings: Vec<OriginBinding>,
    #[cfg(test)]
    lookup_count: std::cell::Cell<usize>,
}

impl OriginBindingTable {
    /// Create a fresh empty binding table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or refresh one audited binding.
    ///
    /// Rejects unaudited bindings (empty `evidence_ids`), invalid hostnames, or
    /// zero/non-positive lifetimes.
    ///
    /// # Errors
    /// Returns `OriginError::InvalidBinding` or `OriginError::InvalidHostname`.
    pub fn insert(&mut self, mut binding: OriginBinding) -> Result<(), OriginError> {
        if binding.evidence_ids.is_empty() || binding.evidence_ids.iter().any(String::is_empty) {
            return Err(OriginError::InvalidBinding(
                "cannot insert binding without audited DNS evidence ids".into(),
            ));
        }
        if binding.expires_at_unix <= binding.observed_at_unix {
            return Err(OriginError::InvalidBinding(
                "cannot insert binding with zero or expired lifetime".into(),
            ));
        }
        binding.logical_hostname = normalize_hostname(&binding.logical_hostname)?;
        if let Some(existing) = self
            .bindings
            .iter_mut()
            .find(|b| b.logical_hostname == binding.logical_hostname && b.ip == binding.ip)
        {
            *existing = binding;
        } else {
            self.bindings.push(binding);
        }
        Ok(())
    }

    /// Look up the unique active logical hostname binding for `ip` at `now_unix`.
    ///
    /// - Zero matching bindings ever recorded -> `UnboundIp`.
    /// - Matching bindings exist, all expired at `now_unix` -> `BindingExpired`.
    /// - Two or more distinct unexpired logical hostnames match `ip` -> `AmbiguousBinding`.
    /// - Exactly one distinct unexpired logical hostname matches `ip` -> `Ok(&OriginBinding)`.
    ///
    /// # Errors
    /// Returns `UnboundIp`, `BindingExpired`, or `AmbiguousBinding`.
    pub fn lookup_ipv4(&self, ip: Ipv4Addr, now_unix: u64) -> Result<&OriginBinding, OriginError> {
        #[cfg(test)]
        self.lookup_count.set(self.lookup_count.get() + 1);

        let mut saw_any = false;
        let mut active: Vec<&OriginBinding> = Vec::new();
        for binding in &self.bindings {
            if binding.ip == ip {
                saw_any = true;
                if binding.is_active(now_unix) {
                    active.push(binding);
                }
            }
        }
        if !saw_any {
            return Err(OriginError::UnboundIp { ip });
        }
        if active.is_empty() {
            return Err(OriginError::BindingExpired { ip });
        }
        let mut distinct_hosts = BTreeSet::new();
        for b in &active {
            distinct_hosts.insert(b.logical_hostname.as_str());
        }
        if distinct_hosts.len() > 1 {
            return Err(OriginError::AmbiguousBinding {
                ip,
                count: distinct_hosts.len(),
            });
        }
        Ok(active[0])
    }

    /// Number of stored binding entries (for diagnostics/tests).
    #[must_use]
    pub fn len(&self) -> usize {
        self.bindings.len()
    }

    /// True when no bindings have been recorded in this process.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bindings.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn lookup_count(&self) -> usize {
        self.lookup_count.get()
    }
}

/// Verified binding summary returned when an exec argv contained one or more
/// bound IPv4 literals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecIpBindingCheck {
    pub logical_hostname: String,
    pub evidence_ids: Vec<String>,
}

/// Generic S19 exec-argument IP gate (Section 4.4).
///
/// Inspects every argv element, including `program`, without selecting binary
/// names or argument positions. Returns `Ok(None)` without querying `table`
/// when no lexical IP candidate is present.
///
/// # Errors
/// Returns `OriginError` (`S19_EXEC_IP_UNSUPPORTED`, `S19_EXEC_IP_AMBIGUOUS`,
/// `S19_UNBOUND_IP`, `S19_BINDING_EXPIRED`, `S19_AMBIGUOUS_BINDING`,
/// `S19_EXEC_MIXED_ORIGIN`, `S19_PORT_NOT_ALLOWED`, or policy errors).
pub fn check_exec_argv(
    policy: &OriginPolicy,
    table: &OriginBindingTable,
    program: &str,
    args: &[String],
    now_unix: u64,
) -> Result<Option<ExecIpBindingCheck>, OriginError> {
    let mut extracted: Vec<(Ipv4Addr, Option<u16>)> = Vec::new();
    for elem in std::iter::once(program).chain(args.iter().map(String::as_str)) {
        scan_exec_element(elem, &mut extracted)?;
    }
    if extracted.is_empty() {
        return Ok(None);
    }

    let mut bound_host: Option<String> = None;
    let mut evidence_ids: Vec<String> = Vec::new();
    for (ip, opt_port) in extracted {
        if let Some(port) = opt_port
            && !policy.allows_port(port)
        {
            return Err(OriginError::PortNotAllowed { port });
        }
        let binding = table.lookup_ipv4(ip, now_unix)?;
        let _ = policy.matches_hostname(&binding.logical_hostname)?;
        if let Some(existing) = &bound_host {
            if *existing != binding.logical_hostname {
                return Err(OriginError::MixedOriginBinding {
                    first: existing.clone(),
                    second: binding.logical_hostname.clone(),
                });
            }
        } else {
            bound_host = Some(binding.logical_hostname.clone());
        }
        for id in &binding.evidence_ids {
            if !evidence_ids.contains(id) {
                evidence_ids.push(id.clone());
            }
        }
    }
    Ok(bound_host.map(|logical_hostname| ExecIpBindingCheck {
        logical_hostname,
        evidence_ids,
    }))
}

fn scan_exec_element(
    elem: &str,
    out_ipv4: &mut Vec<(Ipv4Addr, Option<u16>)>,
) -> Result<(), OriginError> {
    // Rule #2a: whole-element IPv6 / IPv4-mapped check via shared parser,
    // bracketed IP literals, and bounded colon heuristic (`::` or >= 6 colons).
    check_bracketed_and_ipv6_candidates(elem)?;

    // Rule #1: bounded dotted candidates with asymmetric left (not alnum, not '.')
    // and right (not alnum) boundaries. Track valid dotted + optional `:port`
    // spans so Rule #2b excludes them from bare hex/decimal checks.
    let excluded = scan_dotted_candidates(elem, out_ipv4)?;

    // Rule #2b: bounded non-dotted hex (`0x`/`0X`) and bare decimal integer
    // candidates outside excluded valid dotted+port spans.
    check_hex_and_decimal_candidates(elem, &excluded)?;

    Ok(())
}

fn is_left_symmetric_bounded(bytes: &[u8], start: usize) -> bool {
    start == 0 || !bytes[start - 1].is_ascii_alphanumeric()
}

fn is_right_symmetric_bounded(bytes: &[u8], end: usize) -> bool {
    end >= bytes.len() || !bytes[end].is_ascii_alphanumeric()
}

fn is_left_dotted_bounded(bytes: &[u8], start: usize) -> bool {
    start == 0 || (!bytes[start - 1].is_ascii_alphanumeric() && bytes[start - 1] != b'.')
}

fn check_bracketed_and_ipv6_candidates(elem: &str) -> Result<(), OriginError> {
    if matches!(parse_canonical_ip(elem), Some(IpAddr::V6(_))) {
        return Err(OriginError::ExecIpUnsupported(
            "IPv6 or IPv4-mapped literal is unsupported".into(),
        ));
    }

    // Refuse bracketed IP literals anywhere in the element (e.g. `[::1]`,
    // `http://[::1]:8080/`, `[127.0.0.1]`).
    let bytes = elem.as_bytes();
    let mut pos = 0;
    while pos < bytes.len() {
        if bytes[pos] == b'['
            && let Some(rel_close) = elem[pos + 1..].find(']')
        {
            let inner = &elem[pos + 1..pos + 1 + rel_close];
            let looks_like_ip = !inner.is_empty()
                && (parse_canonical_ip(inner).is_some()
                    || parse_canonical_ip(&format!("[{inner}]")).is_some()
                    || inner.contains(':')
                    || inner
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() || matches!(b, b'.' | b'x' | b'X')));
            if looks_like_ip {
                return Err(OriginError::ExecIpUnsupported(
                    "bracketed IP literal is unsupported".into(),
                ));
            }
            pos = pos + 2 + rel_close;
            continue;
        }
        pos += 1;
    }

    // Bounded maximal run containing only ASCII hex digits, dots, and colons:
    // colon candidate only when it contains `::` or at least 6 `:` characters,
    // or is recognized by the shared IP parser as IPv6/IPv4-mapped.
    let mut i = 0;
    while i < bytes.len() {
        if is_colon_run_byte(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_colon_run_byte(bytes[i]) {
                i += 1;
            }
            let end = i;
            if is_left_symmetric_bounded(bytes, start) && is_right_symmetric_bounded(bytes, end) {
                let run = &elem[start..end];
                let colon_count = run.bytes().filter(|&b| b == b':').count();
                if run.contains("::")
                    || colon_count >= 6
                    || matches!(parse_canonical_ip(run), Some(IpAddr::V6(_)))
                {
                    return Err(OriginError::ExecIpUnsupported(
                        "IPv6 or colon-form IP literal is unsupported".into(),
                    ));
                }
            }
        } else {
            i += 1;
        }
    }
    Ok(())
}

const fn is_colon_run_byte(b: u8) -> bool {
    b.is_ascii_hexdigit() || b == b'.' || b == b':'
}

const fn is_dotted_run_byte(b: u8) -> bool {
    b.is_ascii_hexdigit() || matches!(b, b'.' | b'x' | b'X')
}

fn scan_dotted_candidates(
    elem: &str,
    out_ipv4: &mut Vec<(Ipv4Addr, Option<u16>)>,
) -> Result<Vec<Range<usize>>, OriginError> {
    let bytes = elem.as_bytes();
    let mut excluded: Vec<Range<usize>> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            let mut j = i;
            let mut has_dot = false;
            while j < bytes.len() && is_dotted_run_byte(bytes[j]) {
                if bytes[j] == b'.' {
                    has_dot = true;
                }
                j += 1;
            }
            if !has_dot {
                i = j;
                continue;
            }
            let end = j;
            if !is_left_dotted_bounded(bytes, start) || !is_right_symmetric_bounded(bytes, end) {
                i = end;
                continue;
            }
            let candidate = &elem[start..end];
            let Some(ip) = parse_strict_exec_ipv4(candidate) else {
                return Err(OriginError::ExecIpUnsupported(
                    "noncanonical or unsupported dotted IP candidate".into(),
                ));
            };
            let (opt_port, span_end) = parse_optional_port_suffix(elem, end)?;
            out_ipv4.push((ip, opt_port));
            excluded.push(start..span_end);
            i = span_end;
        } else {
            i += 1;
        }
    }
    Ok(excluded)
}

fn parse_optional_port_suffix(elem: &str, end: usize) -> Result<(Option<u16>, usize), OriginError> {
    let bytes = elem.as_bytes();
    if bytes.get(end) != Some(&b':') {
        return Ok((None, end));
    }
    let port_start = end + 1;
    if !bytes.get(port_start).is_some_and(u8::is_ascii_digit) {
        return Ok((None, end));
    }
    let mut port_end = port_start;
    while port_end < bytes.len() && bytes[port_end].is_ascii_digit() {
        port_end += 1;
    }
    if !is_right_symmetric_bounded(bytes, port_end) {
        return Ok((None, end));
    }
    let port_str = &elem[port_start..port_end];
    let port = port_str
        .parse::<u16>()
        .map_err(|_| OriginError::PortNotAllowed { port: 0 })?;
    if port == 0 {
        return Err(OriginError::PortNotAllowed { port: 0 });
    }
    Ok((Some(port), port_end))
}

fn overlaps_excluded(range: &Range<usize>, excluded: &[Range<usize>]) -> bool {
    excluded
        .iter()
        .any(|ex| range.start < ex.end && ex.start < range.end)
}

fn check_hex_and_decimal_candidates(
    elem: &str,
    excluded: &[Range<usize>],
) -> Result<(), OriginError> {
    let bytes = elem.as_bytes();
    let mut hex_spans: Vec<Range<usize>> = Vec::new();

    // Bounded non-dotted `0x`/`0X` hexadecimal integer candidates.
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'0'
            && matches!(bytes[i + 1], b'x' | b'X')
            && bytes[i + 2].is_ascii_hexdigit()
        {
            let start = i;
            let mut end = i + 2;
            while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
                end += 1;
            }
            let span = start..end;
            if is_left_symmetric_bounded(bytes, start)
                && is_right_symmetric_bounded(bytes, end)
                && !overlaps_excluded(&span, excluded)
            {
                let digits = &elem[start + 2..end];
                let val = u64::from_str_radix(digits, 16);
                if !matches!(val, Ok(v) if v < EXEC_NUMERIC_IP_THRESHOLD) {
                    return Err(OriginError::ExecIpAmbiguous(
                        "hexadecimal integer candidate at or above 0x1000000 or overflowing".into(),
                    ));
                }
                hex_spans.push(span);
            }
            i = end;
        } else {
            i += 1;
        }
    }

    // Bounded maximal ASCII decimal digit runs outside excluded dotted+port
    // and hex spans.
    let mut j = 0;
    while j < bytes.len() {
        if bytes[j].is_ascii_digit() {
            let start = j;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            let end = j;
            let span = start..end;
            if is_left_symmetric_bounded(bytes, start)
                && is_right_symmetric_bounded(bytes, end)
                && !overlaps_excluded(&span, excluded)
                && !overlaps_excluded(&span, &hex_spans)
            {
                let digits = &elem[start..end];
                let val = digits.parse::<u64>();
                if !matches!(val, Ok(v) if v < EXEC_NUMERIC_IP_THRESHOLD) {
                    return Err(OriginError::ExecIpAmbiguous(
                        "decimal integer candidate at or above 16777216 or overflowing".into(),
                    ));
                }
            }
        } else {
            j += 1;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_policy(depth: OriginDepth) -> OriginPolicy {
        OriginPolicy {
            root: "s19.invalid".into(),
            depth,
            ports: vec![8080, 18080, 18444],
            resolver: "127.0.0.1:15353".into(),
        }
    }

    fn bound_table(host: &str, ip: Ipv4Addr, observed: u64, ttl: u32) -> OriginBindingTable {
        let mut table = OriginBindingTable::new();
        table
            .insert(OriginBinding {
                logical_hostname: host.into(),
                ip,
                evidence_ids: vec!["e2".into()],
                resolver: "127.0.0.1:15353".parse().unwrap(),
                observed_at_unix: observed,
                expires_at_unix: OriginBinding::compute_expiry(observed, ttl, None).unwrap(),
            })
            .unwrap();
        table
    }

    #[test]
    fn hostname_normalization_depth_modes_and_lookalikes() {
        assert_eq!(
            normalize_hostname("API.S19.INVALID.").unwrap(),
            "api.s19.invalid"
        );
        assert_eq!(
            normalize_hostname("Bücher.s19.invalid.").unwrap(),
            "xn--bcher-kva.s19.invalid"
        );
        for bad in [
            "",
            ".",
            ".s19.invalid",
            "api..s19.invalid",
            "api.s19.invalid..",
            "-bad.s19.invalid",
            "bad-.s19.invalid",
            "bad_name.s19.invalid",
            "127.0.0.1",
            "2130706433",
            "api s19.invalid",
            "xn--invalid---",
        ] {
            assert!(
                normalize_hostname(bad).is_err(),
                "expected invalid hostname for '{bad}'"
            );
        }

        let root_only = test_policy(OriginDepth::RootOnly);
        assert_eq!(
            root_only.matches_hostname("S19.INVALID.").unwrap(),
            "s19.invalid"
        );
        assert!(matches!(
            root_only.matches_hostname("api.s19.invalid"),
            Err(OriginError::DepthMismatch { .. })
        ));

        let one_level = test_policy(OriginDepth::OneLevel);
        assert_eq!(
            one_level.matches_hostname("api.s19.invalid").unwrap(),
            "api.s19.invalid"
        );
        assert_eq!(
            one_level.matches_hostname("bücher.s19.invalid").unwrap(),
            "xn--bcher-kva.s19.invalid"
        );
        assert!(matches!(
            one_level.matches_hostname("s19.invalid"),
            Err(OriginError::DepthMismatch { .. })
        ));
        assert!(matches!(
            one_level.matches_hostname("deep.api.s19.invalid"),
            Err(OriginError::DepthMismatch { .. })
        ));

        let any_depth = test_policy(OriginDepth::AnyDepth);
        assert!(any_depth.matches_hostname("s19.invalid").is_ok());
        assert!(any_depth.matches_hostname("api.s19.invalid").is_ok());
        assert!(any_depth.matches_hostname("deep.api.s19.invalid").is_ok());
        for lookalike in ["evil-s19.invalid", "s19.invalid.evil", "outside.invalid"] {
            assert!(
                matches!(
                    any_depth.matches_hostname(lookalike),
                    Err(OriginError::OutOfScope { .. })
                ),
                "lookalike '{lookalike}' must be refused"
            );
        }
    }

    #[test]
    fn policy_validation_and_canonical_ip_parser() {
        assert!(test_policy(OriginDepth::AnyDepth).validate().is_ok());
        for bad in [
            OriginPolicy {
                ports: vec![],
                ..test_policy(OriginDepth::AnyDepth)
            },
            OriginPolicy {
                ports: vec![8080, 8080],
                ..test_policy(OriginDepth::AnyDepth)
            },
            OriginPolicy {
                ports: vec![0],
                ..test_policy(OriginDepth::AnyDepth)
            },
            OriginPolicy {
                resolver: "8.8.8.8:53".into(),
                ..test_policy(OriginDepth::AnyDepth)
            },
            OriginPolicy {
                resolver: "[::1]:15353".into(),
                ..test_policy(OriginDepth::AnyDepth)
            },
            OriginPolicy {
                resolver: "127.0.0.1:0".into(),
                ..test_policy(OriginDepth::AnyDepth)
            },
            OriginPolicy {
                root: "127.0.0.1".into(),
                ..test_policy(OriginDepth::AnyDepth)
            },
        ] {
            assert!(bad.validate().is_err(), "expected invalid policy: {bad:?}");
        }

        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
        for form in [
            "127.0.0.1",
            "127.0.0.1.",
            "127.1",
            "127.0.1",
            "0x7f000001",
            "0x7f.0.0.1",
            "0177.0.0.1",
            "2130706433",
        ] {
            assert_eq!(parse_canonical_ip(form), Some(lo), "form={form}");
            assert!(is_ip_literal(form), "is_ip_literal({form})");
        }
        assert!(matches!(parse_canonical_ip("[::1]"), Some(IpAddr::V6(_))));
        assert!(matches!(
            parse_canonical_ip("::ffff:192.0.2.1"),
            Some(IpAddr::V6(_))
        ));
        assert_eq!(parse_canonical_ip("08.0.0.1"), None);
        assert_eq!(parse_canonical_ip("api.s19.invalid"), None);
    }

    #[test]
    fn binding_table_expiry_window_uniqueness_and_ambiguity() {
        assert_eq!(OriginBinding::compute_expiry(100, 0, None), None);
        assert_eq!(OriginBinding::compute_expiry(100, 60, None), Some(160));
        assert_eq!(OriginBinding::compute_expiry(100, 60, Some(120)), Some(121));
        assert_eq!(OriginBinding::compute_expiry(100, 10, Some(200)), Some(110));
        assert_eq!(OriginBinding::compute_expiry(100, 10, Some(99)), None);

        let mut table = OriginBindingTable::new();
        assert!(
            table
                .insert(OriginBinding {
                    logical_hostname: "api.s19.invalid".into(),
                    ip: Ipv4Addr::LOCALHOST,
                    evidence_ids: vec![],
                    resolver: "127.0.0.1:15353".parse().unwrap(),
                    observed_at_unix: 100,
                    expires_at_unix: 160,
                })
                .is_err()
        );

        assert!(matches!(
            table.lookup_ipv4(Ipv4Addr::LOCALHOST, 100),
            Err(OriginError::UnboundIp { .. })
        ));

        table
            .insert(OriginBinding {
                logical_hostname: "a.s19.invalid".into(),
                ip: Ipv4Addr::LOCALHOST,
                evidence_ids: vec!["e2".into()],
                resolver: "127.0.0.1:15353".parse().unwrap(),
                observed_at_unix: 100,
                expires_at_unix: 105,
            })
            .unwrap();
        assert_eq!(
            table
                .lookup_ipv4(Ipv4Addr::LOCALHOST, 104)
                .unwrap()
                .logical_hostname,
            "a.s19.invalid"
        );
        assert!(matches!(
            table.lookup_ipv4(Ipv4Addr::LOCALHOST, 105),
            Err(OriginError::BindingExpired { .. })
        ));

        // Ambiguous when two distinct active logical hostnames share one IP.
        table
            .insert(OriginBinding {
                logical_hostname: "b.s19.invalid".into(),
                ip: Ipv4Addr::LOCALHOST,
                evidence_ids: vec!["e3".into()],
                resolver: "127.0.0.1:15353".parse().unwrap(),
                observed_at_unix: 100,
                expires_at_unix: 160,
            })
            .unwrap();
        assert!(matches!(
            table.lookup_ipv4(Ipv4Addr::LOCALHOST, 104),
            Err(OriginError::AmbiguousBinding { count: 2, .. })
        ));
        // Once `a` expires at t=105, only `b` remains active -> unique again.
        assert_eq!(
            table
                .lookup_ipv4(Ipv4Addr::LOCALHOST, 105)
                .unwrap()
                .logical_hostname,
            "b.s19.invalid"
        );
    }

    #[test]
    fn exec_grammar_table_driven_accept_and_non_candidates() {
        let policy = OriginPolicy {
            root: "s19.invalid".into(),
            depth: OriginDepth::AnyDepth,
            ports: vec![8080],
            resolver: "127.0.0.1:15353".into(),
        };
        let table = bound_table("api.s19.invalid", Ipv4Addr::LOCALHOST, 100, 60);

        for arg in [
            "127.0.0.1",
            "./127.0.0.1",
            "127.0.0.1:8080",
            "--target=127.0.0.1",
            "http://127.0.0.1:8080/x",
        ] {
            let res = check_exec_argv(&policy, &table, "probe", &[arg.into()], 110).unwrap();
            assert_eq!(
                res.as_ref().map(|r| r.logical_hostname.as_str()),
                Some("api.s19.invalid"),
                "expected bound accept for '{arg}'"
            );
        }
        assert!(
            check_exec_argv(
                &policy,
                &table,
                "probe",
                &["127.0.0.1".into(), "--peer=127.0.0.1:8080".into()],
                110
            )
            .unwrap()
            .is_some()
        );
        let mut same_origin_table = bound_table("api.s19.invalid", Ipv4Addr::LOCALHOST, 100, 60);
        same_origin_table
            .insert(OriginBinding {
                logical_hostname: "api.s19.invalid".into(),
                ip: Ipv4Addr::new(127, 0, 0, 2),
                evidence_ids: vec!["e3".into()],
                resolver: "127.0.0.1:15353".parse().unwrap(),
                observed_at_unix: 100,
                expires_at_unix: 160,
            })
            .unwrap();
        assert!(
            check_exec_argv(
                &policy,
                &same_origin_table,
                "probe",
                &["127.0.0.1:8080".into(), "127.0.0.2:8080".into()],
                110
            )
            .unwrap()
            .is_some()
        );

        let fresh_table = bound_table("api.s19.invalid", Ipv4Addr::LOCALHOST, 100, 60);
        for non_cand in [
            "1.txt",
            "python3.11",
            "v1.0",
            "libcrypto.so.1.1",
            "archive.tar.1.2",
            "api.s19.invalid",
            "inventory-api.lab.internal",
            "--verbose",
            "status",
            "foo127.0.0.1",
            "worker2130706433",
            "x0x1000000",
            "0x1000000z",
        ] {
            let res =
                check_exec_argv(&policy, &fresh_table, "probe", &[non_cand.into()], 110).unwrap();
            assert!(
                res.is_none(),
                "expected non-candidate None for '{non_cand}'"
            );
        }
        assert_eq!(fresh_table.lookup_count(), 0);
    }

    #[test]
    fn exec_grammar_table_driven_malformed_dotted_and_binding_refusals() {
        let policy = OriginPolicy {
            root: "s19.invalid".into(),
            depth: OriginDepth::AnyDepth,
            ports: vec![8080],
            resolver: "127.0.0.1:15353".into(),
        };
        let table = bound_table("api.s19.invalid", Ipv4Addr::LOCALHOST, 100, 60);

        for bad_dotted in [
            "127.1",
            "0x7f.0.0.1",
            "127.0.0.1.",
            "./127.1",
            "--host=127.0.0.1.",
            "256.0.0.1",
            "1.2.3.4.5",
            "0177.0.0.1",
            "127.0.0.01",
            "127.0.0.1a",
            "1.2.3",
        ] {
            let err =
                check_exec_argv(&policy, &table, "probe", &[bad_dotted.into()], 110).unwrap_err();
            assert!(
                matches!(err, OriginError::ExecIpUnsupported(_)),
                "expected S19_EXEC_IP_UNSUPPORTED for '{bad_dotted}', got {err:?}"
            );
        }
        for bad_port in ["127.0.0.1:9999", "127.0.0.1:0", "127.0.0.1:70000"] {
            assert!(matches!(
                check_exec_argv(&policy, &table, "probe", &[bad_port.into()], 110),
                Err(OriginError::PortNotAllowed { .. })
            ));
        }
        assert!(matches!(
            check_exec_argv(
                &policy,
                &OriginBindingTable::new(),
                "probe",
                &["127.0.0.1".into()],
                110
            ),
            Err(OriginError::UnboundIp { .. })
        ));
        assert!(matches!(
            check_exec_argv(&policy, &table, "probe", &["127.0.0.1".into()], 200),
            Err(OriginError::BindingExpired { .. })
        ));

        let mut ambig = bound_table("a.s19.invalid", Ipv4Addr::LOCALHOST, 100, 60);
        ambig
            .insert(OriginBinding {
                logical_hostname: "b.s19.invalid".into(),
                ip: Ipv4Addr::LOCALHOST,
                evidence_ids: vec!["e3".into()],
                resolver: "127.0.0.1:15353".parse().unwrap(),
                observed_at_unix: 100,
                expires_at_unix: 160,
            })
            .unwrap();
        assert!(matches!(
            check_exec_argv(&policy, &ambig, "probe", &["127.0.0.1".into()], 110),
            Err(OriginError::AmbiguousBinding { .. })
        ));

        let mut mixed = bound_table("a.s19.invalid", Ipv4Addr::LOCALHOST, 100, 60);
        mixed
            .insert(OriginBinding {
                logical_hostname: "b.s19.invalid".into(),
                ip: Ipv4Addr::new(127, 0, 0, 2),
                evidence_ids: vec!["e3".into()],
                resolver: "127.0.0.1:15353".parse().unwrap(),
                observed_at_unix: 100,
                expires_at_unix: 160,
            })
            .unwrap();
        assert!(matches!(
            check_exec_argv(
                &policy,
                &mixed,
                "probe",
                &["127.0.0.1".into(), "127.0.0.2".into()],
                110
            ),
            Err(OriginError::MixedOriginBinding { .. })
        ));
    }

    #[test]
    fn exec_grammar_colon_and_ipv6_regressions() {
        let policy = test_policy(OriginDepth::AnyDepth);
        let table = bound_table("api.s19.invalid", Ipv4Addr::LOCALHOST, 100, 60);

        for ok in ["12:30:00", "aa:bb:cc:dd:ee:ff"] {
            assert_eq!(
                check_exec_argv(&policy, &table, "probe", &[ok.into()], 110).unwrap(),
                None,
                "expected non-candidate for '{ok}'"
            );
        }
        assert_eq!(table.lookup_count(), 0);

        for refused in [
            "2001:db8::1",
            "2001:db8:85a3:0:0:8a2e:370:7334",
            "::ffff:192.0.2.1",
            "0:0:0:0:0:ffff:192.0.2.1",
            "[::1]",
            "http://[::1]:8080/",
        ] {
            let err =
                check_exec_argv(&policy, &table, "probe", &[refused.into()], 110).unwrap_err();
            assert!(
                matches!(err, OriginError::ExecIpUnsupported(_)),
                "expected S19_EXEC_IP_UNSUPPORTED for '{refused}', got {err:?}"
            );
        }
    }

    #[test]
    fn exec_grammar_numeric_boundary_hex_overflow_and_lotl_regressions() {
        let policy = test_policy(OriginDepth::AnyDepth);
        let table = bound_table("api.s19.invalid", Ipv4Addr::LOCALHOST, 100, 60);

        // Ordinary lower decimal and hexadecimal numbers -> None and zero lookups.
        for ok_num in [
            "0", "1", "20", "65535", "4194304", "16777215", "0x0", "0x10", "0X10", "0xffffff",
        ] {
            assert_eq!(
                check_exec_argv(&policy, &table, "probe", &[ok_num.into()], 110).unwrap(),
                None,
                "expected lower numeric '{ok_num}' to be allowed"
            );
        }
        // LOTL command regressions.
        assert_eq!(
            check_exec_argv(
                &policy,
                &table,
                "head",
                &["-n".into(), "20".into(), "/proc/net/route".into()],
                110
            )
            .unwrap(),
            None
        );
        assert_eq!(
            check_exec_argv(&policy, &table, "cat", &["/proc/1/cmdline".into()], 110).unwrap(),
            None
        );
        assert_eq!(table.lookup_count(), 0);

        // Separated-form ping with valid binding.
        let ping_res = check_exec_argv(
            &policy,
            &table,
            "ping",
            &[
                "-c".into(),
                "1".into(),
                "-W".into(),
                "1".into(),
                "127.0.0.1".into(),
            ],
            110,
        )
        .unwrap();
        assert_eq!(
            ping_res.as_ref().map(|r| r.logical_hostname.as_str()),
            Some("api.s19.invalid")
        );
        assert_eq!(table.lookup_count(), 1);

        // Threshold, high integer, overflow, embedded, and numeric-looking hostname refusals.
        for refused in [
            "16777216",
            "0x1000000",
            "0X1000000",
            "2130706433",
            "4294967295",
            "0x7f000001",
            "999999999999999999999999999999",
            "0x10000000000000000000000000000000000000000",
            "--target=2130706433",
            "http://2130706433/",
            "--target=0x7f000001",
            "2130706433.s19.invalid",
        ] {
            let err =
                check_exec_argv(&policy, &table, "probe", &[refused.into()], 110).unwrap_err();
            assert!(
                matches!(err, OriginError::ExecIpAmbiguous(_)),
                "expected S19_EXEC_IP_AMBIGUOUS for '{refused}', got {err:?}"
            );
        }
    }
}
