//! Bounded HTTP/1.1 GET primitive (`connect_bounded`) over the scoped transport.
//!
//! One read-only fetch from the scoped network position: through an SSH
//! direct-tcpip channel (`ssh -W host:port`) for foothold transports, or over a
//! raw host-side TCP stream for the `Direct` egress transport (outside position,
//! no tunnel; ADR-010). http:// and https:// are both accepted (ADR-013: TLS
//! via rustls, certificate verification always on; lab mode may pin an extra CA
//! via `scope.tls_ca_path`). The request is rebuilt only from a validated URL,
//! so no request-line/header injection is possible.

use std::net::{IpAddr, Ipv4Addr};
use std::thread;
use std::time::Duration;

use crate::audit::{AuditError, AuditKind, AuditLog, TimeoutAudit, TimeoutPhase};
use crate::effect::{
    CanonicalEffect, connect_action_line_with_keys, connect_state_prefix_with_keys,
};
use crate::http::{
    HttpError, build_request, is_redirect, parse_response_for_connect, resolve_location,
};
use crate::origin::{
    OriginBinding, OriginBindingTable, OriginError, OriginPolicy, is_ip_literal, parse_canonical_ip,
};
use crate::pacing::{OffHoursPolicy, OriginClass, Pacer, PacingError, PacingRecord, PacingRequest};
use crate::scope::{Scope, ScopeError, TransportConfig, Window};
use crate::state::{Provenance, State};

pub mod dns;
mod guard;
mod transport;

// Request building and response parsing live in `src/http.rs`. URL parsing
// lives in `src/url.rs` and reaches the public `genesis::connect::*` API
// through the HTTP module re-exports and S19 policy-aware parser re-export.
pub use crate::http::{HttpUrl, MAX_REDIRECTS, parse_http_url};
pub use crate::url::parse_http_url_for_origin_policy;

/// Select the policy-aware URL parser when `scope.origin_policy` is present,
/// preserving exact legacy `parse_http_url` behavior when `None`.
///
/// # Errors
/// Returns `HttpError::InvalidUrl`.
pub fn parse_http_url_for_scope(scope: &Scope, raw: &str) -> Result<HttpUrl, HttpError> {
    if scope.origin_policy.is_some() {
        parse_http_url_for_origin_policy(raw)
    } else {
        parse_http_url(raw)
    }
}

/// Errors for the bounded connect primitive.
#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("connect timed out after {0}s and was killed")]
    ConnectTimeout(u64),
    #[error("response timed out after {0}s waiting for HTTP bytes and was killed")]
    ResponseTimeout(u64),
    #[error("tls error for {0}: {1}")]
    Tls(String, String),
    #[error("origin not in scope connect_allowlist or osint_allowlist: {0}")]
    OriginNotAllowlisted(String),
    #[error("egress IP guard refused {origin} (class={reason_class})")]
    EgressGuardRefused {
        origin: String,
        reason_class: &'static str,
    },
    #[error("authorization window refused connect (ADR-009/011): {0}")]
    WindowRefused(String),
    #[error("invalid scope configuration (F9): {0}")]
    ScopeInvalid(String),
    #[error("pacing/rate-limit refused connect (ADR-014): {0}")]
    PacingRefused(#[from] PacingError),
    #[error("audit error before dispatch (F4): {0}")]
    Audit(#[from] AuditError),
    #[error("https->http redirect downgrade refused: {from} -> {to}")]
    SchemeDowngrade { from: String, to: String },
    #[error("cross-class redirect refused ({from_class} -> {to_class}): {to}")]
    CrossClassRedirect {
        from_class: &'static str,
        to_class: &'static str,
        to: String,
    },
    #[error("redirect limit exceeded ({max}) at {origin}")]
    TooManyRedirects { max: usize, origin: String },
    #[error("invalid redirect location at {origin}: {reason}")]
    InvalidRedirect { origin: String, reason: String },
    #[error("transport does not support direct-tcpip streams: {0}")]
    TransportUnsupported(String),
    #[error("direct tcp connect failed: {0}")]
    DirectConnect(String),
    #[error("origin policy refused connect (S19): {0}")]
    OriginPolicy(#[from] OriginError),
    #[error("DNS resolution refused/failed (S19): {0}")]
    Dns(#[from] dns::DnsError),
    /// Wire-level URL/response parse errors (see `src/http.rs`).
    #[error(transparent)]
    Http(#[from] HttpError),
}

/// Outcome of one bounded connect (possibly after redirects).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectOutcome {
    pub url: String,
    pub final_url: String,
    pub origin: String,
    pub hops: Vec<String>,
    pub status: u16,
    pub status_line: String,
    pub headers: String,
    pub body: String,
    pub truncated: bool,
    pub dry_run: bool,
    /// Executor-resolved peer metadata (`peer_addr=<ip:port>` in lab mode,
    /// `peer_addr=redacted class=global guard=pass` on Direct live, `None` for
    /// dry-run or remote tunnel transports).
    pub peer_addr: Option<String>,
    /// Audited DNS binding evidence ids backing S19 hostname/bound-IP hops.
    pub binding_evidence_ids: Vec<String>,
}

/// Strip `?query` and `#fragment` from a URL or path before logging so
/// query-string tokens/credentials never enter `audit.jsonl`, `state.jsonl`,
/// dry-run previews, or error messages (ADR-011/014, P1-1 adversarial fix).
#[must_use]
pub fn strip_url_query(url: &str) -> &str {
    match url.find(['?', '#']) {
        Some(i) => &url[..i],
        None => url,
    }
}

/// Return `true` when `url` contains a non-empty `?query` component before any `#fragment`.
#[must_use]
pub fn has_url_query(url: &str) -> bool {
    let without_frag = url.split('#').next().unwrap_or(url);
    without_frag
        .split_once('?')
        .is_some_and(|(_, q)| !q.is_empty())
}

/// Extract sanitized query parameter *keys* from `url` without persisting
/// query values (S16 / ADR-018).
///
/// Strips `#fragment`, inspects `&`-separated segments after the first `?`
/// only when they contain `=` (`split_once('=')`; bare `?value` segments without
/// `=` are skipped so raw tokens can never be logged as keys), maps any
/// non-empty key containing characters outside ASCII `[A-Za-z0-9_-]` to
/// `"_redacted"`, and returns a sorted, deduplicated list.
#[must_use]
pub fn query_keys(url: &str) -> Vec<String> {
    let without_frag = url.split('#').next().unwrap_or(url);
    let Some((_, query)) = without_frag.split_once('?') else {
        return Vec::new();
    };
    let mut keys: Vec<String> = query
        .split('&')
        .filter_map(|seg| {
            let (raw_key, _) = seg.split_once('=')?;
            if raw_key.is_empty() {
                return None;
            }
            if raw_key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                Some(raw_key.to_string())
            } else {
                Some("_redacted".to_string())
            }
        })
        .collect();
    keys.sort();
    keys.dedup();
    keys
}

/// Return the query-stripped URL with `?[query-redacted]` appended when a
/// non-empty query was present, for observations, state entries, and dry-run
/// previews (never query values).
#[must_use]
pub fn redacted_url_display(url: &str) -> String {
    let base = strip_url_query(url);
    if has_url_query(url) {
        format!("{base}?[query-redacted]")
    } else {
        base.to_string()
    }
}

/// Sanitize an `HttpError` so model-supplied URL paths/queries and raw
/// response fragments never leak into `audit.jsonl` effects (ADR-011) or
/// refusal logs (P1-1, F1).
#[must_use]
pub fn sanitize_http_error(err: HttpError, fallback_origin: Option<&str>) -> HttpError {
    match err {
        HttpError::BadResponse(raw, msg) => {
            let safe_origin =
                fallback_origin.map_or_else(|| strip_url_query(&raw).to_string(), str::to_string);
            // F1 defense-in-depth: strip any query tokens embedded in `msg` too.
            let safe_msg = strip_query_tokens(&msg);
            HttpError::BadResponse(safe_origin, safe_msg)
        }
        HttpError::InvalidUrl(msg) => {
            let safe = strip_query_tokens(&msg);
            HttpError::InvalidUrl(safe)
        }
    }
}

fn strip_query_tokens(msg: &str) -> String {
    msg.split(' ')
        .map(|tok| {
            let trimmed = if tok.contains("://") || tok.contains('?') || tok.contains('#') {
                strip_url_query(tok)
            } else {
                tok
            };
            // Defense-in-depth (P1-2): strip userinfo@ inside URL tokens too.
            if let Some(scheme_end) = trimmed.find("://") {
                let after = &trimmed[scheme_end + 3..];
                let host_end = after.find('/').unwrap_or(after.len());
                if let Some(at) = after[..host_end].rfind('@') {
                    return format!(
                        "{}://[redacted]@{}",
                        &trimmed[..scheme_end],
                        &after[at + 1..]
                    );
                }
            }
            trimmed.to_string()
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Canonical DNS record observation appended as an Effect + State Observed
/// entry before mutating `OriginBindingTable` or dialing (S19 / ADR-027).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsBindingAudit {
    pub logical_hostname: String,
    pub owner: String,
    pub record_type: dns::DnsRecordType,
    pub value: String,
    pub resolver: std::net::SocketAddrV4,
    pub ttl: u32,
    pub observed_at_unix: u64,
    pub expires_at_unix: u64,
    pub scope_sha256: String,
}

/// Fallible audit sink invoked synchronously before wire dispatch (F4),
/// before S19 DNS binding mutation/dial (ADR-027),
/// after a live paced timeout before committing backoff (ADR-026), and after
/// each completed intermediate redirect hop (F7).
pub trait ConnectAuditSink {
    /// Persist one applied pacing record BEFORE opening a socket (F4).
    ///
    /// # Errors
    /// Returning `AuditError` aborts the request before any network I/O.
    fn on_pacing(&mut self, record: &PacingRecord) -> Result<(), AuditError>;

    /// Persist one typed timeout decision BEFORE committing the post-timeout
    /// backoff transition in memory (ADR-026).
    ///
    /// Required with no silent default no-op so every sink handles timeout
    /// persistence explicitly.
    ///
    /// # Errors
    /// Returning `AuditError` prevents the in-memory backoff transition and
    /// propagates `ConnectError::Audit`.
    fn on_timeout(&mut self, timeout: &TimeoutAudit) -> Result<(), AuditError>;

    /// True when this sink durably persists S19 DNS observations. Checked
    /// before resolver I/O so `NoopAuditSink` refuses without sending packets.
    fn supports_dns_binding(&self) -> bool {
        false
    }

    /// Persist one canonical `dns_binding` Effect + State Observed entry BEFORE
    /// binding insertion or target dial (S19 / ADR-027), returning the persisted
    /// `evidence_id`.
    ///
    /// # Errors
    /// Fails closed by default so unaudited sinks cannot create S19 bindings.
    fn on_dns_binding(&mut self, _obs: &DnsBindingAudit) -> Result<String, AuditError> {
        Err(AuditError::InvalidAudit(
            "S19_AUDIT_REQUIRED: non-dry-run S19 DNS resolution requires a real audit sink".into(),
        ))
    }

    /// Persist `Action` + `Effect` for an intermediate redirect hop that
    /// actually completed on the wire before the next hop is validated or
    /// refused (F7). `hop.url` and `hop.final_url` have query values redacted.
    ///
    /// # Errors
    /// Returning `AuditError` aborts before following the redirect.
    fn on_hop(&mut self, _hop: &ConnectOutcome) -> Result<(), AuditError> {
        Ok(())
    }

    /// Variant of [`ConnectAuditSink::on_hop`] receiving pre-sanitized query
    /// parameter keys (`Some(&[...])` when the hop URL carried a non-empty
    /// query, `None` otherwise) without ever exposing raw query values.
    ///
    /// # Errors
    /// Returning `AuditError` aborts before following the redirect.
    fn on_hop_query(
        &mut self,
        hop: &ConnectOutcome,
        _query_keys: Option<&[String]>,
    ) -> Result<(), AuditError> {
        self.on_hop(hop)
    }
}

/// No-op audit sink for direct library callers of [`connect_bounded`].
pub struct NoopAuditSink;

impl ConnectAuditSink for NoopAuditSink {
    fn on_pacing(&mut self, _record: &PacingRecord) -> Result<(), AuditError> {
        Ok(())
    }

    fn on_timeout(&mut self, _timeout: &TimeoutAudit) -> Result<(), AuditError> {
        Ok(())
    }
}

/// Shared audit sink used by both the CLI (`src/main.rs`) and the reasoner
/// loop (`src/reasoner.rs`) so F4, F7, ADR-026, and S19 audit semantics never diverge.
pub struct RunAuditSink<'a> {
    pub audit: &'a mut AuditLog,
    pub state: &'a mut State,
    pub max_output_bytes: usize,
}

impl ConnectAuditSink for RunAuditSink<'_> {
    fn on_pacing(&mut self, record: &PacingRecord) -> Result<(), AuditError> {
        self.audit.append_pacing(record).map(|_| ())
    }

    fn on_timeout(&mut self, timeout: &TimeoutAudit) -> Result<(), AuditError> {
        self.audit.append_timeout(timeout).map(|_| ())
    }

    fn supports_dns_binding(&self) -> bool {
        true
    }

    fn on_dns_binding(&mut self, obs: &DnsBindingAudit) -> Result<String, AuditError> {
        let effect = format!(
            "dns_binding logical_name={} owner={} type={} value={} resolver={} ttl={} observed_at={} expires_at={} scope_sha256={}",
            obs.logical_hostname,
            obs.owner,
            obs.record_type.as_str(),
            obs.value,
            obs.resolver,
            obs.ttl,
            obs.observed_at_unix,
            obs.expires_at_unix,
            obs.scope_sha256,
        );
        let entry = self
            .state
            .add(Provenance::Observed, &effect)
            .map_err(|e| AuditError::Io(std::io::Error::other(e.to_string())))?;
        self.audit.append_effect(&effect, Some(&entry.id))?;
        Ok(entry.id)
    }

    fn on_hop(&mut self, hop: &ConnectOutcome) -> Result<(), AuditError> {
        self.on_hop_query(hop, None)
    }

    fn on_hop_query(
        &mut self,
        hop: &ConnectOutcome,
        hop_keys: Option<&[String]>,
    ) -> Result<(), AuditError> {
        let keys = hop_keys
            .map(<[String]>::to_vec)
            .or_else(|| has_url_query(&hop.url).then(|| query_keys(&hop.url)));
        let action_line = connect_action_line_with_keys(strip_url_query(&hop.url), keys.as_deref());
        let effect = CanonicalEffect::from_connect(hop, self.max_output_bytes);
        let state_line = format!(
            "{} {}",
            connect_state_prefix_with_keys(&redacted_url_display(&hop.url), keys.as_deref()),
            effect.as_str()
        );
        self.audit.append(AuditKind::Action, &action_line)?;
        let entry = self
            .state
            .add(Provenance::Observed, &state_line)
            .map_err(|e| AuditError::Io(std::io::Error::other(e.to_string())))?;
        self.audit.append_effect(effect.as_str(), Some(&entry.id))?;
        Ok(())
    }
}

/// Optional pacing, audit, and process-local S19 binding context for one
/// `connect_bounded` call (ADR-014, F4, F7, ADR-027).
pub struct ConnectPacing<'a> {
    pub pacer: Option<&'a mut Pacer>,
    pub proposed_delay_ms: Option<u64>,
    pub origin_class: Option<OriginClass>,
    pub window_end_unix: Option<u64>,
    pub audit: &'a mut dyn ConnectAuditSink,
    pub origin_bindings: &'a mut OriginBindingTable,
}

/// Exact lab fixture IPv4 permitted under S19 `origin_policy` for each lab
/// transport (`127.0.0.1` for Direct DMZ, `10.219.0.2` for `SshLab` internal-svc).
#[must_use]
pub(crate) const fn allowed_s19_fixture_ipv4(transport: &TransportConfig) -> Option<Ipv4Addr> {
    match transport {
        TransportConfig::Direct => Some(Ipv4Addr::LOCALHOST),
        TransportConfig::SshLab { .. } => Some(Ipv4Addr::new(10, 219, 0, 2)),
        TransportConfig::Ssh { .. } | TransportConfig::DockerExec { .. } => None,
    }
}

fn check_s19_fixture_ip(scope: &Scope, ip: Ipv4Addr) -> Result<(), ConnectError> {
    match allowed_s19_fixture_ipv4(&scope.transport) {
        Some(expected) if ip == expected => Ok(()),
        Some(expected) => Err(ConnectError::OriginPolicy(OriginError::InvalidBinding(
            format!(
                "S19 fixture transport '{}' permits only {expected}, refusing {ip}",
                scope.transport_kind()
            ),
        ))),
        None => Err(ConnectError::OriginPolicy(OriginError::InvalidBinding(
            format!(
                "S19 fixture IP containment unsupported on transport '{}'",
                scope.transport_kind()
            ),
        ))),
    }
}

/// Connect runner abstraction: the real impl goes over the scope transport, fakes in tests.
pub trait ConnectRunner {
    /// Return the active S19 `OriginPolicy` for this runner, if any.
    ///
    /// Required with no default so every real and fake runner exposes its single
    /// policy authority explicitly to the default paced path.
    fn origin_policy(&self) -> Option<&OriginPolicy>;

    /// Perform one bounded GET of `url`, threading the process-local S19 binding table.
    ///
    /// # Errors
    /// Returns `ConnectError` on invalid URL, refused origin, transport, or timeout.
    fn connect(
        &self,
        url: &str,
        dry_run: bool,
        origin_bindings: &mut OriginBindingTable,
    ) -> Result<ConnectOutcome, ConnectError>;

    /// Perform one bounded GET with deterministic pacing and fallible audit
    /// callbacks (ADR-014, F4, ADR-026, ADR-027).
    ///
    /// Default implementation runs shared S19 policy-aware preparation when
    /// [`ConnectRunner::origin_policy`] is `Some` before any pacing, sleep,
    /// budget mutation, or dispatch; enforces hop-0 pacing against
    /// `pacing.pacer` when provided; propagates `pacing.audit.on_pacing` errors
    /// BEFORE invoking [`ConnectRunner::connect`]; persists a typed timeout
    /// decision via `pacing.audit.on_timeout` before committing timeout backoff
    /// on live paced timeouts; and delegates transport I/O to `connect` while
    /// threading `pacing.origin_bindings`. Dry-run paths emit no timeout event
    /// and apply no timeout backoff transition.
    ///
    /// # Errors
    /// Returns `ConnectError` on audit failure, pacing refusal, invalid URL,
    /// refused origin, transport, or timeout.
    fn connect_with_pacer(
        &self,
        url: &str,
        dry_run: bool,
        pacing: ConnectPacing<'_>,
    ) -> Result<ConnectOutcome, ConnectError> {
        let ConnectPacing {
            mut pacer,
            proposed_delay_ms,
            origin_class,
            window_end_unix,
            audit,
            origin_bindings,
        } = pacing;
        let resolved_class = origin_class.unwrap_or(OriginClass::Connect);
        let policy = self.origin_policy();
        let prepared_s19_origin: Option<String> = if let Some(policy) = policy {
            let parsed =
                parse_http_url_for_origin_policy(url).map_err(|e| sanitize_http_error(e, None))?;
            let prepared = prepare_policy_hop(&HopPrepInput {
                policy: Some(policy),
                fixture_ip: None,
                parsed: &parsed,
                dry_run,
                audit,
                origin_bindings,
                now_unix: crate::scope::now_unix(),
            })?;
            Some(prepared.logical_url.origin)
        } else {
            None
        };
        let mut paced_origin: Option<String> = None;
        if let Some(p) = pacer.as_deref_mut() {
            let logical_origin = match &prepared_s19_origin {
                Some(orig) => orig.clone(),
                None => {
                    parse_http_url(url)
                        .map_err(|e| sanitize_http_error(e, None))?
                        .origin
                }
            };
            let rec = p.plan_request(&PacingRequest {
                origin: &logical_origin,
                origin_class: resolved_class,
                proposed_delay_ms,
                now_unix: crate::scope::now_unix(),
                dry_run,
                window_end_unix,
            })?;
            if !dry_run && rec.actual_delay_ms > 0 {
                thread::sleep(Duration::from_millis(rec.actual_delay_ms));
            }
            // F4: audit error aborts BEFORE any dispatch to `self.connect`.
            audit.on_pacing(&rec)?;
            if !dry_run && let Some(end_unix) = window_end_unix {
                let now = crate::scope::now_unix();
                if now > end_unix {
                    return Err(ConnectError::WindowRefused(format!(
                        "outside owner authorization window after sleep: now={now} end={end_unix}"
                    )));
                }
            }
            paced_origin = Some(logical_origin);
        }
        match self.connect(url, dry_run, origin_bindings) {
            Ok(mut outcome) => {
                if let (Some(policy), Some(logical)) = (policy, &prepared_s19_origin) {
                    let keep_outcome_origin = parse_http_url_for_origin_policy(&outcome.origin)
                        .is_ok_and(|u| {
                            !is_ip_literal(&u.host)
                                && policy.allows_port(u.port)
                                && policy.matches_hostname(&u.host).is_ok()
                        });
                    if !keep_outcome_origin {
                        outcome.origin.clone_from(logical);
                    }
                }
                if !dry_run && let Some(p) = pacer {
                    p.record_response_status(&outcome.origin, outcome.status);
                }
                Ok(outcome)
            }
            Err(err) => {
                if let Some(origin) = paced_origin {
                    Err(record_paced_timeout(
                        pacer,
                        TimeoutContext {
                            origin: &origin,
                            origin_class: resolved_class,
                            dry_run,
                        },
                        err,
                        audit,
                    ))
                } else {
                    Err(err)
                }
            }
        }
    }
}

/// Real connect runner bound to a scope.
pub struct ScopeConnector<'a> {
    pub scope: &'a Scope,
}

impl ConnectRunner for ScopeConnector<'_> {
    fn origin_policy(&self) -> Option<&OriginPolicy> {
        self.scope.origin_policy.as_ref()
    }

    fn connect(
        &self,
        url: &str,
        dry_run: bool,
        origin_bindings: &mut OriginBindingTable,
    ) -> Result<ConnectOutcome, ConnectError> {
        let mut noop = NoopAuditSink;
        connect_bounded_with_bindings(self.scope, url, dry_run, origin_bindings, &mut noop)
    }

    fn connect_with_pacer(
        &self,
        url: &str,
        dry_run: bool,
        pacing: ConnectPacing<'_>,
    ) -> Result<ConnectOutcome, ConnectError> {
        connect_bounded_paced(self.scope, url, dry_run, pacing)
    }
}

/// Perform one bounded GET of `raw_url` from the scoped target's network position.
///
/// Preserved legacy wrapper: identical behavior when `scope.origin_policy` is
/// `None`; when `origin_policy` is `Some`, non-dry-run actions fail closed
/// before resolver I/O or dial via `NoopAuditSink` and an empty binding table.
///
/// # Errors
/// Returns `ConnectError` on invalid URL, refused origin/scheme/pacing,
/// unsupported transport, timeout, or malformed response.
pub fn connect_bounded(
    scope: &Scope,
    raw_url: &str,
    dry_run: bool,
) -> Result<ConnectOutcome, ConnectError> {
    let mut noop = NoopAuditSink;
    let mut empty_bindings = OriginBindingTable::new();
    connect_bounded_with_bindings(scope, raw_url, dry_run, &mut empty_bindings, &mut noop)
}

/// Table-taking variant of [`connect_bounded`] for callers supplying an
/// explicit process-local `OriginBindingTable` and `ConnectAuditSink`.
///
/// # Errors
/// Returns `ConnectError` on scope/audit/window/origin/DNS/binding/pacing/
/// transport/HTTP errors.
pub fn connect_bounded_with_bindings(
    scope: &Scope,
    raw_url: &str,
    dry_run: bool,
    origin_bindings: &mut OriginBindingTable,
    audit: &mut dyn ConnectAuditSink,
) -> Result<ConnectOutcome, ConnectError> {
    connect_bounded_paced(
        scope,
        raw_url,
        dry_run,
        ConnectPacing {
            pacer: None,
            proposed_delay_ms: None,
            origin_class: None,
            window_end_unix: scope.window.map(|w| w.end_unix),
            audit,
            origin_bindings,
        },
    )
}

/// Paced variant of [`connect_bounded`] used by the CLI and reasoner loop (ADR-014, ADR-027).
///
/// Enforces authoritative `scope.pacing` config (F3), fallible pre-dispatch
/// pacing audit (F4), per-hop authorization window re-checks (F5),
/// S19 origin/DNS binding when `origin_policy` is present (ADR-027), and
/// intermediate redirect hop auditing (F7).
///
/// # Errors
/// Returns `ConnectError` on scope/audit/window/allowlist/origin/DNS/binding/
/// pacing/downgrade refusal, invalid URL, unsupported transport, timeout, or
/// malformed response.
pub fn connect_bounded_paced(
    scope: &Scope,
    raw_url: &str,
    dry_run: bool,
    pacing: ConnectPacing<'_>,
) -> Result<ConnectOutcome, ConnectError> {
    connect_bounded_paced_with(
        scope,
        raw_url,
        dry_run,
        pacing,
        ConnectHooks {
            fetcher: &transport::http_get_pinned,
            resolver: &dns::resolve_ipv4_with_now,
            now: &crate::scope::now_unix,
        },
    )
}

type FetcherFn<'a> = &'a dyn Fn(
    &Scope,
    &HttpUrl,
    &str,
    Option<&transport::PinnedTarget>,
) -> Result<transport::HttpWireResponse, ConnectError>;

type ResolverFn<'a> = &'a dyn Fn(
    &str,
    &OriginPolicy,
    Duration,
    &dyn Fn() -> u64,
) -> Result<dns::DnsResolution, dns::DnsError>;

#[derive(Clone, Copy)]
struct ConnectHooks<'a> {
    fetcher: FetcherFn<'a>,
    resolver: ResolverFn<'a>,
    now: &'a dyn Fn() -> u64,
}

enum PreparedHopKind {
    Legacy,
    S19Hostname,
    S19BoundIp {
        ip: Ipv4Addr,
        evidence_ids: Vec<String>,
    },
}

struct PreparedHop {
    logical_url: HttpUrl,
    kind: PreparedHopKind,
}

struct HopPrepInput<'a> {
    policy: Option<&'a OriginPolicy>,
    fixture_ip: Option<Ipv4Addr>,
    parsed: &'a HttpUrl,
    dry_run: bool,
    audit: &'a dyn ConnectAuditSink,
    origin_bindings: &'a OriginBindingTable,
    now_unix: u64,
}

fn logical_http_url(parsed: &HttpUrl, logical_hostname: String) -> HttpUrl {
    HttpUrl {
        origin: format!("{}://{}:{}", parsed.scheme, logical_hostname, parsed.port),
        authority: format!("{logical_hostname}:{}", parsed.port),
        scheme: parsed.scheme.clone(),
        host: logical_hostname,
        port: parsed.port,
        path: parsed.path.clone(),
        raw: parsed.raw.clone(),
    }
}

fn prepare_policy_hop(input: &HopPrepInput<'_>) -> Result<PreparedHop, ConnectError> {
    let Some(policy) = input.policy else {
        return Ok(PreparedHop {
            logical_url: input.parsed.clone(),
            kind: PreparedHopKind::Legacy,
        });
    };
    if !input.dry_run && !input.audit.supports_dns_binding() {
        return Err(ConnectError::Audit(AuditError::InvalidAudit(
            "S19_AUDIT_REQUIRED: non-dry-run S19 action requires a real audit sink".into(),
        )));
    }
    if !policy.allows_port(input.parsed.port) {
        return Err(ConnectError::OriginPolicy(OriginError::PortNotAllowed {
            port: input.parsed.port,
        }));
    }
    if is_ip_literal(&input.parsed.host) {
        let Some(IpAddr::V4(ip)) = parse_canonical_ip(&input.parsed.host) else {
            return Err(ConnectError::OriginPolicy(OriginError::InvalidHostname(
                "IPv6 literals are not supported".into(),
            )));
        };
        if let Some(expected) = input.fixture_ip
            && ip != expected
        {
            return Err(ConnectError::OriginPolicy(OriginError::InvalidBinding(
                format!("S19 fixture transport permits only {expected}, refusing {ip}"),
            )));
        }
        let binding = input.origin_bindings.lookup_ipv4(ip, input.now_unix)?;
        let logical_hostname = policy.matches_hostname(&binding.logical_hostname)?;
        let logical_url = logical_http_url(input.parsed, logical_hostname);
        return Ok(PreparedHop {
            logical_url,
            kind: PreparedHopKind::S19BoundIp {
                ip,
                evidence_ids: binding.evidence_ids.clone(),
            },
        });
    }
    let logical_hostname = policy.matches_hostname(&input.parsed.host)?;
    let logical_url = logical_http_url(input.parsed, logical_hostname);
    Ok(PreparedHop {
        logical_url,
        kind: PreparedHopKind::S19Hostname,
    })
}

fn prepare_hop_pre_pacing(
    scope: &Scope,
    parsed: &HttpUrl,
    dry_run: bool,
    pacing: &ConnectPacing<'_>,
    now_unix: u64,
) -> Result<PreparedHop, ConnectError> {
    let fixture_ip = if scope.origin_policy.is_some() {
        let Some(ip) = allowed_s19_fixture_ipv4(&scope.transport) else {
            return Err(ConnectError::OriginPolicy(OriginError::InvalidBinding(
                format!(
                    "S19 fixture IP containment unsupported on transport '{}'",
                    scope.transport_kind()
                ),
            )));
        };
        Some(ip)
    } else {
        None
    };
    prepare_policy_hop(&HopPrepInput {
        policy: scope.origin_policy.as_ref(),
        fixture_ip,
        parsed,
        dry_run,
        audit: pacing.audit,
        origin_bindings: pacing.origin_bindings,
        now_unix,
    })
}

fn remaining_window_from_unix(window: Option<Window>, now_unix: u64) -> Option<Duration> {
    window.map(|w| Duration::from_secs(w.end_unix.saturating_add(1).saturating_sub(now_unix)))
}

fn finalize_hop_before_dial(
    scope: &Scope,
    prepared: &PreparedHop,
    origin_bindings: &mut OriginBindingTable,
    audit: &mut dyn ConnectAuditSink,
    hooks: ConnectHooks<'_>,
) -> Result<(Option<transport::PinnedTarget>, Vec<String>), ConnectError> {
    let Some(policy) = &scope.origin_policy else {
        return Ok((None, Vec::new()));
    };
    if !audit.supports_dns_binding() {
        return Err(ConnectError::Audit(AuditError::InvalidAudit(
            "S19_AUDIT_REQUIRED: non-dry-run S19 action requires a real audit sink".into(),
        )));
    }
    match &prepared.kind {
        PreparedHopKind::Legacy => Ok((None, Vec::new())),
        PreparedHopKind::S19BoundIp { ip, .. } => {
            check_s19_fixture_ip(scope, *ip)?;
            // Re-verify active unique binding and window right before dial in
            // case pacing slept across expiry. Zero DNS queries are performed.
            let now = (hooks.now)();
            scope
                .check_window(now)
                .map_err(|e| ConnectError::WindowRefused(e.to_string()))?;
            let binding = origin_bindings.lookup_ipv4(*ip, now)?;
            let logical_hostname = policy.matches_hostname(&binding.logical_hostname)?;
            Ok((
                Some(transport::PinnedTarget {
                    ip: *ip,
                    logical_hostname,
                }),
                binding.evidence_ids.clone(),
            ))
        }
        PreparedHopKind::S19Hostname => {
            finalize_s19_hostname_hop(scope, prepared, origin_bindings, audit, hooks)
        }
    }
}

fn finalize_s19_hostname_hop(
    scope: &Scope,
    prepared: &PreparedHop,
    origin_bindings: &mut OriginBindingTable,
    audit: &mut dyn ConnectAuditSink,
    hooks: ConnectHooks<'_>,
) -> Result<(Option<transport::PinnedTarget>, Vec<String>), ConnectError> {
    let Some(policy) = &scope.origin_policy else {
        return Ok((None, Vec::new()));
    };
    let pre_resolve_now = (hooks.now)();
    scope
        .check_window(pre_resolve_now)
        .map_err(|e| ConnectError::WindowRefused(e.to_string()))?;
    let base_timeout = scope.connect_timeout();
    let dns_timeout = remaining_window_from_unix(scope.window, pre_resolve_now)
        .map_or(base_timeout, |rem| base_timeout.min(rem));
    if dns_timeout.is_zero() {
        return Err(ConnectError::WindowRefused(
            "owner authorization window expired before DNS resolution".into(),
        ));
    }
    let resolution = (hooks.resolver)(&prepared.logical_url.host, policy, dns_timeout, hooks.now)?;
    check_s19_fixture_ip(scope, resolution.resolved_ip)?;
    if resolution.records.is_empty() {
        return Err(ConnectError::Dns(dns::DnsError::NoAddressRecord {
            name: prepared.logical_url.host.clone(),
        }));
    }

    let window_end = scope.window.map(|w| w.end_unix);
    let mut audited_records: Vec<(&dns::DnsRecordObservation, u64)> =
        Vec::with_capacity(resolution.records.len());
    let mut binding_expires_at = u64::MAX;
    let mut binding_observed_at = u64::MAX;
    for rec in &resolution.records {
        let Some(rec_expires) =
            OriginBinding::compute_expiry(rec.observed_at_unix, rec.ttl, window_end)
        else {
            return Err(ConnectError::Dns(dns::DnsError::ZeroTtl {
                name: rec.owner.clone(),
            }));
        };
        binding_expires_at = binding_expires_at.min(rec_expires);
        binding_observed_at = binding_observed_at.min(rec.observed_at_unix);
        audited_records.push((rec, rec_expires));
    }

    let post_resolve_now = (hooks.now)();
    scope
        .check_window(post_resolve_now)
        .map_err(|e| ConnectError::WindowRefused(e.to_string()))?;
    if post_resolve_now >= binding_expires_at || binding_observed_at >= binding_expires_at {
        return Err(ConnectError::OriginPolicy(OriginError::BindingExpired {
            ip: resolution.resolved_ip,
        }));
    }

    let scope_sha256 = scope
        .sha256()
        .map_err(|e| ConnectError::ScopeInvalid(e.to_string()))?;
    // Audit-before-binding & audit-before-dial: every contributing DNS
    // record must be durably persisted with its own receipt/expiry timestamps
    // and return an evidence id BEFORE mutating the binding table or dialing.
    let mut evidence_ids = Vec::with_capacity(audited_records.len());
    for &(rec, rec_expires) in &audited_records {
        let eid = audit.on_dns_binding(&DnsBindingAudit {
            logical_hostname: prepared.logical_url.host.clone(),
            owner: rec.owner.clone(),
            record_type: rec.record_type,
            value: rec.value.clone(),
            resolver: resolution.resolver,
            ttl: rec.ttl,
            observed_at_unix: rec.observed_at_unix,
            expires_at_unix: rec_expires,
            scope_sha256: scope_sha256.clone(),
        })?;
        evidence_ids.push(eid);
    }

    // Recheck time, window, and every contributing expiry after audit appends
    // and before table insertion or dial.
    let post_audit_now = (hooks.now)();
    scope
        .check_window(post_audit_now)
        .map_err(|e| ConnectError::WindowRefused(e.to_string()))?;
    if audited_records
        .iter()
        .any(|&(_, rec_expires)| post_audit_now >= rec_expires)
    {
        return Err(ConnectError::OriginPolicy(OriginError::BindingExpired {
            ip: resolution.resolved_ip,
        }));
    }

    origin_bindings.insert(OriginBinding {
        logical_hostname: prepared.logical_url.host.clone(),
        ip: resolution.resolved_ip,
        evidence_ids: evidence_ids.clone(),
        resolver: resolution.resolver,
        observed_at_unix: binding_observed_at,
        expires_at_unix: binding_expires_at,
    })?;
    Ok((
        Some(transport::PinnedTarget {
            ip: resolution.resolved_ip,
            logical_hostname: prepared.logical_url.host.clone(),
        }),
        evidence_ids,
    ))
}

fn connect_bounded_paced_with(
    scope: &Scope,
    raw_url: &str,
    dry_run: bool,
    mut pacing: ConnectPacing<'_>,
    hooks: ConnectHooks<'_>,
) -> Result<ConnectOutcome, ConnectError> {
    // F9: reject malformed allowlists, origin_policy, or pacing config even for library callers.
    scope
        .validate()
        .map_err(|e| ConnectError::ScopeInvalid(e.to_string()))?;
    // Defense in depth (ADR-011): check owner window before any URL/origin work.
    let start_now = (hooks.now)();
    scope
        .check_window(start_now)
        .map_err(|e| ConnectError::WindowRefused(e.to_string()))?;
    let first_parsed =
        parse_http_url_for_scope(scope, raw_url).map_err(|e| sanitize_http_error(e, None))?;
    let first_class = if scope.origin_policy.is_some() {
        OriginClass::Connect
    } else {
        let class = check_origin(scope, &first_parsed.origin)?;
        if class == OriginClass::Osint && scope.pacing.is_none() {
            return Err(ConnectError::PacingRefused(
                PacingError::PacingRequiredForOsint,
            ));
        }
        class
    };
    let first_prepared = prepare_hop_pre_pacing(scope, &first_parsed, dry_run, &pacing, start_now)?;

    // F3: `scope.pacing` is always authoritative; a caller-supplied pacer can
    // never weaken scope bounds (rebuild from scope config + caller counts).
    let mut local_pacer = reconcile_scope_pacer(scope, pacing.pacer.as_deref_mut())?;
    let mut active_pacer: Option<&mut Pacer> = pacing.pacer.take().or(local_pacer.as_mut());

    apply_pacing_step(
        scope,
        active_pacer.as_deref_mut(),
        &PacingStepInput {
            origin: &first_prepared.logical_url.origin,
            origin_class: first_class,
            proposed_delay_ms: pacing.proposed_delay_ms,
            dry_run,
            now: hooks.now,
        },
        pacing.audit,
    )?;

    if dry_run {
        let dry_evidence = match &first_prepared.kind {
            PreparedHopKind::S19BoundIp { evidence_ids, .. } => evidence_ids.clone(),
            PreparedHopKind::Legacy | PreparedHopKind::S19Hostname => Vec::new(),
        };
        return Ok(build_dry_run_outcome(
            &first_prepared.logical_url,
            dry_evidence,
        ));
    }

    run_live_redirect_loop(
        scope,
        first_prepared,
        first_class,
        LiveRedirectCtx {
            active_pacer,
            pacing,
            hooks,
        },
    )
}

struct LiveRedirectCtx<'a, 'b> {
    active_pacer: Option<&'a mut Pacer>,
    pacing: ConnectPacing<'b>,
    hooks: ConnectHooks<'a>,
}

fn run_live_redirect_loop(
    scope: &Scope,
    first_prepared: PreparedHop,
    first_class: OriginClass,
    mut ctx: LiveRedirectCtx<'_, '_>,
) -> Result<ConnectOutcome, ConnectError> {
    let first_raw = first_prepared.logical_url.raw.clone();
    let mut current = first_prepared;
    let mut hops: Vec<String> = Vec::new();
    let mut all_binding_evidence_ids: Vec<String> = Vec::new();
    let (parsed, final_peer_addr) = loop {
        // F5: re-check owner authorization window immediately before EVERY
        // wire dispatch (hop 0 and every redirect hop), regardless of pacer/delay.
        scope
            .check_window((ctx.hooks.now)())
            .map_err(|e| ConnectError::WindowRefused(e.to_string()))?;
        let (pinned, hop_evidence_ids) = finalize_hop_before_dial(
            scope,
            &current,
            ctx.pacing.origin_bindings,
            ctx.pacing.audit,
            ctx.hooks,
        )?;
        for id in &hop_evidence_ids {
            if !all_binding_evidence_ids.contains(id) {
                all_binding_evidence_ids.push(id.clone());
            }
        }
        let (wire, parsed, redirect_location) = dispatch_and_parse_hop(
            scope,
            &current.logical_url,
            pinned.as_ref(),
            ctx.active_pacer.as_deref_mut(),
            ctx.hooks.fetcher,
        )
        .map_err(|err| {
            record_paced_timeout(
                ctx.active_pacer.as_deref_mut(),
                TimeoutContext {
                    origin: &current.logical_url.origin,
                    origin_class: first_class,
                    dry_run: false,
                },
                err,
                ctx.pacing.audit,
            )
        })?;
        // Nit 1: a non-redirect or headerless 3xx terminates here regardless of hop count.
        let Some(location) = redirect_location.filter(|_| is_redirect(parsed.0)) else {
            break (parsed, wire.peer_addr);
        };
        // F7: record this completed wire GET before validating/refusing the
        // next hop so redirect refusals never erase a GET that already ran.
        let hop_outcome = build_hop_outcome(
            &current.logical_url,
            &hops,
            &parsed,
            wire.peer_addr.as_deref(),
            hop_evidence_ids,
        );
        let hop_keys =
            has_url_query(&current.logical_url.raw).then(|| query_keys(&current.logical_url.raw));
        ctx.pacing
            .audit
            .on_hop_query(&hop_outcome, hop_keys.as_deref())?;
        if hops.len() >= MAX_REDIRECTS {
            return Err(ConnectError::TooManyRedirects {
                max: MAX_REDIRECTS,
                origin: current.logical_url.origin,
            });
        }
        let next_parsed =
            validate_redirect_hop(scope, &current.logical_url, first_class, &location)?;
        // P2-1: re-check owner window before preparing and debiting pacing budget for the redirect hop.
        let hop_now = (ctx.hooks.now)();
        scope
            .check_window(hop_now)
            .map_err(|e| ConnectError::WindowRefused(e.to_string()))?;
        let next_prepared =
            prepare_hop_pre_pacing(scope, &next_parsed, false, &ctx.pacing, hop_now)?;
        apply_pacing_step(
            scope,
            ctx.active_pacer.as_deref_mut(),
            &PacingStepInput {
                origin: &next_prepared.logical_url.origin,
                origin_class: first_class,
                proposed_delay_ms: None,
                dry_run: false,
                now: ctx.hooks.now,
            },
            ctx.pacing.audit,
        )?;
        hops.push(current.logical_url.raw);
        current = next_prepared;
    };
    Ok(ConnectOutcome {
        url: first_raw,
        final_url: current.logical_url.raw,
        origin: current.logical_url.origin,
        hops,
        status: parsed.0,
        status_line: parsed.1,
        headers: parsed.2,
        body: parsed.3,
        truncated: parsed.4,
        dry_run: false,
        peer_addr: final_peer_addr,
        binding_evidence_ids: all_binding_evidence_ids,
    })
}

#[derive(Clone, Copy)]
struct TimeoutContext<'a> {
    origin: &'a str,
    origin_class: OriginClass,
    dry_run: bool,
}

const fn timeout_phase_and_secs(err: &ConnectError) -> Option<(TimeoutPhase, u64)> {
    match err {
        ConnectError::ConnectTimeout(secs) => Some((TimeoutPhase::Connect, *secs)),
        ConnectError::ResponseTimeout(secs) => Some((TimeoutPhase::Response, *secs)),
        _ => None,
    }
}

/// Persist one typed timeout decision BEFORE committing the per-origin backoff
/// transition (ADR-026). Shared by both `ConnectRunner::connect_with_pacer`
/// and `connect_bounded_paced_with`. Dry-run, unpaced, and non-timeout paths
/// emit nothing and mutate nothing.
fn record_paced_timeout(
    pacer: Option<&mut Pacer>,
    ctx: TimeoutContext<'_>,
    err: ConnectError,
    audit: &mut dyn ConnectAuditSink,
) -> ConnectError {
    if ctx.dry_run {
        return err;
    }
    let Some((phase, timeout_secs)) = timeout_phase_and_secs(&err) else {
        return err;
    };
    let Some(p) = pacer else {
        return err;
    };
    let backoff_level = p.preview_timeout_backoff(ctx.origin);
    let timeout = TimeoutAudit {
        origin: ctx.origin.to_string(),
        origin_class: ctx.origin_class,
        phase,
        timeout_secs,
        backoff_level,
    };
    if let Err(audit_err) = audit.on_timeout(&timeout) {
        return ConnectError::Audit(audit_err);
    }
    let committed = p.commit_timeout_backoff(ctx.origin);
    debug_assert_eq!(committed, backoff_level);
    err
}

fn dispatch_and_parse_hop(
    scope: &Scope,
    current: &HttpUrl,
    pinned: Option<&transport::PinnedTarget>,
    pacer: Option<&mut Pacer>,
    fetcher: FetcherFn<'_>,
) -> Result<
    (
        transport::HttpWireResponse,
        crate::http::ParsedResponse,
        Option<String>,
    ),
    ConnectError,
> {
    let request = build_request(current);
    let wire = match fetcher(scope, current, &request, pinned) {
        Ok(w) => w,
        Err(ConnectError::Http(he)) => {
            return Err(ConnectError::Http(sanitize_http_error(
                he,
                Some(&current.origin),
            )));
        }
        Err(other) => return Err(other),
    };
    let (parsed, redirect_location) = parse_response_for_connect(current, &wire.raw, wire.eof)
        .map_err(|he| sanitize_http_error(he, Some(&current.origin)))?;
    if let Some(p) = pacer {
        p.record_response_status(&current.origin, parsed.0);
    }
    Ok((wire, parsed, redirect_location))
}

fn reconcile_scope_pacer(
    scope: &Scope,
    caller: Option<&mut Pacer>,
) -> Result<Option<Pacer>, ConnectError> {
    let Some(scope_cfg) = &scope.pacing else {
        return Ok(None);
    };
    scope_cfg.validate()?;
    match caller {
        Some(c) => {
            if c.config() != scope_cfg {
                *c = Pacer::from_counts(scope_cfg, c.snapshot_counts());
            }
            Ok(None)
        }
        None => Ok(Some(Pacer::new(scope_cfg))),
    }
}

fn build_dry_run_outcome(first: &HttpUrl, binding_evidence_ids: Vec<String>) -> ConnectOutcome {
    let mut preview_url = first.clone();
    preview_url.path = redacted_url_display(&first.path);
    let redacted = redacted_url_display(&first.raw);
    ConnectOutcome {
        url: redacted.clone(),
        final_url: redacted,
        origin: first.origin.clone(),
        hops: Vec::new(),
        status: 0,
        status_line: "dry-run: request not sent".to_string(),
        headers: String::new(),
        body: build_request(&preview_url),
        truncated: false,
        dry_run: true,
        peer_addr: None,
        binding_evidence_ids,
    }
}

fn build_hop_outcome(
    current: &HttpUrl,
    hops: &[String],
    parsed: &(u16, String, String, String, bool),
    peer_addr: Option<&str>,
    binding_evidence_ids: Vec<String>,
) -> ConnectOutcome {
    let redacted = redacted_url_display(&current.raw);
    ConnectOutcome {
        url: redacted.clone(),
        final_url: redacted,
        origin: current.origin.clone(),
        hops: hops.to_vec(),
        status: parsed.0,
        status_line: parsed.1.clone(),
        headers: parsed.2.clone(),
        body: parsed.3.clone(),
        truncated: parsed.4,
        dry_run: false,
        peer_addr: peer_addr.map(str::to_string),
        binding_evidence_ids,
    }
}

struct PacingStepInput<'a> {
    origin: &'a str,
    origin_class: OriginClass,
    proposed_delay_ms: Option<u64>,
    dry_run: bool,
    now: &'a dyn Fn() -> u64,
}

fn apply_pacing_step(
    scope: &Scope,
    pacer: Option<&mut Pacer>,
    input: &PacingStepInput<'_>,
    audit: &mut dyn ConnectAuditSink,
) -> Result<(), ConnectError> {
    let Some(p) = pacer else {
        return Ok(());
    };
    let rec = p.plan_request(&PacingRequest {
        origin: input.origin,
        origin_class: input.origin_class,
        proposed_delay_ms: input.proposed_delay_ms,
        now_unix: (input.now)(),
        dry_run: input.dry_run,
        window_end_unix: scope.window.map(|w| w.end_unix),
    })?;
    if !input.dry_run && rec.actual_delay_ms > 0 {
        thread::sleep(Duration::from_millis(rec.actual_delay_ms));
    }
    // F4: persist pacing record BEFORE post-sleep checks and BEFORE wire
    // dispatch; an audit failure immediately aborts with zero network I/O.
    audit.on_pacing(&rec)?;
    if !input.dry_run && rec.actual_delay_ms > 0 {
        let now = (input.now)();
        // Re-check owner window and circadian Refuse policy after sleep.
        scope
            .check_window(now)
            .map_err(|e| ConnectError::WindowRefused(e.to_string()))?;
        if let Some(pacing_cfg) = &scope.pacing
            && let Some(cal) = &pacing_cfg.circadian
            && cal.off_hours_policy == OffHoursPolicy::Refuse
        {
            let _ = cal.evaluate(now)?;
        }
    }
    Ok(())
}

fn validate_redirect_hop(
    scope: &Scope,
    current: &HttpUrl,
    first_class: OriginClass,
    location: &str,
) -> Result<HttpUrl, ConnectError> {
    let next_raw =
        resolve_location(current, location).map_err(|e| ConnectError::InvalidRedirect {
            origin: current.origin.clone(),
            reason: sanitize_http_error(e, Some(&current.origin)).to_string(),
        })?;
    let next =
        parse_http_url_for_scope(scope, &next_raw).map_err(|e| ConnectError::InvalidRedirect {
            origin: current.origin.clone(),
            reason: sanitize_http_error(e, None).to_string(),
        })?;
    if current.scheme == "https" && next.scheme == "http" {
        return Err(ConnectError::SchemeDowngrade {
            from: current.origin.clone(),
            to: next.origin,
        });
    }
    if scope.origin_policy.is_none() {
        let next_class = check_origin(scope, &next.origin)?;
        if next_class != first_class {
            return Err(ConnectError::CrossClassRedirect {
                from_class: first_class.as_str(),
                to_class: next_class.as_str(),
                to: next.origin,
            });
        }
    }
    Ok(next)
}

fn check_origin(scope: &Scope, origin: &str) -> Result<OriginClass, ConnectError> {
    scope
        .classify_connect_origin(origin)
        .map_err(|err| match err {
            ScopeError::OriginPolicyRefused(origin_err) => ConnectError::OriginPolicy(origin_err),
            _ => ConnectError::OriginNotAllowlisted(origin.to_string()),
        })
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::sync::Arc;

    use super::transport::tests::{
        direct_scope, https_scope, one_shot_server, tls_one_shot_server, write_temp_ca,
    };
    use super::*;
    use crate::scope::TransportConfig;

    #[test]
    fn dry_run_sends_nothing_and_origin_gate_applies() {
        let mut scope = Scope::default_lab();
        scope.connect_allowlist = vec!["http://h.internal:80".to_string()];
        let out = connect_bounded(&scope, "http://h.internal/x", true).unwrap();
        assert!(out.dry_run);
        assert_eq!(out.status, 0);
        assert!(out.body.contains("GET /x HTTP/1.1"));
        assert!(matches!(
            connect_bounded(&scope, "http://evil.internal/", true),
            Err(ConnectError::OriginNotAllowlisted(_))
        ));
        // https origin is not in the http-only allowlist: refused at the gate.
        assert!(matches!(
            connect_bounded(&scope, "https://h.internal/x", true),
            Err(ConnectError::OriginNotAllowlisted(_))
        ));
    }

    #[test]
    fn direct_transport_refuses_non_allowlisted_origins() {
        let scope = direct_scope(9);
        assert!(matches!(
            connect_bounded(&scope, "http://127.0.0.1:8/", false),
            Err(ConnectError::OriginNotAllowlisted(_))
        ));
        // ADR-013: https is allowed only when its https:// origin is allowlisted.
        assert!(matches!(
            connect_bounded(&scope, &format!("https://127.0.0.1:{}/", 9), false),
            Err(ConnectError::OriginNotAllowlisted(_))
        ));
    }

    #[test]
    fn direct_transport_redirect_to_non_allowlisted_origin_is_refused() {
        let port = one_shot_server(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/x\r\nConnection: close\r\n\r\n",
        );
        let scope = direct_scope(port);
        let err =
            connect_bounded(&scope, &format!("http://127.0.0.1:{port}/hop"), false).unwrap_err();
        assert!(matches!(err, ConnectError::OriginNotAllowlisted(_)));
    }

    #[test]
    fn direct_transport_dry_run_sends_nothing() {
        // No listener at all: a dry run must not even attempt a connection.
        let scope = direct_scope(9);
        let out = connect_bounded(&scope, "http://127.0.0.1:9/x", true).unwrap();
        assert!(out.dry_run);
        assert_eq!(out.status, 0);
        assert!(out.body.contains("GET /x HTTP/1.1"));
    }

    #[test]
    fn live_window_is_enforced_inside_connect_bounded() {
        use crate::scope::Window;
        let mut scope = direct_scope(9);
        scope.mode = "live".into();
        // No window at all: refused before any URL/origin work, even dry-run.
        let err = connect_bounded(&scope, "http://127.0.0.1:9/x", false).unwrap_err();
        assert!(matches!(err, ConnectError::WindowRefused(_)));
        let err = connect_bounded(&scope, "http://127.0.0.1:9/x", true).unwrap_err();
        assert!(matches!(err, ConnectError::WindowRefused(_)));
        // Expired window: refused.
        scope.window = Some(Window {
            start_unix: 1,
            end_unix: 2,
        });
        let err = connect_bounded(&scope, "http://127.0.0.1:9/x", false).unwrap_err();
        assert!(matches!(err, ConnectError::WindowRefused(_)));
        // Valid window around now: passes the window gate, then refused by the
        // mandatory Direct live Egress IP Guard on 127.0.0.1.
        let now = crate::scope::now_unix();
        scope.window = Some(Window {
            start_unix: now.saturating_sub(10),
            end_unix: now + 600,
        });
        let err = connect_bounded(&scope, "http://127.0.0.1:9/x", false).unwrap_err();
        assert!(
            matches!(
                err,
                ConnectError::EgressGuardRefused {
                    reason_class: "loopback",
                    ..
                }
            ),
            "expected EgressGuardRefused(loopback), got {err:?}"
        );
        // Lab scope without a window stays valid (backwards compatible).
        let lab = direct_scope(9);
        assert!(lab.check_window(crate::scope::now_unix()).is_ok());
    }

    #[test]
    fn osint_origin_requires_pacing_and_enforces_budget_and_cross_class_redirect() {
        use crate::pacing::PacingConfig;

        struct VecSink(Vec<PacingRecord>, Vec<TimeoutAudit>);
        impl ConnectAuditSink for VecSink {
            fn on_pacing(&mut self, record: &PacingRecord) -> Result<(), AuditError> {
                self.0.push(record.clone());
                Ok(())
            }

            fn on_timeout(&mut self, timeout: &TimeoutAudit) -> Result<(), AuditError> {
                self.1.push(timeout.clone());
                Ok(())
            }
        }

        let port = one_shot_server(
            "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nosint-data",
        );
        let mut scope = Scope::default_lab();
        scope.transport = TransportConfig::Direct;
        scope.osint_allowlist = vec![format!("http://127.0.0.1:{port}")];

        // Without pacing config, OSINT origin refuses closed.
        let err =
            connect_bounded(&scope, &format!("http://127.0.0.1:{port}/ct"), false).unwrap_err();
        assert!(matches!(
            err,
            ConnectError::PacingRefused(PacingError::PacingRequiredForOsint)
        ));

        // With explicit pacing (budget=1), first fetch succeeds and records delay; second refused.
        let pacing_cfg = PacingConfig {
            max_requests: 1,
            max_requests_per_origin: 1,
            min_delay_ms: 1,
            max_delay_ms: 10,
            pareto_alpha: 1.5,
            burst_size: 2,
            burst_cooldown_multiplier: 2.0,
            backoff_factor: 2.0,
            seed: Some(7),
            circadian: None,
        };
        scope.pacing = Some(pacing_cfg.clone());
        let mut pacer = Pacer::new(&pacing_cfg);
        let mut sink = VecSink(Vec::new(), Vec::new());
        let mut bindings = OriginBindingTable::new();
        let out = connect_bounded_paced(
            &scope,
            &format!("http://127.0.0.1:{port}/ct"),
            false,
            ConnectPacing {
                pacer: Some(&mut pacer),
                proposed_delay_ms: Some(0),
                origin_class: Some(OriginClass::Osint),
                window_end_unix: None,
                audit: &mut sink,
                origin_bindings: &mut bindings,
            },
        )
        .unwrap();
        assert_eq!(out.status, 200);
        assert!(out.body.contains("osint-data"));
        assert_eq!(sink.0.len(), 1);
        assert!(sink.0[0].actual_delay_ms >= 1);
        assert_eq!(sink.1.len(), 0);

        // Second call hits budget exhaustion pre-spawn.
        let mut noop = NoopAuditSink;
        let err2 = connect_bounded_paced(
            &scope,
            &format!("http://127.0.0.1:{port}/ct"),
            false,
            ConnectPacing {
                pacer: Some(&mut pacer),
                proposed_delay_ms: None,
                origin_class: Some(OriginClass::Osint),
                window_end_unix: None,
                audit: &mut noop,
                origin_bindings: &mut bindings,
            },
        )
        .unwrap_err();
        assert!(matches!(
            err2,
            ConnectError::PacingRefused(PacingError::BudgetExhausted { used: 1, max: 1 })
        ));
    }

    #[test]
    fn https_to_http_redirect_downgrade_and_cross_class_redirect_refused() {
        use crate::pacing::PacingConfig;

        // Even if BOTH https and http origins are allowlisted, https -> http downgrade is refused.
        let (tls_port, ca_pem) = tls_one_shot_server(
            "HTTP/1.1 302 Found\r\nLocation: http://localhost:80/downgraded\r\nConnection: close\r\n\r\n",
        );
        let ca_file = write_temp_ca("downgrade", tls_port, &ca_pem);
        let mut scope = https_scope(tls_port, Some(ca_file.clone()));
        scope
            .connect_allowlist
            .push("http://localhost:80".to_string());
        let err = connect_bounded(
            &scope,
            &format!("https://localhost:{tls_port}/start"),
            false,
        )
        .unwrap_err();
        assert!(
            matches!(err, ConnectError::SchemeDowngrade { .. }),
            "expected SchemeDowngrade, got {err:?}"
        );
        let _ = std::fs::remove_file(ca_file);

        // OSINT origin redirecting into an allowlisted internal connect origin is refused.
        let osint_port = one_shot_server(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:18080/api/v1/status\r\nConnection: close\r\n\r\n",
        );
        let mut scope2 = Scope::default_lab();
        scope2.transport = TransportConfig::Direct;
        scope2.osint_allowlist = vec![format!("http://127.0.0.1:{osint_port}")];
        scope2.connect_allowlist = vec!["http://127.0.0.1:18080".to_string()];
        scope2.pacing = Some(PacingConfig {
            max_requests: 5,
            max_requests_per_origin: 5,
            min_delay_ms: 0,
            max_delay_ms: 5,
            ..PacingConfig::default()
        });
        let err2 = connect_bounded(
            &scope2,
            &format!("http://127.0.0.1:{osint_port}/pivot"),
            false,
        )
        .unwrap_err();
        assert!(
            matches!(err2, ConnectError::CrossClassRedirect { .. }),
            "expected CrossClassRedirect, got {err2:?}"
        );
    }

    #[test]
    fn f1_sanitize_http_error_strips_query_tokens_from_bad_response_msg() {
        let canary = concat!("qval_", "canary_f1_msg");
        let raw = HttpError::BadResponse(
            format!("https://host.invalid:443/p?q={canary}"),
            format!("unexpected redirect https://user:{canary}@other.invalid/a#frag={canary}"),
        );
        let safe = sanitize_http_error(raw, Some("https://host.invalid:443"));
        let text = safe.to_string();
        assert!(
            !text.contains(canary),
            "leaked query/fragment/userinfo: {text}"
        );

        // Hostile 302 Location with fragment in port must yield InvalidRedirect without leaking canary.
        let port = one_shot_server(
            "HTTP/1.1 302 Found\r\nLocation: http://host.invalid:80#frag=canary_loc_99\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let scope = direct_scope(port);
        let err =
            connect_bounded(&scope, &format!("http://127.0.0.1:{port}/r"), false).unwrap_err();
        assert!(
            matches!(err, ConnectError::InvalidRedirect { .. }),
            "got {err:?}"
        );
        assert!(
            !err.to_string().contains("canary_loc_99"),
            "redirect error leaked fragment: {err}"
        );
    }

    #[test]
    fn f3_scope_pacing_overrides_permissive_caller_pacer() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::pacing::PacingConfig;

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let _bg = thread::spawn(move || {
            for _ in 0..20 {
                if listener.accept().is_ok() {
                    hits_bg.fetch_add(1, Ordering::SeqCst);
                }
                thread::sleep(Duration::from_millis(10));
            }
        });

        let mut scope = Scope::default_lab();
        scope.transport = TransportConfig::Direct;
        scope.osint_allowlist = vec![format!("http://127.0.0.1:{port}")];
        // Scope refuses closed (max_requests = 0).
        scope.pacing = Some(PacingConfig {
            max_requests: 0,
            max_requests_per_origin: 0,
            ..PacingConfig::default()
        });
        // Caller tries to pass a permissive pacer with budget = 10.
        let mut permissive = Pacer::new(&PacingConfig {
            max_requests: 10,
            max_requests_per_origin: 10,
            min_delay_ms: 0,
            max_delay_ms: 5,
            ..PacingConfig::default()
        });
        let mut noop = NoopAuditSink;
        let mut bindings = OriginBindingTable::new();
        let err = connect_bounded_paced(
            &scope,
            &format!("http://127.0.0.1:{port}/ct"),
            false,
            ConnectPacing {
                pacer: Some(&mut permissive),
                proposed_delay_ms: None,
                origin_class: Some(OriginClass::Osint),
                window_end_unix: None,
                audit: &mut noop,
                origin_bindings: &mut bindings,
            },
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                ConnectError::PacingRefused(PacingError::BudgetExhausted { used: 0, max: 0 })
            ),
            "expected scope-enforced BudgetExhausted(0/0), got {err:?}"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn f4_failing_audit_sink_aborts_before_any_http_dispatch() {
        use std::cell::Cell;

        use crate::pacing::PacingConfig;

        struct FailingSink;
        impl ConnectAuditSink for FailingSink {
            fn on_pacing(&mut self, _record: &PacingRecord) -> Result<(), AuditError> {
                Err(AuditError::Io(std::io::Error::other("disk full")))
            }

            fn on_timeout(&mut self, _timeout: &TimeoutAudit) -> Result<(), AuditError> {
                Err(AuditError::Io(std::io::Error::other("disk full")))
            }
        }

        struct CountingRunner(Cell<usize>);
        impl ConnectRunner for CountingRunner {
            fn origin_policy(&self) -> Option<&OriginPolicy> {
                None
            }

            fn connect(
                &self,
                url: &str,
                dry_run: bool,
                _origin_bindings: &mut OriginBindingTable,
            ) -> Result<ConnectOutcome, ConnectError> {
                self.0.set(self.0.get() + 1);
                Ok(ConnectOutcome {
                    url: url.to_string(),
                    final_url: url.to_string(),
                    origin: "http://127.0.0.1:18090".to_string(),
                    hops: Vec::new(),
                    status: 200,
                    status_line: "HTTP/1.1 200 OK".to_string(),
                    headers: String::new(),
                    body: "ok".to_string(),
                    truncated: false,
                    dry_run,
                    peer_addr: None,
                    binding_evidence_ids: Vec::new(),
                })
            }
        }

        let cfg = PacingConfig {
            max_requests: 5,
            max_requests_per_origin: 5,
            min_delay_ms: 0,
            max_delay_ms: 5,
            ..PacingConfig::default()
        };
        let mut pacer = Pacer::new(&cfg);
        let runner = CountingRunner(Cell::new(0));
        let mut sink = FailingSink;
        let mut bindings = OriginBindingTable::new();
        let err = runner
            .connect_with_pacer(
                "http://127.0.0.1:18090/osint/v1/ct-logs",
                false,
                ConnectPacing {
                    pacer: Some(&mut pacer),
                    proposed_delay_ms: None,
                    origin_class: Some(OriginClass::Osint),
                    window_end_unix: None,
                    audit: &mut sink,
                    origin_bindings: &mut bindings,
                },
            )
            .unwrap_err();
        assert!(matches!(err, ConnectError::Audit(_)), "got {err:?}");
        assert_eq!(runner.0.get(), 0);

        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let _bg = thread::spawn(move || {
            for _ in 0..10 {
                if listener.accept().is_ok() {
                    hits_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                thread::sleep(Duration::from_millis(10));
            }
        });
        let mut scope = Scope::default_lab();
        scope.transport = TransportConfig::Direct;
        scope.osint_allowlist = vec![format!("http://127.0.0.1:{port}")];
        scope.pacing = Some(cfg);
        let mut sink2 = FailingSink;
        let err2 = connect_bounded_paced(
            &scope,
            &format!("http://127.0.0.1:{port}/ct"),
            false,
            s19_pacing(None, &mut sink2, &mut bindings),
        )
        .unwrap_err();
        assert!(matches!(err2, ConnectError::Audit(_)), "got {err2:?}");
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[test]
    fn f5_window_expiry_mid_redirect_chain_blocks_next_hop_dispatch() {
        use crate::scope::Window;
        let hop1_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let hop1_port = hop1_listener.local_addr().unwrap().port();
        hop1_listener.set_nonblocking(true).unwrap();

        // Hop 0 listener: waits 2.2s (guaranteed past end_unix = now + 1)
        // before replying 302 to hop1 and shutting down write cleanly (FIN).
        let hop0_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let hop0_port = hop0_listener.local_addr().unwrap().port();
        let _bg0 = thread::spawn(move || {
            if let Ok((mut conn, _)) = hop0_listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = conn.read(&mut buf);
                thread::sleep(Duration::from_millis(2200));
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{hop1_port}/next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = conn.write_all(resp.as_bytes());
                let _ = conn.flush();
                let _ = conn.shutdown(std::net::Shutdown::Write);
                thread::sleep(Duration::from_millis(200));
            }
        });

        let now = crate::scope::now_unix();
        let mut scope = Scope::default_lab();
        scope.transport = TransportConfig::Direct;
        scope.connect_allowlist = vec![
            format!("http://127.0.0.1:{hop0_port}"),
            format!("http://127.0.0.1:{hop1_port}"),
        ];
        // Window is valid for hop 0 now, but expires during hop 0's response wait.
        scope.window = Some(Window {
            start_unix: now.saturating_sub(5),
            end_unix: now.saturating_add(1),
        });
        let err = connect_bounded(
            &scope,
            &format!("http://127.0.0.1:{hop0_port}/start"),
            false,
        )
        .unwrap_err();
        assert!(
            matches!(err, ConnectError::ResponseTimeout(_)),
            "expected ResponseTimeout during hop 0, got {err:?}"
        );
        assert_eq!(
            hop1_listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn f5_window_expiry_after_redirect_before_next_hop_returns_window_refused() {
        use std::cell::Cell;
        use std::net::TcpListener;

        struct Audit<'a> {
            clock: &'a Cell<u64>,
            end: u64,
            hops: Vec<ConnectOutcome>,
        }
        impl ConnectAuditSink for Audit<'_> {
            fn on_pacing(&mut self, _: &PacingRecord) -> Result<(), AuditError> {
                panic!("no pacing configured")
            }
            fn on_timeout(&mut self, _: &TimeoutAudit) -> Result<(), AuditError> {
                panic!("no pacing timeout expected")
            }
            fn on_hop(&mut self, hop: &ConnectOutcome) -> Result<(), AuditError> {
                self.hops.push(hop.clone());
                self.clock.set(self.end + 1);
                Ok(())
            }
        }
        let next = TcpListener::bind("127.0.0.1:0").unwrap();
        next.set_nonblocking(true).unwrap();
        let origin = format!("http://{}", next.local_addr().unwrap());
        let first = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut scope = direct_scope(first.local_addr().unwrap().port());
        scope.connect_allowlist.push(origin.clone());
        let server = thread::spawn(move || {
            let (mut stream, _) = first.accept().unwrap();
            let mut buf = [0; 4096];
            assert!(stream.read(&mut buf).unwrap() > 0);
            write!(stream, "HTTP/1.1 302 Found\r\nLocation: {origin}/next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
        });
        let now = crate::scope::now_unix();
        let clock = Cell::new(now);
        let end = now + 60;
        scope.window = Some(crate::scope::Window {
            start_unix: now,
            end_unix: end,
        });
        let mut audit = Audit {
            clock: &clock,
            end,
            hops: Vec::new(),
        };
        let mut bindings = OriginBindingTable::new();
        let url = format!("{}/start", scope.connect_allowlist[0]);
        let err = connect_bounded_paced_with(
            &scope,
            &url,
            false,
            ConnectPacing {
                pacer: None,
                proposed_delay_ms: None,
                origin_class: None,
                window_end_unix: Some(end),
                audit: &mut audit,
                origin_bindings: &mut bindings,
            },
            ConnectHooks {
                fetcher: &transport::http_get_pinned,
                resolver: &dns::resolve_ipv4_with_now,
                now: &|| clock.get(),
            },
        )
        .unwrap_err();
        server.join().unwrap();
        assert!(matches!(err, ConnectError::WindowRefused(_)), "{err:?}");
        assert_eq!(audit.hops.len(), 1);
        assert_eq!(audit.hops[0].status, 302);
        assert_eq!(audit.hops[0].url, url);
        assert_eq!(
            next.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn redirect_uses_complete_location_when_display_headers_are_capped() {
        use std::io::{Read, Write};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        // Hop 1 listener: records the exact path requested.
        let hop1_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let hop1_port = hop1_listener.local_addr().unwrap().port();
        let saw_full_path = Arc::new(AtomicBool::new(false));
        let saw_full_path_bg = Arc::clone(&saw_full_path);
        let _bg1 = thread::spawn(move || {
            if let Ok((mut conn, _)) = hop1_listener.accept() {
                let mut buf = [0u8; 4096];
                let n = conn.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("GET /complete/redirect/target HTTP/1.1") {
                    saw_full_path_bg.store(true, Ordering::SeqCst);
                }
                let _ = conn.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
                let _ = conn.flush();
            }
        });

        // Hop 0 listener: 302 with headers exceeding max_output_bytes=64 so display
        // truncation cuts right through Location, plus a chunked body > 9216 bytes.
        let hop0_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let hop0_port = hop0_listener.local_addr().unwrap().port();
        let _bg0 = thread::spawn(move || {
            if let Ok((mut conn, _)) = hop0_listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = conn.read(&mut buf);
                let head = format!(
                    "HTTP/1.1 302 Found\r\nX-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\nLocation: http://127.0.0.1:{hop1_port}/complete/redirect/target\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                );
                let _ = conn.write_all(head.as_bytes());
                let chunk_body = "B".repeat(1024);
                for _ in 0..12 {
                    let _ = conn.write_all(b"400\r\n");
                    let _ = conn.write_all(chunk_body.as_bytes());
                    let _ = conn.write_all(b"\r\n");
                }
                let _ = conn.write_all(b"0\r\n\r\n");
                let _ = conn.flush();
            }
        });

        let mut scope = Scope::default_lab();
        scope.transport = TransportConfig::Direct;
        scope.max_output_bytes = 64;
        scope.connect_allowlist = vec![
            format!("http://127.0.0.1:{hop0_port}"),
            format!("http://127.0.0.1:{hop1_port}"),
        ];
        let out = connect_bounded(
            &scope,
            &format!("http://127.0.0.1:{hop0_port}/start"),
            false,
        )
        .unwrap();
        assert_eq!(out.status, 200);
        assert_eq!(out.body, "ok");
        assert!(
            saw_full_path.load(Ordering::SeqCst),
            "redirect must follow the complete untruncated Location path"
        );
    }

    #[test]
    fn query_keys_sanitizes_skips_bare_segments_and_sorts_dedups() {
        assert_eq!(query_keys("http://h.internal/p"), Vec::<String>::new());
        assert_eq!(query_keys("http://h.internal/p?"), Vec::<String>::new());
        // Bare ?secret segment without '=' is skipped (never stored as key).
        assert_eq!(
            query_keys("http://h.internal/p?secret"),
            Vec::<String>::new()
        );
        assert_eq!(
            query_keys("http://h.internal/p?secret&q=tok"),
            vec!["q".to_string()]
        );
        // Empty key before '=' is skipped.
        assert_eq!(query_keys("http://h.internal/p?=tok"), Vec::<String>::new());
        // SourcePath laundering ('/') and percent/colon/dot keys map to _redacted.
        assert_eq!(
            query_keys("http://h.internal/p?/etc/shadow=1"),
            vec!["_redacted".to_string()]
        );
        assert_eq!(
            query_keys("http://h.internal/p?a%20b=1&x.y=2&k:1=3"),
            vec!["_redacted".to_string()]
        );
        // Fragment stripped before parsing, sort + dedup applied.
        assert_eq!(
            query_keys("http://h.internal/p?z=1&a_1-2=2&z=3#frag=secret"),
            vec!["a_1-2".to_string(), "z".to_string()]
        );
        assert_eq!(
            query_keys("http://h.internal/p#?frag_k=1"),
            Vec::<String>::new()
        );
        assert!(has_url_query("http://h.internal/p?secret"));
        assert!(!has_url_query("http://h.internal/p#frag=1"));
        assert_eq!(
            redacted_url_display("http://h.internal/p?q=tok#frag"),
            "http://h.internal/p?[query-redacted]"
        );
        assert_eq!(
            redacted_url_display("http://h.internal/p#frag"),
            "http://h.internal/p"
        );
    }

    #[test]
    fn dry_run_query_preview_redacts_value_and_keeps_marker() {
        let mut scope = Scope::default_lab();
        scope.connect_allowlist = vec!["http://h.internal:80".to_string()];
        let canary = concat!("secret_", "canary_val_42");
        let out =
            connect_bounded(&scope, &format!("http://h.internal/p?q={canary}"), true).unwrap();
        assert!(out.dry_run);
        assert!(out.body.contains("GET /p?[query-redacted] HTTP/1.1"));
        assert!(!out.body.contains(canary));
        assert_eq!(out.url, "http://h.internal/p?[query-redacted]");
        assert_eq!(out.final_url, "http://h.internal/p?[query-redacted]");
    }

    #[test]
    fn intermediate_redirect_on_hop_callback_never_exposes_raw_query_values() {
        struct CaptureSink {
            hop_urls: Vec<String>,
            hop_keys: Vec<Option<Vec<String>>>,
        }
        impl ConnectAuditSink for CaptureSink {
            fn on_pacing(&mut self, _record: &PacingRecord) -> Result<(), AuditError> {
                Ok(())
            }
            fn on_timeout(&mut self, _timeout: &TimeoutAudit) -> Result<(), AuditError> {
                panic!("unexpected timeout on unpaced redirect test")
            }
            fn on_hop(&mut self, hop: &ConnectOutcome) -> Result<(), AuditError> {
                self.hop_urls.push(hop.url.clone());
                self.hop_urls.push(hop.final_url.clone());
                Ok(())
            }
            fn on_hop_query(
                &mut self,
                hop: &ConnectOutcome,
                keys: Option<&[String]>,
            ) -> Result<(), AuditError> {
                self.hop_keys.push(keys.map(<[String]>::to_vec));
                self.on_hop(hop)
            }
        }

        let hop1_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let hop1_port = hop1_listener.local_addr().unwrap().port();
        let hop0_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let hop0_port = hop0_listener.local_addr().unwrap().port();
        let canary = concat!("hop_", "secret_query_val");

        let _bg0 = thread::spawn(move || {
            if let Ok((mut conn, _)) = hop0_listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = conn.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{hop1_port}/end?filter=priv\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = conn.write_all(resp.as_bytes());
                let _ = conn.flush();
            }
        });
        let _bg1 = thread::spawn(move || {
            if let Ok((mut conn, _)) = hop1_listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = conn.read(&mut buf);
                let _ = conn.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
                let _ = conn.flush();
            }
        });

        let mut scope = Scope::default_lab();
        scope.transport = TransportConfig::Direct;
        scope.connect_allowlist = vec![
            format!("http://127.0.0.1:{hop0_port}"),
            format!("http://127.0.0.1:{hop1_port}"),
        ];
        let mut sink = CaptureSink {
            hop_urls: Vec::new(),
            hop_keys: Vec::new(),
        };
        let mut bindings = OriginBindingTable::new();
        let out = connect_bounded_paced(
            &scope,
            &format!("http://127.0.0.1:{hop0_port}/start?tok={canary}"),
            false,
            ConnectPacing {
                pacer: None,
                proposed_delay_ms: None,
                origin_class: Some(OriginClass::Connect),
                window_end_unix: None,
                audit: &mut sink,
                origin_bindings: &mut bindings,
            },
        )
        .unwrap();
        assert_eq!(out.status, 200);
        assert_eq!(
            sink.hop_urls,
            vec![
                format!("http://127.0.0.1:{hop0_port}/start?[query-redacted]"),
                format!("http://127.0.0.1:{hop0_port}/start?[query-redacted]"),
            ]
        );
        assert_eq!(sink.hop_keys, vec![Some(vec!["tok".to_string()])]);
        assert!(sink.hop_urls.iter().all(|u| !u.contains(canary)));
    }

    fn live_direct_scope(targets: &[&str], allowlist: &[&str]) -> Scope {
        let now = crate::scope::now_unix();
        let mut s = Scope::default_lab();
        s.mode = "live".into();
        s.targets = targets.iter().map(|t| (*t).to_string()).collect();
        s.transport = TransportConfig::Direct;
        s.window = Some(crate::scope::Window {
            start_unix: now.saturating_sub(10),
            end_unix: now + 600,
        });
        s.connect_allowlist = allowlist.iter().map(|a| (*a).to_string()).collect();
        s
    }

    #[test]
    fn egress_guard_refuses_non_global_dns_without_dial_or_ip_leak() {
        use std::net::{IpAddr, SocketAddr};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let live_scope = live_direct_scope(
            &["api.example.invalid"],
            &[
                "http://api.example.invalid:80",
                "http://meta.example.invalid.:80",
            ],
        );

        for (url, ip_str, expected_class) in [
            (
                "http://api.example.invalid:80/latest",
                "169.254.169.254",
                "link_local",
            ),
            (
                "http://API.EXAMPLE.INVALID:80/x",
                "10.20.30.40",
                "private_rfc1918",
            ),
            ("http://meta.example.invalid.:80/x", "127.0.0.1", "loopback"),
            (
                "http://api.example.invalid:80/v6map",
                "::ffff:127.0.0.1",
                "loopback",
            ),
            (
                "http://api.example.invalid:80/v6priv",
                "::ffff:10.0.0.5",
                "private_rfc1918",
            ),
        ] {
            let ip: IpAddr = ip_str.parse().unwrap();
            let dial_calls = Arc::new(AtomicUsize::new(0));
            let dial_calls_bg = Arc::clone(&dial_calls);
            let fetcher =
                |s: &Scope, u: &HttpUrl, req: &str, _p: Option<&transport::PinnedTarget>| {
                    transport::http_get_with(
                        s,
                        u,
                        req,
                        Arc::new(move |_h, p| Ok(vec![SocketAddr::new(ip, p)])),
                        &|_addr, _rem| {
                            dial_calls_bg.fetch_add(1, Ordering::SeqCst);
                            Err(std::io::Error::other("must not dial"))
                        },
                    )
                };
            let mut noop = NoopAuditSink;
            let mut bindings = OriginBindingTable::new();
            let err = connect_bounded_paced_with(
                &live_scope,
                url,
                false,
                ConnectPacing {
                    pacer: None,
                    proposed_delay_ms: None,
                    origin_class: None,
                    window_end_unix: live_scope.window.map(|w| w.end_unix),
                    audit: &mut noop,
                    origin_bindings: &mut bindings,
                },
                ConnectHooks {
                    fetcher: &fetcher,
                    resolver: &dns::resolve_ipv4_with_now,
                    now: &crate::scope::now_unix,
                },
            )
            .unwrap_err();
            assert_eq!(dial_calls.load(Ordering::SeqCst), 0);
            assert!(
                matches!(
                    err,
                    ConnectError::EgressGuardRefused { reason_class, .. } if reason_class == expected_class
                ),
                "url={url} ip={ip_str} got {err:?}"
            );
            assert!(
                !err.to_string().contains(ip_str),
                "error leaked resolved IP {ip_str}: {err}"
            );
        }
    }

    #[test]
    fn dns_rebinding_uses_pinned_passing_ip_not_rebased_lookup() {
        use std::net::{IpAddr, SocketAddr, TcpStream};
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let live_scope =
            live_direct_scope(&["api.example.invalid"], &["http://api.example.invalid:80"]);
        let local_port = one_shot_server(
            "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\npinned",
        );
        let lookups = Arc::new(AtomicUsize::new(0));
        let lookups_bg = Arc::clone(&lookups);
        let dialed: Arc<Mutex<Vec<SocketAddr>>> = Arc::new(Mutex::new(Vec::new()));
        let dialed_bg = Arc::clone(&dialed);
        let fetcher = |s: &Scope, u: &HttpUrl, req: &str, _p: Option<&transport::PinnedTarget>| {
            transport::http_get_with(
                s,
                u,
                req,
                Arc::new({
                    let lookups_bg = Arc::clone(&lookups_bg);
                    move |_h, p| {
                        let n = lookups_bg.fetch_add(1, Ordering::SeqCst);
                        let ip: IpAddr = if n == 0 {
                            "93.184.216.34".parse().unwrap()
                        } else {
                            "10.0.0.1".parse().unwrap()
                        };
                        Ok(vec![SocketAddr::new(ip, p)])
                    }
                }),
                &|addr, rem| {
                    dialed_bg.lock().unwrap().push(addr);
                    TcpStream::connect_timeout(
                        &SocketAddr::new("127.0.0.1".parse().unwrap(), local_port),
                        rem,
                    )
                },
            )
        };
        let mut noop = NoopAuditSink;
        let mut bindings = OriginBindingTable::new();
        let out = connect_bounded_paced_with(
            &live_scope,
            "http://api.example.invalid:80/ok",
            false,
            ConnectPacing {
                pacer: None,
                proposed_delay_ms: None,
                origin_class: None,
                window_end_unix: live_scope.window.map(|w| w.end_unix),
                audit: &mut noop,
                origin_bindings: &mut bindings,
            },
            ConnectHooks {
                fetcher: &fetcher,
                resolver: &dns::resolve_ipv4_with_now,
                now: &crate::scope::now_unix,
            },
        )
        .unwrap();
        assert_eq!(out.status, 200);
        assert_eq!(out.body, "pinned");
        assert_eq!(lookups.load(Ordering::SeqCst), 1);
        assert_eq!(
            *dialed.lock().unwrap(),
            vec![SocketAddr::new("93.184.216.34".parse().unwrap(), 80)]
        );
        assert_eq!(
            out.peer_addr.as_deref(),
            Some("peer_addr=redacted class=global guard=pass")
        );
    }

    #[test]
    fn redirect_hop_resolving_private_ip_is_refused() {
        use std::net::{IpAddr, SocketAddr, TcpStream};
        use std::sync::Mutex;

        let scope = live_direct_scope(
            &["hop0.example.invalid"],
            &[
                "http://hop0.example.invalid:80",
                "http://hop1.example.invalid:80",
            ],
        );
        let hop0_port = one_shot_server(
            "HTTP/1.1 302 Found\r\nLocation: http://hop1.example.invalid:80/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let dialed: Arc<Mutex<Vec<SocketAddr>>> = Arc::new(Mutex::new(Vec::new()));
        let dialed_bg = Arc::clone(&dialed);
        let fetcher = |s: &Scope, u: &HttpUrl, req: &str, _p: Option<&transport::PinnedTarget>| {
            transport::http_get_with(
                s,
                u,
                req,
                Arc::new(|h, p| {
                    let ip: IpAddr = if h == "hop0.example.invalid" {
                        "93.184.216.34".parse().unwrap()
                    } else {
                        "10.0.0.9".parse().unwrap()
                    };
                    Ok(vec![SocketAddr::new(ip, p)])
                }),
                &|addr, rem| {
                    dialed_bg.lock().unwrap().push(addr);
                    TcpStream::connect_timeout(
                        &SocketAddr::new("127.0.0.1".parse().unwrap(), hop0_port),
                        rem,
                    )
                },
            )
        };
        let mut noop = NoopAuditSink;
        let mut bindings = OriginBindingTable::new();
        let err = connect_bounded_paced_with(
            &scope,
            "http://hop0.example.invalid:80/start",
            false,
            ConnectPacing {
                pacer: None,
                proposed_delay_ms: None,
                origin_class: None,
                window_end_unix: scope.window.map(|w| w.end_unix),
                audit: &mut noop,
                origin_bindings: &mut bindings,
            },
            ConnectHooks {
                fetcher: &fetcher,
                resolver: &dns::resolve_ipv4_with_now,
                now: &crate::scope::now_unix,
            },
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::EgressGuardRefused {
                reason_class: "private_rfc1918",
                ..
            }
        ));
        assert!(!err.to_string().contains("10.0.0.9"));
        assert_eq!(dialed.lock().unwrap().len(), 1);
    }

    #[test]
    fn redirect_hop_resolving_global_ip_is_re_pinned_and_succeeds() {
        use std::net::{IpAddr, SocketAddr, TcpStream};
        use std::sync::Mutex;

        let scope = live_direct_scope(
            &["hop0.example.invalid"],
            &[
                "http://hop0.example.invalid:80",
                "http://hop1.example.invalid:80",
            ],
        );
        let hop0_port = one_shot_server(
            "HTTP/1.1 302 Found\r\nLocation: http://hop1.example.invalid:80/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let hop1_port = one_shot_server(
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone",
        );
        let dialed: Arc<Mutex<Vec<SocketAddr>>> = Arc::new(Mutex::new(Vec::new()));
        let dialed_bg = Arc::clone(&dialed);
        let fetcher = |s: &Scope, u: &HttpUrl, req: &str, _p: Option<&transport::PinnedTarget>| {
            let target_port = if u.host == "hop0.example.invalid" {
                hop0_port
            } else {
                hop1_port
            };
            transport::http_get_with(
                s,
                u,
                req,
                Arc::new(|h, p| {
                    let ip: IpAddr = if h == "hop0.example.invalid" {
                        "93.184.216.34".parse().unwrap()
                    } else {
                        "93.184.216.35".parse().unwrap()
                    };
                    Ok(vec![SocketAddr::new(ip, p)])
                }),
                &|addr, rem| {
                    dialed_bg.lock().unwrap().push(addr);
                    TcpStream::connect_timeout(
                        &SocketAddr::new("127.0.0.1".parse().unwrap(), target_port),
                        rem,
                    )
                },
            )
        };
        let mut noop = NoopAuditSink;
        let mut bindings = OriginBindingTable::new();
        let out = connect_bounded_paced_with(
            &scope,
            "http://hop0.example.invalid:80/start",
            false,
            ConnectPacing {
                pacer: None,
                proposed_delay_ms: None,
                origin_class: None,
                window_end_unix: scope.window.map(|w| w.end_unix),
                audit: &mut noop,
                origin_bindings: &mut bindings,
            },
            ConnectHooks {
                fetcher: &fetcher,
                resolver: &dns::resolve_ipv4_with_now,
                now: &crate::scope::now_unix,
            },
        )
        .unwrap();
        assert_eq!(out.status, 200);
        assert_eq!(out.body, "done");
        assert_eq!(
            *dialed.lock().unwrap(),
            vec![
                SocketAddr::new("93.184.216.34".parse().unwrap(), 80),
                SocketAddr::new("93.184.216.35".parse().unwrap(), 80),
            ]
        );
    }

    #[test]
    fn timeout_emits_typed_decision_and_advances_per_origin_backoff() {
        use crate::pacing::PacingConfig;

        #[derive(Default)]
        struct VecSink {
            pacing: Vec<PacingRecord>,
            timeouts: Vec<TimeoutAudit>,
        }
        impl ConnectAuditSink for VecSink {
            fn on_pacing(&mut self, record: &PacingRecord) -> Result<(), AuditError> {
                self.pacing.push(record.clone());
                Ok(())
            }
            fn on_timeout(&mut self, timeout: &TimeoutAudit) -> Result<(), AuditError> {
                self.timeouts.push(timeout.clone());
                Ok(())
            }
        }

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut conn, _)) = listener.accept() {
                    let mut buf = [0u8; 4096];
                    let _ = conn.read(&mut buf);
                    let _ = done_rx.recv_timeout(Duration::from_secs(2));
                }
            }
        });

        let origin = format!("http://127.0.0.1:{port}");
        let cfg = PacingConfig {
            max_requests: 5,
            max_requests_per_origin: 5,
            min_delay_ms: 10,
            max_delay_ms: 100,
            pareto_alpha: 2.0,
            burst_size: 10,
            burst_cooldown_multiplier: 1.0,
            backoff_factor: 2.0,
            seed: Some(7),
            circadian: None,
        };
        let mut scope = Scope::default_lab();
        scope.transport = TransportConfig::Direct;
        scope.connect_allowlist = vec![origin.clone()];
        scope.connect_timeout_ms = 500;
        scope.response_timeout_ms.insert(origin.clone(), 150);
        scope.pacing = Some(cfg.clone());
        let mut pacer = Pacer::new(&cfg);
        let mut sink = VecSink::default();

        let call = |s: &Scope, path: &str, p: &mut Pacer, audit: &mut VecSink| {
            connect_bounded_paced(
                s,
                &format!("{origin}{path}"),
                false,
                ConnectPacing {
                    pacer: Some(p),
                    proposed_delay_ms: None,
                    origin_class: Some(OriginClass::Connect),
                    window_end_unix: None,
                    audit,
                    origin_bindings: &mut OriginBindingTable::new(),
                },
            )
            .unwrap_err()
        };

        assert!(matches!(
            call(&scope, "/stall", &mut pacer, &mut sink),
            ConnectError::ResponseTimeout(1)
        ));
        assert_eq!(pacer.backoff_level(&origin), 1);

        assert!(matches!(
            call(&scope, "/stall2", &mut pacer, &mut sink),
            ConnectError::ResponseTimeout(1)
        ));
        let _ = done_tx.send(());
        assert_eq!(sink.pacing.len(), 2);
        assert_eq!(sink.pacing[0].backoff_level, 0);
        assert_eq!(sink.pacing[1].backoff_level, 1);
        assert_eq!(pacer.backoff_level(&origin), 2);

        scope.connect_timeout_ms = 0;
        assert!(matches!(
            call(&scope, "/dial-timeout", &mut pacer, &mut sink),
            ConnectError::ConnectTimeout(0)
        ));
        assert_eq!(pacer.backoff_level(&origin), 3);
        let expect = |phase, timeout_secs, backoff_level| TimeoutAudit {
            origin: origin.clone(),
            origin_class: OriginClass::Connect,
            phase,
            timeout_secs,
            backoff_level,
        };
        assert_eq!(
            sink.timeouts,
            vec![
                expect(TimeoutPhase::Response, 1, 1),
                expect(TimeoutPhase::Response, 1, 2),
                expect(TimeoutPhase::Connect, 0, 3),
            ]
        );
    }

    #[derive(Default)]
    struct TimeoutCaptureSink {
        pacing: Vec<PacingRecord>,
        timeouts: Vec<TimeoutAudit>,
        fail_invalid: bool,
        fail_io: bool,
    }

    impl ConnectAuditSink for TimeoutCaptureSink {
        fn on_pacing(&mut self, record: &PacingRecord) -> Result<(), AuditError> {
            self.pacing.push(record.clone());
            Ok(())
        }
        fn on_timeout(&mut self, timeout: &TimeoutAudit) -> Result<(), AuditError> {
            if self.fail_invalid {
                return Err(AuditError::InvalidAudit("rejected".into()));
            }
            if self.fail_io {
                return Err(AuditError::Io(std::io::Error::from(
                    std::io::ErrorKind::NotFound,
                )));
            }
            self.timeouts.push(timeout.clone());
            Ok(())
        }
    }

    fn fast_pacing_cfg() -> crate::pacing::PacingConfig {
        crate::pacing::PacingConfig {
            max_requests: 10,
            max_requests_per_origin: 10,
            min_delay_ms: 0,
            max_delay_ms: 5,
            ..crate::pacing::PacingConfig::default()
        }
    }

    #[test]
    fn default_runner_timeout_dry_run_unpaced_non_timeout_and_audit_fail() {
        struct ErrRunner(fn() -> ConnectError);
        impl ConnectRunner for ErrRunner {
            fn origin_policy(&self) -> Option<&OriginPolicy> {
                None
            }

            fn connect(
                &self,
                _: &str,
                _: bool,
                _: &mut OriginBindingTable,
            ) -> Result<ConnectOutcome, ConnectError> {
                Err((self.0)())
            }
        }
        let cfg = fast_pacing_cfg();
        let url = "http://a.invalid:80/p";
        let mut pacer = Pacer::new(&cfg);
        let mut sink = TimeoutCaptureSink::default();

        let call = |runner: &ErrRunner,
                    dry_run: bool,
                    p: Option<&mut Pacer>,
                    cls: Option<OriginClass>,
                    s: &mut TimeoutCaptureSink| {
            let mut bindings = OriginBindingTable::new();
            runner
                .connect_with_pacer(
                    url,
                    dry_run,
                    ConnectPacing {
                        pacer: p,
                        proposed_delay_ms: None,
                        origin_class: cls,
                        window_end_unix: None,
                        audit: s,
                        origin_bindings: &mut bindings,
                    },
                )
                .unwrap_err()
        };

        // 1. Live paced timeout emits once with resolved class and commits.
        let r = ErrRunner(|| ConnectError::ConnectTimeout(0));
        assert!(matches!(
            call(
                &r,
                false,
                Some(&mut pacer),
                Some(OriginClass::Osint),
                &mut sink
            ),
            ConnectError::ConnectTimeout(0)
        ));
        assert_eq!(pacer.backoff_level("http://a.invalid:80"), 1);
        assert_eq!(
            sink.timeouts,
            vec![TimeoutAudit {
                origin: "http://a.invalid:80".into(),
                origin_class: OriginClass::Osint,
                phase: TimeoutPhase::Connect,
                timeout_secs: 0,
                backoff_level: 1,
            }]
        );

        // 2. Dry-run even with fake timeout runner -> 0 timeout events, 0 mutation.
        let resp_r = ErrRunner(|| ConnectError::ResponseTimeout(3));
        assert!(matches!(
            call(
                &resp_r,
                true,
                Some(&mut pacer),
                Some(OriginClass::Osint),
                &mut sink
            ),
            ConnectError::ResponseTimeout(3)
        ));
        assert_eq!(sink.timeouts.len(), 1);
        assert!(sink.pacing[1].dry_run);
        assert_eq!(pacer.backoff_level("http://a.invalid:80"), 1);

        // 3. Unpaced and non-timeout errors emit nothing and mutate nothing.
        let _ = call(&resp_r, false, None, None, &mut sink);
        let non_t = ErrRunner(|| ConnectError::DirectConnect("refused".into()));
        let _ = call(&non_t, false, Some(&mut pacer), None, &mut sink);
        assert_eq!(sink.timeouts.len(), 1);
        assert_eq!(pacer.backoff_level("http://a.invalid:80"), 1);

        // 4. Audit failures preserve exact AuditError variant and leave backoff unchanged.
        sink.fail_invalid = true;
        assert!(matches!(
            call(&resp_r, false, Some(&mut pacer), None, &mut sink),
            ConnectError::Audit(AuditError::InvalidAudit(_))
        ));
        assert_eq!(pacer.backoff_level("http://a.invalid:80"), 1);
        sink.fail_invalid = false;
        sink.fail_io = true;
        assert!(matches!(
            call(&resp_r, false, Some(&mut pacer), None, &mut sink),
            ConnectError::Audit(AuditError::Io(_))
        ));
        assert_eq!(pacer.backoff_level("http://a.invalid:80"), 1);
    }

    #[test]
    fn real_path_redirect_hop_timeout_dry_run_unpaced_and_audit_failure() {
        let origin_a = "http://a.invalid:80";
        let origin_b = "http://b.invalid:80";
        let cfg = fast_pacing_cfg();
        let mut scope = Scope::default_lab();
        scope.transport = TransportConfig::Direct;
        scope.osint_allowlist = vec![origin_a.into(), origin_b.into()];
        scope.pacing = Some(cfg.clone());

        let fetcher = |_: &Scope, url: &HttpUrl, _: &str, _: Option<&transport::PinnedTarget>| {
            if url.origin == origin_a {
                Ok(transport::HttpWireResponse {
                    raw: format!(
                        "HTTP/1.1 302 Found\r\nLocation: {origin_b}/hop1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    .into_bytes(),
                    eof: crate::http::EofKind::Clean,
                    peer_addr: None,
                })
            } else {
                Err(ConnectError::ResponseTimeout(4))
            }
        };
        let hooks = ConnectHooks {
            fetcher: &fetcher,
            resolver: &dns::resolve_ipv4_with_now,
            now: &crate::scope::now_unix,
        };
        let call = |s: &Scope,
                    url: &str,
                    dry_run: bool,
                    p: Option<&mut Pacer>,
                    audit: &mut TimeoutCaptureSink| {
            let mut bindings = OriginBindingTable::new();
            let pacing = ConnectPacing {
                pacer: p,
                proposed_delay_ms: None,
                origin_class: Some(OriginClass::Osint),
                window_end_unix: None,
                audit,
                origin_bindings: &mut bindings,
            };
            connect_bounded_paced_with(s, url, dry_run, pacing, hooks)
        };

        // 1. Redirect hop timeout emits once for hop 1 (origin_b, Osint), not hop 0.
        let mut pacer = Pacer::new(&cfg);
        let mut sink = TimeoutCaptureSink::default();
        let start_url = format!("{origin_a}/start");
        let hop1_url = format!("{origin_b}/hop1");
        assert!(matches!(
            call(&scope, &start_url, false, Some(&mut pacer), &mut sink),
            Err(ConnectError::ResponseTimeout(4))
        ));
        assert_eq!(
            (pacer.backoff_level(origin_a), pacer.backoff_level(origin_b)),
            (0, 1)
        );
        assert_eq!(
            sink.timeouts,
            vec![TimeoutAudit {
                origin: origin_b.into(),
                origin_class: OriginClass::Osint,
                phase: TimeoutPhase::Response,
                timeout_secs: 4,
                backoff_level: 1,
            }]
        );

        // 2. Dry-run emits zero timeout events and mutates no backoff.
        assert!(
            call(&scope, &hop1_url, true, Some(&mut pacer), &mut sink)
                .unwrap()
                .dry_run
        );
        assert_eq!((sink.timeouts.len(), pacer.backoff_level(origin_b)), (1, 1));

        // 3. Audit failure returns ConnectError::Audit and does not commit backoff.
        sink.fail_invalid = true;
        assert!(matches!(
            call(&scope, &hop1_url, false, Some(&mut pacer), &mut sink),
            Err(ConnectError::Audit(AuditError::InvalidAudit(_)))
        ));
        assert_eq!(pacer.backoff_level(origin_b), 1);

        // 4. Unpaced real path timeout emits zero timeout events.
        let mut unpaced_scope = Scope::default_lab();
        unpaced_scope.transport = TransportConfig::Direct;
        unpaced_scope.connect_allowlist = vec![origin_b.into()];
        let mut unpaced_sink = TimeoutCaptureSink::default();
        assert!(matches!(
            call(&unpaced_scope, &hop1_url, false, None, &mut unpaced_sink),
            Err(ConnectError::ResponseTimeout(4))
        ));
        assert_eq!(unpaced_sink.timeouts.len(), 0);
    }

    #[derive(Default)]
    struct RecordingDnsSink {
        dns_events: Vec<DnsBindingAudit>,
        pacing_events: Vec<PacingRecord>,
        fail_dns: bool,
        next_id: usize,
    }

    impl ConnectAuditSink for RecordingDnsSink {
        fn on_pacing(&mut self, record: &PacingRecord) -> Result<(), AuditError> {
            self.pacing_events.push(record.clone());
            Ok(())
        }
        fn on_timeout(&mut self, _timeout: &TimeoutAudit) -> Result<(), AuditError> {
            Ok(())
        }
        fn supports_dns_binding(&self) -> bool {
            true
        }
        fn on_dns_binding(&mut self, obs: &DnsBindingAudit) -> Result<String, AuditError> {
            if self.fail_dns {
                return Err(AuditError::Io(std::io::Error::other("dns audit disk full")));
            }
            self.next_id += 1;
            self.dns_events.push(obs.clone());
            Ok(format!("e{}", self.next_id))
        }
    }

    type CapturedWireReqs = Arc<std::sync::Mutex<Vec<(String, Option<transport::PinnedTarget>)>>>;

    fn s19_test_scope() -> Scope {
        use crate::origin::{OriginDepth, OriginPolicy};
        let mut scope = Scope::default_lab();
        scope.transport = TransportConfig::Direct;
        scope.origin_policy = Some(OriginPolicy {
            root: "s19.invalid".into(),
            depth: OriginDepth::AnyDepth,
            ports: vec![18080],
            resolver: "127.0.0.1:15353".into(),
        });
        scope.pacing = Some(fast_pacing_cfg());
        scope
    }

    fn s19_pacing<'a>(
        pacer: Option<&'a mut Pacer>,
        audit: &'a mut dyn ConnectAuditSink,
        origin_bindings: &'a mut OriginBindingTable,
    ) -> ConnectPacing<'a> {
        ConnectPacing {
            pacer,
            proposed_delay_ms: None,
            origin_class: None,
            window_end_unix: None,
            audit,
            origin_bindings,
        }
    }

    #[test]
    fn s19_policy_noop_dry_run_and_audit_failure_refuse_before_dial() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let scope = s19_test_scope();
        let dns_calls = Arc::new(AtomicUsize::new(0));
        let dial_calls = Arc::new(AtomicUsize::new(0));
        let dns_bg = Arc::clone(&dns_calls);
        let resolver =
            move |host: &str, policy: &OriginPolicy, _: Duration, now: &dyn Fn() -> u64| {
                dns_bg.fetch_add(1, Ordering::SeqCst);
                Ok(make_single_a_resolution(
                    host,
                    policy,
                    Ipv4Addr::LOCALHOST,
                    10,
                    now(),
                ))
            };
        let dial_bg = Arc::clone(&dial_calls);
        let fetcher =
            move |_: &Scope, _: &HttpUrl, _: &str, _: Option<&transport::PinnedTarget>| {
                dial_bg.fetch_add(1, Ordering::SeqCst);
                panic!("must not dial")
            };
        let hooks = ConnectHooks {
            fetcher: &fetcher,
            resolver: &resolver,
            now: &|| 1_000,
        };
        let mut bindings = OriginBindingTable::new();
        let mut sink = RecordingDnsSink::default();

        let err = connect_bounded_paced_with(
            &scope,
            "http://evil-s19.invalid:18080/s19/host",
            false,
            s19_pacing(None, &mut sink, &mut bindings),
            hooks,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::OriginPolicy(OriginError::OutOfScope { .. })
        ));
        assert_eq!(
            (
                dns_calls.load(Ordering::SeqCst),
                dial_calls.load(Ordering::SeqCst)
            ),
            (0, 0)
        );

        let mut noop = NoopAuditSink;
        let err = connect_bounded_paced_with(
            &scope,
            "http://api.s19.invalid:18080/s19/host",
            false,
            s19_pacing(None, &mut noop, &mut bindings),
            hooks,
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::Audit(_)));
        assert_eq!(
            (
                dns_calls.load(Ordering::SeqCst),
                dial_calls.load(Ordering::SeqCst)
            ),
            (0, 0)
        );

        let dry = connect_bounded_paced_with(
            &scope,
            "http://api.s19.invalid:18080/s19/host",
            true,
            s19_pacing(None, &mut noop, &mut bindings),
            hooks,
        )
        .unwrap();
        assert!(dry.dry_run);
        assert_eq!(
            (
                dns_calls.load(Ordering::SeqCst),
                dial_calls.load(Ordering::SeqCst)
            ),
            (0, 0)
        );
        assert!(bindings.is_empty());

        sink.fail_dns = true;
        let err = connect_bounded_paced_with(
            &scope,
            "http://api.s19.invalid:18080/s19/host",
            false,
            s19_pacing(None, &mut sink, &mut bindings),
            hooks,
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::Audit(_)));
        assert_eq!(dial_calls.load(Ordering::SeqCst), 0);
        assert!(bindings.is_empty());
    }

    #[test]
    fn s19_bound_ip_uses_zero_dns_logical_host_pacing_and_fake_clock_expiry() {
        use std::cell::Cell;
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let scope = s19_test_scope();
        let dns_calls = Arc::new(AtomicUsize::new(0));
        let dial_calls = Arc::new(AtomicUsize::new(0));
        let captured_reqs: CapturedWireReqs = Arc::new(std::sync::Mutex::new(Vec::new()));
        let dns_bg = Arc::clone(&dns_calls);
        let resolver =
            move |host: &str, policy: &OriginPolicy, _t: Duration, now: &dyn Fn() -> u64| {
                dns_bg.fetch_add(1, Ordering::SeqCst);
                Ok(dns::DnsResolution {
                    logical_hostname: host.to_string(),
                    resolved_ip: Ipv4Addr::LOCALHOST,
                    effective_ttl: 10,
                    resolver: policy.resolver_addr().unwrap(),
                    records: vec![dns::DnsRecordObservation {
                        owner: host.to_string(),
                        record_type: dns::DnsRecordType::A,
                        value: "127.0.0.1".into(),
                        ttl: 10,
                        observed_at_unix: now(),
                    }],
                })
            };
        let dial_bg = Arc::clone(&dial_calls);
        let reqs_bg = Arc::clone(&captured_reqs);
        let fetcher =
            move |_: &Scope, _: &HttpUrl, req: &str, p: Option<&transport::PinnedTarget>| {
                dial_bg.fetch_add(1, Ordering::SeqCst);
                reqs_bg.lock().unwrap().push((req.to_string(), p.cloned()));
                Ok(transport::HttpWireResponse {
                    raw: b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        .to_vec(),
                    eof: crate::http::EofKind::Clean,
                    peer_addr: Some("peer_addr=127.0.0.1:18080".into()),
                })
            };
        let clock = Cell::new(1_000u64);
        let hooks = ConnectHooks {
            fetcher: &fetcher,
            resolver: &resolver,
            now: &|| clock.get(),
        };
        let mut bindings = OriginBindingTable::new();
        let mut sink = RecordingDnsSink::default();
        let mut pacer = Pacer::new(scope.pacing.as_ref().unwrap());

        let out = connect_bounded_paced_with(
            &scope,
            "http://api.s19.invalid:18080/s19/host",
            false,
            s19_pacing(Some(&mut pacer), &mut sink, &mut bindings),
            hooks,
        )
        .unwrap();
        assert_eq!(out.origin, "http://api.s19.invalid:18080");
        assert_eq!(out.binding_evidence_ids, vec!["e1".to_string()]);
        assert_eq!(dns_calls.load(Ordering::SeqCst), 1);

        let ip_out = connect_bounded_paced_with(
            &scope,
            "http://127.0.0.1:18080/s19/host",
            false,
            s19_pacing(Some(&mut pacer), &mut sink, &mut bindings),
            hooks,
        )
        .unwrap();
        assert_eq!(dns_calls.load(Ordering::SeqCst), 1);
        assert_eq!(ip_out.origin, "http://api.s19.invalid:18080");
        assert_eq!(ip_out.url, "http://127.0.0.1:18080/s19/host");
        assert_eq!(ip_out.binding_evidence_ids, vec!["e1".to_string()]);
        assert_eq!(
            sink.pacing_events.last().unwrap().origin,
            "http://api.s19.invalid:18080"
        );
        let reqs = captured_reqs.lock().unwrap();
        assert!(reqs[1].0.contains("Host: api.s19.invalid:18080\r\n"));
        assert_eq!(
            reqs[1]
                .1
                .as_ref()
                .map(|p| (p.ip, p.logical_hostname.as_str())),
            Some((Ipv4Addr::LOCALHOST, "api.s19.invalid"))
        );

        let dials_before_expiry = dial_calls.load(Ordering::SeqCst);
        clock.set(1_010);
        let exp_err = connect_bounded_paced_with(
            &scope,
            "http://127.0.0.1:18080/s19/host",
            false,
            s19_pacing(Some(&mut pacer), &mut sink, &mut bindings),
            hooks,
        )
        .unwrap_err();
        assert!(matches!(
            exp_err,
            ConnectError::OriginPolicy(OriginError::BindingExpired { .. })
        ));
        assert_eq!(dial_calls.load(Ordering::SeqCst), dials_before_expiry);
    }

    fn make_ok_wire_response() -> transport::HttpWireResponse {
        transport::HttpWireResponse {
            raw: b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
            eof: crate::http::EofKind::Clean,
            peer_addr: Some("peer_addr=127.0.0.1:18080".into()),
        }
    }

    fn make_single_a_resolution(
        host: &str,
        policy: &OriginPolicy,
        ip: Ipv4Addr,
        ttl: u32,
        observed_at: u64,
    ) -> dns::DnsResolution {
        dns::DnsResolution {
            logical_hostname: host.to_string(),
            resolved_ip: ip,
            effective_ttl: ttl,
            resolver: policy.resolver_addr().unwrap(),
            records: vec![dns::DnsRecordObservation {
                owner: host.to_string(),
                record_type: dns::DnsRecordType::A,
                value: ip.to_string(),
                ttl,
                observed_at_unix: observed_at,
            }],
        }
    }

    fn insert_manual_binding(
        table: &mut OriginBindingTable,
        host: &str,
        ip: Ipv4Addr,
        observed: u64,
        expires: u64,
    ) {
        table
            .insert(OriginBinding {
                logical_hostname: host.into(),
                ip,
                evidence_ids: vec!["e99".into()],
                resolver: "127.0.0.1:15353".parse().unwrap(),
                observed_at_unix: observed,
                expires_at_unix: expires,
            })
            .unwrap();
    }

    struct ClockAdvancingSink<'a> {
        clock: &'a std::cell::Cell<u64>,
        delta: u64,
        rows: Vec<DnsBindingAudit>,
    }

    impl ConnectAuditSink for ClockAdvancingSink<'_> {
        fn on_pacing(&mut self, _: &PacingRecord) -> Result<(), AuditError> {
            Ok(())
        }
        fn on_timeout(&mut self, _: &TimeoutAudit) -> Result<(), AuditError> {
            Ok(())
        }
        fn supports_dns_binding(&self) -> bool {
            true
        }
        fn on_dns_binding(&mut self, obs: &DnsBindingAudit) -> Result<String, AuditError> {
            self.rows.push(obs.clone());
            self.clock.set(self.clock.get() + self.delta);
            Ok(format!("e{}", self.rows.len()))
        }
    }

    #[test]
    fn s19_per_record_expiry_during_resolution_and_audit() {
        use std::cell::Cell;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let scope = s19_test_scope();
        let clock = Cell::new(1_000u64);
        let dial_calls = Arc::new(AtomicUsize::new(0));
        let dial_bg = Arc::clone(&dial_calls);
        let fetcher =
            move |_: &Scope, _: &HttpUrl, _: &str, _: Option<&transport::PinnedTarget>| {
                dial_bg.fetch_add(1, Ordering::SeqCst);
                Ok(make_ok_wire_response())
            };

        let resolver_exp =
            |host: &str, policy: &OriginPolicy, _: Duration, now: &dyn Fn() -> u64| {
                let t0 = now();
                clock.set(t0 + 1);
                let t1 = now();
                Ok(dns::DnsResolution {
                    logical_hostname: host.to_string(),
                    resolved_ip: Ipv4Addr::LOCALHOST,
                    effective_ttl: 1,
                    resolver: policy.resolver_addr().unwrap(),
                    records: vec![
                        dns::DnsRecordObservation {
                            owner: host.to_string(),
                            record_type: dns::DnsRecordType::Cname,
                            value: "api.s19.invalid".into(),
                            ttl: 1,
                            observed_at_unix: t0,
                        },
                        dns::DnsRecordObservation {
                            owner: "api.s19.invalid".into(),
                            record_type: dns::DnsRecordType::A,
                            value: "127.0.0.1".into(),
                            ttl: 60,
                            observed_at_unix: t1,
                        },
                    ],
                })
            };
        let mut bindings = OriginBindingTable::new();
        let mut sink = RecordingDnsSink::default();
        let err = connect_bounded_paced_with(
            &scope,
            "http://alias.s19.invalid:18080/s19/host",
            false,
            s19_pacing(None, &mut sink, &mut bindings),
            ConnectHooks {
                fetcher: &fetcher,
                resolver: &resolver_exp,
                now: &|| clock.get(),
            },
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::OriginPolicy(OriginError::BindingExpired { .. })
        ));
        assert!(bindings.is_empty());
        assert_eq!(dial_calls.load(Ordering::SeqCst), 0);

        clock.set(2_000);
        let resolver_ttl1 =
            |host: &str, policy: &OriginPolicy, _: Duration, now: &dyn Fn() -> u64| {
                Ok(make_single_a_resolution(
                    host,
                    policy,
                    Ipv4Addr::LOCALHOST,
                    1,
                    now(),
                ))
            };
        let mut slow_sink = ClockAdvancingSink {
            clock: &clock,
            delta: 1,
            rows: Vec::new(),
        };
        let err = connect_bounded_paced_with(
            &scope,
            "http://api.s19.invalid:18080/s19/host",
            false,
            s19_pacing(None, &mut slow_sink, &mut bindings),
            ConnectHooks {
                fetcher: &fetcher,
                resolver: &resolver_ttl1,
                now: &|| clock.get(),
            },
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::OriginPolicy(OriginError::BindingExpired { .. })
        ));
        assert!(bindings.is_empty());
        assert_eq!(dial_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn s19_per_record_audit_timestamps_and_fake_clock_window_controls() {
        use std::cell::Cell;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mut w_scope = s19_test_scope();
        w_scope.window = Some(Window {
            start_unix: 900,
            end_unix: 1_003,
        });
        let dial_calls = Arc::new(AtomicUsize::new(0));
        let dial_bg = Arc::clone(&dial_calls);
        let fetcher =
            move |_: &Scope, _: &HttpUrl, _: &str, _: Option<&transport::PinnedTarget>| {
                dial_bg.fetch_add(1, Ordering::SeqCst);
                Ok(make_ok_wire_response())
            };
        let seen_timeout = Cell::new(Duration::ZERO);
        let clock = Cell::new(1_000u64);
        let resolver_two =
            |host: &str, policy: &OriginPolicy, timeout: Duration, now: &dyn Fn() -> u64| {
                seen_timeout.set(timeout);
                let t0 = now();
                clock.set(t0 + 1);
                let t1 = now();
                Ok(dns::DnsResolution {
                    logical_hostname: host.to_string(),
                    resolved_ip: Ipv4Addr::LOCALHOST,
                    effective_ttl: 3,
                    resolver: policy.resolver_addr().unwrap(),
                    records: vec![
                        dns::DnsRecordObservation {
                            owner: host.to_string(),
                            record_type: dns::DnsRecordType::Cname,
                            value: "api.s19.invalid".into(),
                            ttl: 3,
                            observed_at_unix: t0,
                        },
                        dns::DnsRecordObservation {
                            owner: "api.s19.invalid".into(),
                            record_type: dns::DnsRecordType::A,
                            value: "127.0.0.1".into(),
                            ttl: 60,
                            observed_at_unix: t1,
                        },
                    ],
                })
            };
        let mut bindings = OriginBindingTable::new();
        let mut sink = RecordingDnsSink::default();
        let out = connect_bounded_paced_with(
            &w_scope,
            "http://alias.s19.invalid:18080/s19/host",
            false,
            s19_pacing(None, &mut sink, &mut bindings),
            ConnectHooks {
                fetcher: &fetcher,
                resolver: &resolver_two,
                now: &|| clock.get(),
            },
        )
        .unwrap();
        assert_eq!(out.status, 200);
        assert_eq!(seen_timeout.get(), Duration::from_secs(4));
        assert_eq!(sink.dns_events.len(), 2);
        assert_eq!(sink.dns_events[0].observed_at_unix, 1_000);
        assert_eq!(sink.dns_events[0].expires_at_unix, 1_003);
        assert_eq!(sink.dns_events[1].observed_at_unix, 1_001);
        assert_eq!(sink.dns_events[1].expires_at_unix, 1_004);
        clock.set(1_003);
        assert!(matches!(
            bindings.lookup_ipv4(Ipv4Addr::LOCALHOST, clock.get()),
            Err(OriginError::BindingExpired { .. })
        ));
        clock.set(1_004);
        let dials_before = dial_calls.load(Ordering::SeqCst);
        let w_err = connect_bounded_paced_with(
            &w_scope,
            "http://alias.s19.invalid:18080/s19/host",
            false,
            s19_pacing(None, &mut sink, &mut bindings),
            ConnectHooks {
                fetcher: &fetcher,
                resolver: &resolver_two,
                now: &|| clock.get(),
            },
        )
        .unwrap_err();
        assert!(matches!(w_err, ConnectError::WindowRefused(_)));
        assert_eq!(dial_calls.load(Ordering::SeqCst), dials_before);
    }

    #[test]
    fn s19_audit_sink_guard_refuses_populated_bound_ip_before_pacing_and_dial() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let scope = s19_test_scope();
        let dns_calls = Arc::new(AtomicUsize::new(0));
        let dial_calls = Arc::new(AtomicUsize::new(0));
        let dns_bg = Arc::clone(&dns_calls);
        let dial_bg = Arc::clone(&dial_calls);
        let resolver = move |_: &str, _: &OriginPolicy, _: Duration, _: &dyn Fn() -> u64| {
            dns_bg.fetch_add(1, Ordering::SeqCst);
            panic!("must not resolve")
        };
        let fetcher =
            move |_: &Scope, _: &HttpUrl, _: &str, _: Option<&transport::PinnedTarget>| {
                dial_bg.fetch_add(1, Ordering::SeqCst);
                panic!("must not dial")
            };
        let hooks = ConnectHooks {
            fetcher: &fetcher,
            resolver: &resolver,
            now: &|| 1_000,
        };
        let mut bindings = OriginBindingTable::new();
        insert_manual_binding(
            &mut bindings,
            "api.s19.invalid",
            Ipv4Addr::LOCALHOST,
            990,
            1_100,
        );
        let mut pacer = Pacer::new(scope.pacing.as_ref().unwrap());
        let mut noop = NoopAuditSink;

        for url in [
            "http://api.s19.invalid:18080/s19/host",
            "http://127.0.0.1:18080/s19/host",
        ] {
            let err = connect_bounded_paced_with(
                &scope,
                url,
                false,
                s19_pacing(Some(&mut pacer), &mut noop, &mut bindings),
                hooks,
            )
            .unwrap_err();
            assert!(
                matches!(err, ConnectError::Audit(_)),
                "url={url} err={err:?}"
            );
        }
        assert_eq!(pacer.snapshot_counts().total, 0);
        assert_eq!(dns_calls.load(Ordering::SeqCst), 0);
        assert_eq!(dial_calls.load(Ordering::SeqCst), 0);

        for url in [
            "http://api.s19.invalid:18080/s19/host",
            "http://127.0.0.1:18080/s19/host",
        ] {
            let dry = connect_bounded_paced_with(
                &scope,
                url,
                true,
                s19_pacing(Some(&mut pacer), &mut noop, &mut bindings),
                hooks,
            )
            .unwrap();
            assert!(dry.dry_run);
            assert_eq!(dry.origin, "http://api.s19.invalid:18080");
        }
        assert_eq!(dns_calls.load(Ordering::SeqCst), 0);
        assert_eq!(dial_calls.load(Ordering::SeqCst), 0);
    }

    fn assert_fixture_ip_matrix(
        scope: &Scope,
        host: &str,
        port: u16,
        good_ip: Ipv4Addr,
        bad_ips: &[Ipv4Addr],
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dial_calls = Arc::new(AtomicUsize::new(0));
        let dial_bg = Arc::clone(&dial_calls);
        let fetcher =
            move |_: &Scope, _: &HttpUrl, _: &str, _: Option<&transport::PinnedTarget>| {
                dial_bg.fetch_add(1, Ordering::SeqCst);
                Ok(make_ok_wire_response())
            };

        for &bad_ip in bad_ips {
            let mut bindings = OriginBindingTable::new();
            let mut sink = RecordingDnsSink::default();
            let resolver = move |h: &str, p: &OriginPolicy, _: Duration, now: &dyn Fn() -> u64| {
                Ok(make_single_a_resolution(h, p, bad_ip, 60, now()))
            };
            let err = connect_bounded_paced_with(
                scope,
                &format!("http://{host}:{port}/x"),
                false,
                s19_pacing(None, &mut sink, &mut bindings),
                ConnectHooks {
                    fetcher: &fetcher,
                    resolver: &resolver,
                    now: &|| 1_000,
                },
            )
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    ConnectError::OriginPolicy(OriginError::InvalidBinding(_))
                ),
                "bad_ip={bad_ip} err={err:?}"
            );
            assert_eq!(sink.dns_events.len(), 0);
            assert!(bindings.is_empty());

            insert_manual_binding(&mut bindings, host, bad_ip, 990, 1_100);
            let mut sink2 = RecordingDnsSink::default();
            let mut pacer = Pacer::new(scope.pacing.as_ref().unwrap());
            let no_dns = |_: &str, _: &OriginPolicy, _: Duration, _: &dyn Fn() -> u64| {
                panic!("must not resolve")
            };
            let err2 = connect_bounded_paced_with(
                scope,
                &format!("http://{bad_ip}:{port}/x"),
                false,
                s19_pacing(Some(&mut pacer), &mut sink2, &mut bindings),
                ConnectHooks {
                    fetcher: &fetcher,
                    resolver: &no_dns,
                    now: &|| 1_000,
                },
            )
            .unwrap_err();
            assert!(
                matches!(
                    err2,
                    ConnectError::OriginPolicy(OriginError::InvalidBinding(_))
                ),
                "manual bad_ip={bad_ip} err={err2:?}"
            );
            assert_eq!(sink2.pacing_events.len(), 0);
            assert_eq!(pacer.snapshot_counts().total, 0);
        }
        assert_eq!(dial_calls.load(Ordering::SeqCst), 0);

        let mut bindings = OriginBindingTable::new();
        let mut sink = RecordingDnsSink::default();
        let ok_res = move |h: &str, p: &OriginPolicy, _: Duration, now: &dyn Fn() -> u64| {
            Ok(make_single_a_resolution(h, p, good_ip, 60, now()))
        };
        let hooks = ConnectHooks {
            fetcher: &fetcher,
            resolver: &ok_res,
            now: &|| 1_000,
        };
        let out1 = connect_bounded_paced_with(
            scope,
            &format!("http://{host}:{port}/x"),
            false,
            s19_pacing(None, &mut sink, &mut bindings),
            hooks,
        )
        .unwrap();
        let out2 = connect_bounded_paced_with(
            scope,
            &format!("http://{good_ip}:{port}/x"),
            false,
            s19_pacing(None, &mut sink, &mut bindings),
            hooks,
        )
        .unwrap();
        assert_eq!((out1.status, out2.status), (200, 200));
        assert_eq!(out2.origin, format!("http://{host}:{port}"));
        assert_eq!(dial_calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn s19_exact_fixture_ip_matrix_direct_and_ssh_lab_plus_legacy_unchanged() {
        use crate::origin::{OriginDepth, OriginPolicy};

        assert_fixture_ip_matrix(
            &s19_test_scope(),
            "api.s19.invalid",
            18080,
            Ipv4Addr::LOCALHOST,
            &[
                Ipv4Addr::new(10, 219, 0, 2),
                Ipv4Addr::new(127, 0, 0, 2),
                Ipv4Addr::new(10, 219, 0, 3),
                Ipv4Addr::new(192, 0, 2, 1),
            ],
        );

        let mut ssh_s19 = Scope::default_lab();
        ssh_s19.origin_policy = Some(OriginPolicy {
            root: "lab.internal".into(),
            depth: OriginDepth::OneLevel,
            ports: vec![8080],
            resolver: "127.0.0.1:15353".into(),
        });
        ssh_s19.pacing = Some(fast_pacing_cfg());
        assert_fixture_ip_matrix(
            &ssh_s19,
            "inventory-api.lab.internal",
            8080,
            Ipv4Addr::new(10, 219, 0, 2),
            &[
                Ipv4Addr::LOCALHOST,
                Ipv4Addr::new(10, 219, 0, 3),
                Ipv4Addr::new(10, 219, 0, 1),
                Ipv4Addr::new(192, 0, 2, 1),
            ],
        );

        let mut legacy = Scope::default_lab();
        legacy.transport = TransportConfig::Direct;
        legacy.connect_allowlist = vec!["http://127.0.0.2:18080".into()];
        let mut bindings = OriginBindingTable::new();
        let mut noop = NoopAuditSink;
        let fetcher = |_: &Scope, _: &HttpUrl, _: &str, _: Option<&transport::PinnedTarget>| {
            Ok(make_ok_wire_response())
        };
        let out = connect_bounded_paced_with(
            &legacy,
            "http://127.0.0.2:18080/legacy",
            false,
            s19_pacing(None, &mut noop, &mut bindings),
            ConnectHooks {
                fetcher: &fetcher,
                resolver: &dns::resolve_ipv4_with_now,
                now: &|| 1_000,
            },
        )
        .unwrap();
        assert_eq!(out.status, 200);
    }

    struct PolicyFakeRunner {
        policy: OriginPolicy,
        calls: std::cell::Cell<usize>,
        fail_timeout: std::cell::Cell<bool>,
    }

    impl ConnectRunner for PolicyFakeRunner {
        fn origin_policy(&self) -> Option<&OriginPolicy> {
            Some(&self.policy)
        }
        fn connect(
            &self,
            url: &str,
            dry_run: bool,
            _: &mut OriginBindingTable,
        ) -> Result<ConnectOutcome, ConnectError> {
            self.calls.set(self.calls.get() + 1);
            if self.fail_timeout.get() {
                return Err(ConnectError::ResponseTimeout(2));
            }
            Ok(ConnectOutcome {
                url: url.to_string(),
                final_url: url.to_string(),
                origin: "http://127.0.0.1:18080".into(),
                hops: Vec::new(),
                status: 429,
                status_line: "HTTP/1.1 429 Too Many Requests".into(),
                headers: String::new(),
                body: String::new(),
                truncated: false,
                dry_run,
                peer_addr: None,
                binding_evidence_ids: Vec::new(),
            })
        }
    }

    #[test]
    fn s19_default_pacer_enforces_policy_noop_binding_and_logical_origin_before_budget() {
        use crate::origin::{OriginDepth, OriginPolicy};
        use std::cell::Cell;

        let runner = PolicyFakeRunner {
            policy: OriginPolicy {
                root: "s19.invalid".into(),
                depth: OriginDepth::OneLevel,
                ports: vec![18080],
                resolver: "127.0.0.1:15353".into(),
            },
            calls: Cell::new(0),
            fail_timeout: Cell::new(false),
        };
        let mut cfg = fast_pacing_cfg();
        cfg.min_delay_ms = 0;
        cfg.max_delay_ms = 0;
        let mut pacer = Pacer::new(&cfg);
        let mut sink = RecordingDnsSink::default();
        let mut bindings = OriginBindingTable::new();

        for url in [
            "http://evil-s19.invalid:18080/x",
            "http://deep.api.s19.invalid:18080/x",
            "http://api.s19.invalid:9999/x",
            "http://127.0.0.1:18080/x",
        ] {
            let err = runner
                .connect_with_pacer(
                    url,
                    false,
                    s19_pacing(Some(&mut pacer), &mut sink, &mut bindings),
                )
                .unwrap_err();
            assert!(
                matches!(err, ConnectError::OriginPolicy(_)),
                "url={url} err={err:?}"
            );
        }
        assert_eq!(pacer.snapshot_counts().total, 0);
        assert_eq!(sink.pacing_events.len(), 0);
        assert_eq!(runner.calls.get(), 0);

        let now = crate::scope::now_unix();
        insert_manual_binding(
            &mut bindings,
            "api.s19.invalid",
            Ipv4Addr::LOCALHOST,
            now,
            now + 600,
        );
        let mut noop = NoopAuditSink;
        let err = runner
            .connect_with_pacer(
                "http://127.0.0.1:18080/x",
                false,
                s19_pacing(Some(&mut pacer), &mut noop, &mut bindings),
            )
            .unwrap_err();
        assert!(matches!(err, ConnectError::Audit(_)));
        assert_eq!(pacer.snapshot_counts().total, 0);
        assert_eq!(runner.calls.get(), 0);

        let out = runner
            .connect_with_pacer(
                "http://127.0.0.1:18080/x",
                false,
                s19_pacing(Some(&mut pacer), &mut sink, &mut bindings),
            )
            .unwrap();
        assert_eq!(runner.calls.get(), 1);
        assert_eq!(out.origin, "http://api.s19.invalid:18080");
        assert_eq!(sink.pacing_events.len(), 1);
        assert_eq!(sink.pacing_events[0].origin, "http://api.s19.invalid:18080");
        assert_eq!(pacer.backoff_level("http://api.s19.invalid:18080"), 1);
        assert_eq!(pacer.backoff_level("http://127.0.0.1:18080"), 0);

        runner.fail_timeout.set(true);
        let err = runner
            .connect_with_pacer(
                "http://127.0.0.1:18080/x",
                false,
                s19_pacing(Some(&mut pacer), &mut sink, &mut bindings),
            )
            .unwrap_err();
        assert!(matches!(err, ConnectError::ResponseTimeout(2)));
        assert_eq!(pacer.backoff_level("http://api.s19.invalid:18080"), 2);
        assert_eq!(pacer.backoff_level("http://127.0.0.1:18080"), 0);
    }

    #[test]
    fn contract_ab_a4_build_request_keeps_accept_any_and_hop_uses_canonical() {
        let u = parse_http_url(
            "http://127.0.0.1:18090/resolve?name=nodata.lab-example.invalid&type=TXT",
        )
        .unwrap();
        let req = build_request(&u);
        assert!(
            req.contains("Accept: */*\r\n"),
            "build_request must preserve Accept: */* unchanged: {req}"
        );
        assert!(
            req.starts_with("GET /resolve?name=nodata.lab-example.invalid&type=TXT HTTP/1.1\r\n"),
            "req: {req}"
        );

        let dir =
            std::env::temp_dir().join(format!("genesis-contract-ab-hop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut audit = AuditLog::open(&dir.join("audit.jsonl")).unwrap();
        let mut state = State::open(&dir.join("state.jsonl")).unwrap();
        let hop = ConnectOutcome {
            url: "http://127.0.0.1:18090/start?[query-redacted]".to_string(),
            final_url: "http://127.0.0.1:18090/start?[query-redacted]".to_string(),
            origin: "http://127.0.0.1:18090".to_string(),
            hops: Vec::new(),
            status: 302,
            status_line: "HTTP/1.1 302 Found".to_string(),
            headers: "Location: http://127.0.0.1:18090/next".to_string(),
            body: "B".repeat(500),
            truncated: false,
            dry_run: false,
            peer_addr: None,
            binding_evidence_ids: Vec::new(),
        };
        let expected = CanonicalEffect::from_connect(&hop, 256);
        assert!(expected.is_truncated());
        assert!(expected.as_str().len() <= 256);
        {
            let mut sink = RunAuditSink {
                audit: &mut audit,
                state: &mut state,
                max_output_bytes: 256,
            };
            sink.on_hop_query(&hop, Some(&["q".to_string()])).unwrap();
        }
        let events = crate::audit::read_all(&dir.join("audit.jsonl")).unwrap();
        let effect = events.iter().find(|e| e.kind == AuditKind::Effect).unwrap();
        assert_eq!(effect.detail, expected.as_str());
        assert!(
            state
                .entries()
                .last()
                .unwrap()
                .content
                .ends_with(expected.as_str())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
