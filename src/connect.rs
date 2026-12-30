//! Bounded HTTP/1.1 GET primitive (`connect_bounded`) over the scoped transport.
//!
//! One read-only fetch from the scoped network position: through an SSH
//! direct-tcpip channel (`ssh -W host:port`) for foothold transports, or over a
//! raw host-side TCP stream for the `Direct` egress transport (outside position,
//! no tunnel; ADR-010). http:// and https:// are both accepted (ADR-013: TLS
//! via rustls, certificate verification always on; lab mode may pin an extra CA
//! via `scope.tls_ca_path`). The request is rebuilt only from a validated URL,
//! so no request-line/header injection is possible.

use std::thread;
use std::time::Duration;

use crate::audit::{AuditError, AuditKind, AuditLog, TimeoutAudit, TimeoutPhase};
use crate::effect::{
    connect_action_line_with_keys, connect_effect_summary, connect_state_prefix_with_keys,
};
use crate::http::{
    HttpError, build_request, is_redirect, parse_response_for_connect, resolve_location,
};
use crate::pacing::{OffHoursPolicy, OriginClass, Pacer, PacingError, PacingRecord, PacingRequest};
use crate::scope::Scope;
use crate::state::{Provenance, State};

mod guard;
mod transport;

// Request building and response parsing live in `src/http.rs`. URL parsing
// lives in `src/url.rs` and reaches the public `genesis::connect::*` API
// through the HTTP module re-exports.
pub use crate::http::{HttpUrl, MAX_REDIRECTS, parse_http_url};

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

/// Fallible audit sink invoked synchronously before wire dispatch (F4),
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
/// loop (`src/reasoner.rs`) so F4, F7, and ADR-026 audit semantics never diverge.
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
        let effect = connect_effect_summary(hop, self.max_output_bytes);
        let state_line = format!(
            "{} {effect}",
            connect_state_prefix_with_keys(&redacted_url_display(&hop.url), keys.as_deref())
        );
        self.audit.append(AuditKind::Action, &action_line)?;
        let entry = self
            .state
            .add(Provenance::Observed, &state_line)
            .map_err(|e| AuditError::Io(std::io::Error::other(e.to_string())))?;
        self.audit.append_effect(&effect, Some(&entry.id))?;
        Ok(())
    }
}

/// Optional pacing and audit context for one `connect_bounded` call (ADR-014, F4, F7).
pub struct ConnectPacing<'a> {
    pub pacer: Option<&'a mut Pacer>,
    pub proposed_delay_ms: Option<u64>,
    pub origin_class: Option<OriginClass>,
    pub window_end_unix: Option<u64>,
    pub audit: &'a mut dyn ConnectAuditSink,
}

/// Connect runner abstraction: the real impl goes over the scope transport, fakes in tests.
pub trait ConnectRunner {
    /// Perform one bounded GET of `url`.
    ///
    /// # Errors
    /// Returns `ConnectError` on invalid URL, refused origin, transport, or timeout.
    fn connect(&self, url: &str, dry_run: bool) -> Result<ConnectOutcome, ConnectError>;

    /// Perform one bounded GET with deterministic pacing and fallible audit
    /// callbacks (ADR-014, F4, ADR-026).
    ///
    /// Default implementation enforces hop-0 pacing against `pacing.pacer` when
    /// provided, propagates `pacing.audit.on_pacing` errors BEFORE invoking
    /// [`ConnectRunner::connect`], persists a typed timeout decision via
    /// `pacing.audit.on_timeout` before committing timeout backoff on live
    /// paced timeouts, and delegates transport I/O to `connect`. Dry-run paths
    /// emit no timeout event and apply no timeout backoff transition.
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
        } = pacing;
        let resolved_class = origin_class.unwrap_or(OriginClass::Connect);
        let mut paced_origin: Option<String> = None;
        if let Some(p) = pacer.as_deref_mut() {
            let parsed = parse_http_url(url).map_err(|e| sanitize_http_error(e, None))?;
            let rec = p.plan_request(&PacingRequest {
                origin: &parsed.origin,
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
            paced_origin = Some(parsed.origin);
        }
        match self.connect(url, dry_run) {
            Ok(outcome) => {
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
    fn connect(&self, url: &str, dry_run: bool) -> Result<ConnectOutcome, ConnectError> {
        connect_bounded(self.scope, url, dry_run)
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
/// The origin must be in `scope.connect_allowlist` or `scope.osint_allowlist`;
/// redirects are followed at most `MAX_REDIRECTS` hops, every redirect origin
/// must itself be allowlisted in the same class, and `https->http` downgrades
/// are refused. `dry_run` returns the request that would be sent without
/// spawning anything.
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
    connect_bounded_paced(
        scope,
        raw_url,
        dry_run,
        ConnectPacing {
            pacer: None,
            proposed_delay_ms: None,
            origin_class: None,
            window_end_unix: scope.window.map(|w| w.end_unix),
            audit: &mut noop,
        },
    )
}

/// Paced variant of [`connect_bounded`] used by the CLI and reasoner loop (ADR-014).
///
/// Enforces authoritative `scope.pacing` config (F3), fallible pre-dispatch
/// pacing audit (F4), per-hop authorization window re-checks (F5), and
/// intermediate redirect hop auditing (F7).
///
/// # Errors
/// Returns `ConnectError` on scope/audit/window/allowlist/pacing/downgrade
/// refusal, invalid URL, unsupported transport, timeout, or malformed response.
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
            fetcher: &transport::http_get,
            now: &crate::scope::now_unix,
        },
    )
}

#[derive(Clone, Copy)]
struct ConnectHooks<'a> {
    fetcher:
        &'a dyn Fn(&Scope, &HttpUrl, &str) -> Result<transport::HttpWireResponse, ConnectError>,
    now: &'a dyn Fn() -> u64,
}

fn connect_bounded_paced_with(
    scope: &Scope,
    raw_url: &str,
    dry_run: bool,
    mut pacing: ConnectPacing<'_>,
    hooks: ConnectHooks<'_>,
) -> Result<ConnectOutcome, ConnectError> {
    // F9: reject malformed allowlists or pacing config even for library callers.
    scope
        .validate()
        .map_err(|e| ConnectError::ScopeInvalid(e.to_string()))?;
    // Defense in depth (ADR-011): check owner window before any URL/origin work.
    scope
        .check_window((hooks.now)())
        .map_err(|e| ConnectError::WindowRefused(e.to_string()))?;
    let first = parse_http_url(raw_url).map_err(|e| sanitize_http_error(e, None))?;
    let first_class = check_origin(scope, &first.origin)?;
    if first_class == OriginClass::Osint && scope.pacing.is_none() {
        return Err(ConnectError::PacingRefused(
            PacingError::PacingRequiredForOsint,
        ));
    }

    // F3: `scope.pacing` is always authoritative; a caller-supplied pacer can
    // never weaken scope bounds (rebuild from scope config + caller counts).
    let mut local_pacer = reconcile_scope_pacer(scope, pacing.pacer.as_deref_mut())?;
    let mut active_pacer: Option<&mut Pacer> = pacing.pacer.or(local_pacer.as_mut());

    apply_pacing_step(
        scope,
        active_pacer.as_deref_mut(),
        &PacingStepInput {
            origin: &first.origin,
            origin_class: first_class,
            proposed_delay_ms: pacing.proposed_delay_ms,
            dry_run,
        },
        pacing.audit,
    )?;

    if dry_run {
        return Ok(build_dry_run_outcome(&first));
    }

    let mut current = first.clone();
    let mut hops: Vec<String> = Vec::new();
    let (parsed, final_peer_addr) = loop {
        // F5: re-check owner authorization window immediately before EVERY
        // wire dispatch (hop 0 and every redirect hop), regardless of pacer/delay.
        scope
            .check_window((hooks.now)())
            .map_err(|e| ConnectError::WindowRefused(e.to_string()))?;
        let (wire, parsed, redirect_location) =
            dispatch_and_parse_hop(scope, &current, active_pacer.as_deref_mut(), hooks.fetcher)
                .map_err(|err| {
                    record_paced_timeout(
                        active_pacer.as_deref_mut(),
                        TimeoutContext {
                            origin: &current.origin,
                            origin_class: first_class,
                            dry_run,
                        },
                        err,
                        pacing.audit,
                    )
                })?;
        // Nit 1: a non-redirect or headerless 3xx terminates here regardless of hop count.
        let Some(location) = redirect_location.filter(|_| is_redirect(parsed.0)) else {
            break (parsed, wire.peer_addr);
        };
        // F7: record this completed wire GET before validating/refusing the
        // next hop so redirect refusals never erase a GET that already ran.
        let hop_outcome = build_hop_outcome(&current, &hops, &parsed, wire.peer_addr.as_deref());
        let hop_keys = has_url_query(&current.raw).then(|| query_keys(&current.raw));
        pacing
            .audit
            .on_hop_query(&hop_outcome, hop_keys.as_deref())?;
        if hops.len() >= MAX_REDIRECTS {
            return Err(ConnectError::TooManyRedirects {
                max: MAX_REDIRECTS,
                origin: current.origin,
            });
        }
        let next = validate_redirect_hop(scope, &current, first_class, &location)?;
        // P2-1: re-check owner window before debiting pacing budget for the redirect hop.
        scope
            .check_window((hooks.now)())
            .map_err(|e| ConnectError::WindowRefused(e.to_string()))?;
        apply_pacing_step(
            scope,
            active_pacer.as_deref_mut(),
            &PacingStepInput {
                origin: &next.origin,
                origin_class: first_class,
                proposed_delay_ms: None,
                dry_run: false,
            },
            pacing.audit,
        )?;
        hops.push(current.raw.clone());
        current = next;
    };
    Ok(ConnectOutcome {
        url: first.raw,
        final_url: current.raw,
        origin: current.origin,
        hops,
        status: parsed.0,
        status_line: parsed.1,
        headers: parsed.2,
        body: parsed.3,
        truncated: parsed.4,
        dry_run: false,
        peer_addr: final_peer_addr,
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
    pacer: Option<&mut Pacer>,
    fetcher: &dyn Fn(&Scope, &HttpUrl, &str) -> Result<transport::HttpWireResponse, ConnectError>,
) -> Result<
    (
        transport::HttpWireResponse,
        crate::http::ParsedResponse,
        Option<String>,
    ),
    ConnectError,
> {
    let request = build_request(current);
    let wire = match fetcher(scope, current, &request) {
        Ok(w) => w,
        Err(ConnectError::Http(he)) => {
            return Err(ConnectError::Http(sanitize_http_error(
                he,
                Some(&current.origin),
            )));
        }
        Err(other) => return Err(other),
    };
    let (parsed, redirect_location) =
        parse_response_for_connect(current, &wire.raw, scope.max_output_bytes, wire.eof)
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

fn build_dry_run_outcome(first: &HttpUrl) -> ConnectOutcome {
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
    }
}

fn build_hop_outcome(
    current: &HttpUrl,
    hops: &[String],
    parsed: &(u16, String, String, String, bool),
    peer_addr: Option<&str>,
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
    }
}

struct PacingStepInput<'a> {
    origin: &'a str,
    origin_class: OriginClass,
    proposed_delay_ms: Option<u64>,
    dry_run: bool,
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
        now_unix: crate::scope::now_unix(),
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
        let now = crate::scope::now_unix();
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
    let next = parse_http_url(&next_raw).map_err(|e| ConnectError::InvalidRedirect {
        origin: current.origin.clone(),
        reason: sanitize_http_error(e, None).to_string(),
    })?;
    if current.scheme == "https" && next.scheme == "http" {
        return Err(ConnectError::SchemeDowngrade {
            from: current.origin.clone(),
            to: next.origin,
        });
    }
    let next_class = check_origin(scope, &next.origin)?;
    if next_class != first_class {
        return Err(ConnectError::CrossClassRedirect {
            from_class: first_class.as_str(),
            to_class: next_class.as_str(),
            to: next.origin,
        });
    }
    Ok(next)
}

fn check_origin(scope: &Scope, origin: &str) -> Result<OriginClass, ConnectError> {
    scope
        .classify_connect_origin(origin)
        .map_err(|_| ConnectError::OriginNotAllowlisted(origin.to_string()))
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
            fn connect(&self, url: &str, dry_run: bool) -> Result<ConnectOutcome, ConnectError> {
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
                },
            )
            .unwrap_err();
        assert!(matches!(err, ConnectError::Audit(_)), "got {err:?}");
        assert_eq!(
            runner.0.get(),
            0,
            "HTTP dispatch must not run after audit error"
        );

        // Also test real `connect_bounded_paced` path against a live listener.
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
            ConnectPacing {
                pacer: None,
                proposed_delay_ms: None,
                origin_class: Some(OriginClass::Osint),
                window_end_unix: None,
                audit: &mut sink2,
            },
        )
        .unwrap_err();
        assert!(matches!(err2, ConnectError::Audit(_)), "got {err2:?}");
        assert_eq!(
            hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "wire connect must not occur when on_pacing fails"
        );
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
            },
            ConnectHooks {
                fetcher: &transport::http_get,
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
            let fetcher = |s: &Scope, u: &HttpUrl, req: &str| {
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
                },
                ConnectHooks {
                    fetcher: &fetcher,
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
        let fetcher = |s: &Scope, u: &HttpUrl, req: &str| {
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
            },
            ConnectHooks {
                fetcher: &fetcher,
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
        let fetcher = |s: &Scope, u: &HttpUrl, req: &str| {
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
            },
            ConnectHooks {
                fetcher: &fetcher,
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
        let fetcher = |s: &Scope, u: &HttpUrl, req: &str| {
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
            },
            ConnectHooks {
                fetcher: &fetcher,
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
            fn connect(&self, _: &str, _: bool) -> Result<ConnectOutcome, ConnectError> {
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

        let fetcher = |_: &Scope, url: &HttpUrl, _: &str| {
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
            now: &crate::scope::now_unix,
        };
        let call = |s: &Scope,
                    url: &str,
                    dry_run: bool,
                    p: Option<&mut Pacer>,
                    audit: &mut TimeoutCaptureSink| {
            let pacing = ConnectPacing {
                pacer: p,
                proposed_delay_ms: None,
                origin_class: Some(OriginClass::Osint),
                window_end_unix: None,
                audit,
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
}
