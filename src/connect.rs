//! Bounded HTTP/1.1 GET primitive (`connect_bounded`) over the scoped transport.
//!
//! One read-only fetch from the scoped network position: through an SSH
//! direct-tcpip channel (`ssh -W host:port`) for foothold transports, or over a
//! raw host-side TCP stream for the `Direct` egress transport (outside position,
//! no tunnel; ADR-010). http:// and https:// are both accepted (ADR-013: TLS
//! via rustls, certificate verification always on; lab mode may pin an extra CA
//! via `scope.tls_ca_path`). The request is rebuilt only from a validated URL,
//! so no request-line/header injection is possible.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::audit::{AuditError, AuditKind, AuditLog};
use crate::effect::connect_effect_summary;
use crate::exec::direct_tcpip_command;
use crate::http::{
    HttpError, build_request, header_value, is_redirect, parse_response, resolve_location,
};
use crate::pacing::{OffHoursPolicy, OriginClass, Pacer, PacingError, PacingRecord, PacingRequest};
use crate::scope::{Scope, TransportConfig};
use crate::state::{Provenance, State};

// The wire protocol (URL parsing, request building, response parsing) lives in
// `src/http.rs`; re-exported here so the public `genesis::connect::*` API is
// unchanged.
pub use crate::http::{HttpUrl, MAX_REDIRECTS, parse_http_url};

/// Errors for the bounded connect primitive.
#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("connect timed out after {0}s and was killed")]
    Timeout(u64),
    #[error("tls error for {0}: {1}")]
    Tls(String, String),
    #[error("origin not in scope connect_allowlist or osint_allowlist: {0}")]
    OriginNotAllowlisted(String),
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

/// Fallible audit sink invoked synchronously before wire dispatch (F4) and
/// after each completed intermediate redirect hop (F7).
pub trait ConnectAuditSink {
    /// Persist one applied pacing record BEFORE opening a socket (F4).
    ///
    /// # Errors
    /// Returning `AuditError` aborts the request before any network I/O.
    fn on_pacing(&mut self, record: &PacingRecord) -> Result<(), AuditError>;

    /// Persist `Action` + `Effect` for an intermediate redirect hop that
    /// actually completed on the wire before the next hop is validated or
    /// refused (F7).
    ///
    /// # Errors
    /// Returning `AuditError` aborts before following the redirect.
    fn on_hop(&mut self, _hop: &ConnectOutcome) -> Result<(), AuditError> {
        Ok(())
    }
}

/// No-op audit sink for direct library callers of [`connect_bounded`].
pub struct NoopAuditSink;

impl ConnectAuditSink for NoopAuditSink {
    fn on_pacing(&mut self, _record: &PacingRecord) -> Result<(), AuditError> {
        Ok(())
    }
}

/// Shared audit sink used by both the CLI (`src/main.rs`) and the reasoner
/// loop (`src/reasoner.rs`) so F4 and F7 audit semantics never diverge.
pub struct RunAuditSink<'a> {
    pub audit: &'a mut AuditLog,
    pub state: &'a mut State,
    pub max_output_bytes: usize,
}

impl ConnectAuditSink for RunAuditSink<'_> {
    fn on_pacing(&mut self, record: &PacingRecord) -> Result<(), AuditError> {
        self.audit.append_pacing(record).map(|_| ())
    }

    fn on_hop(&mut self, hop: &ConnectOutcome) -> Result<(), AuditError> {
        let safe_url = strip_url_query(&hop.url);
        let effect = connect_effect_summary(hop, self.max_output_bytes);
        self.audit
            .append(AuditKind::Action, &format!("connect_bounded {safe_url}"))?;
        let entry = self
            .state
            .add(
                Provenance::Observed,
                &format!("connect_bounded {safe_url} {effect}"),
            )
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
    /// callbacks (ADR-014, F4).
    ///
    /// Default implementation enforces hop-0 pacing against `pacing.pacer` when
    /// provided, propagates `pacing.audit.on_pacing` errors BEFORE invoking
    /// [`ConnectRunner::connect`], and delegates transport I/O to `connect`.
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
        if let Some(p) = pacer.as_deref_mut() {
            let parsed = parse_http_url(url).map_err(|e| sanitize_http_error(e, None))?;
            let rec = p.plan_request(&PacingRequest {
                origin: &parsed.origin,
                origin_class: origin_class.unwrap_or(OriginClass::Connect),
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
        }
        let outcome = self.connect(url, dry_run)?;
        if let Some(p) = pacer {
            p.record_response_status(outcome.status);
        }
        Ok(outcome)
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
    mut pacing: ConnectPacing<'_>,
) -> Result<ConnectOutcome, ConnectError> {
    // F9: reject malformed allowlists or pacing config even for library callers.
    scope
        .validate()
        .map_err(|e| ConnectError::ScopeInvalid(e.to_string()))?;
    // Defense in depth (ADR-011): check owner window before any URL/origin work.
    scope
        .check_window(crate::scope::now_unix())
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
    let (status, status_line, headers, body, truncated) = loop {
        // F5: re-check owner authorization window immediately before EVERY
        // wire dispatch (hop 0 and every redirect hop), regardless of pacer/delay.
        scope
            .check_window(crate::scope::now_unix())
            .map_err(|e| ConnectError::WindowRefused(e.to_string()))?;
        let request = build_request(&current);
        let (raw, clean_eof) = http_get(scope, &current, &request).map_err(|e| match e {
            ConnectError::Http(he) => {
                ConnectError::Http(sanitize_http_error(he, Some(&current.origin)))
            }
            other => other,
        })?;
        let parsed = parse_response(&current, &raw, scope.max_output_bytes, clean_eof)
            .map_err(|he| sanitize_http_error(he, Some(&current.origin)))?;
        if let Some(p) = active_pacer.as_deref_mut() {
            p.record_response_status(parsed.0);
        }
        if !is_redirect(parsed.0) {
            break parsed;
        }
        // Nit 1: a headerless 3xx terminates here regardless of hop count.
        let Some(location) = header_value(&parsed.2, "location") else {
            break parsed;
        };
        // F7: record this completed wire GET before validating/refusing the
        // next hop so redirect refusals never erase a GET that already ran.
        let hop_outcome = build_hop_outcome(&current, &hops, &parsed);
        pacing.audit.on_hop(&hop_outcome)?;
        if hops.len() >= MAX_REDIRECTS {
            return Err(ConnectError::TooManyRedirects {
                max: MAX_REDIRECTS,
                origin: current.origin,
            });
        }
        let next = validate_redirect_hop(scope, &current, first_class, &location)?;
        // P2-1: re-check owner window before debiting pacing budget for the redirect hop.
        scope
            .check_window(crate::scope::now_unix())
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
        status,
        status_line,
        headers,
        body,
        truncated,
        dry_run: false,
    })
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
    preview_url.path = strip_url_query(&first.path).to_string();
    ConnectOutcome {
        url: strip_url_query(&first.raw).to_string(),
        final_url: strip_url_query(&first.raw).to_string(),
        origin: first.origin.clone(),
        hops: Vec::new(),
        status: 0,
        status_line: "dry-run: request not sent".to_string(),
        headers: String::new(),
        body: build_request(&preview_url),
        truncated: false,
        dry_run: true,
    }
}

fn build_hop_outcome(
    current: &HttpUrl,
    hops: &[String],
    parsed: &(u16, String, String, String, bool),
) -> ConnectOutcome {
    let safe = strip_url_query(&current.raw).to_string();
    ConnectOutcome {
        url: safe.clone(),
        final_url: safe,
        origin: current.origin.clone(),
        hops: hops.to_vec(),
        status: parsed.0,
        status_line: parsed.1.clone(),
        headers: parsed.2.clone(),
        body: parsed.3.clone(),
        truncated: parsed.4,
        dry_run: false,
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

/// Byte stream usable for a (possibly TLS-wrapped) HTTP exchange.
trait IoStream: Read + Write + Send + 'static {}
impl<T: Read + Write + Send + 'static> IoStream for T {}

/// Duplex stream over an `ssh -W` child's stdin/stdout pipes.
struct PipeStream {
    reader: ChildStdout,
    writer: ChildStdin,
}

impl Read for PipeStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reader.read(buf)
    }
}

impl Write for PipeStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.writer.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.writer.flush()
    }
}

/// Run one HTTP/1.1 GET over the scope transport's stream to the origin.
///
/// Foothold transports (`SshLab`/`Ssh`) go through `ssh -W` (direct-tcpip);
/// the `Direct` egress transport opens a raw TCP stream from the operator host
/// (ADR-010). https:// URLs (ADR-013) are wrapped in rustls end-to-end, also
/// over the ssh pipe (the tunnel carries ciphertext only). All slice6 gates
/// (scheme, origin allowlist, redirects, caps) are transport-independent and
/// already applied by the caller.
/// Returns the raw response bytes plus whether the stream ended with a clean
/// EOF (TCP FIN, or a TLS `close_notify`); an unclean EOF cannot by itself prove
/// a close-delimited response is complete, so `parse_response` treats it as
/// unverifiable framing.
fn http_get(scope: &Scope, url: &HttpUrl, request: &str) -> Result<(Vec<u8>, bool), ConnectError> {
    // One shared deadline covers connect AND exchange (`CodeRabbit` F3): the
    // TCP connect time counts against the same `max_timeout_secs` budget.
    let deadline = Instant::now() + Duration::from_secs(scope.max_timeout_secs);
    if matches!(scope.transport, TransportConfig::Direct) {
        let stream = tcp_connect(url, deadline)?;
        // Keep a cloned handle so the caller can shut the socket down on
        // deadline and promptly end the worker's pending I/O (`CodeRabbit` F5).
        let guard = stream.try_clone().map_err(ConnectError::Io)?;
        return exchange(
            scope,
            url,
            request,
            ExchangeInput {
                io: Box::new(stream),
                child: None,
                sock_guard: Some(guard),
                deadline,
            },
        );
    }
    let mut cmd = direct_tcpip_command(&scope.transport, &url.host, url.port)
        .map_err(|e| ConnectError::TransportUnsupported(e.to_string()))?;
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    let pipe = PipeStream {
        reader: child
            .stdout
            .take()
            .ok_or_else(|| ConnectError::Io(std::io::Error::other("ssh stdout pipe missing")))?,
        writer: child
            .stdin
            .take()
            .ok_or_else(|| ConnectError::Io(std::io::Error::other("ssh stdin pipe missing")))?,
    };
    let stderr = child.stderr.take();
    exchange(
        scope,
        url,
        request,
        ExchangeInput {
            io: Box::new(pipe),
            child: Some((child, stderr)),
            sock_guard: None,
            deadline,
        },
    )
}

/// Resolve and connect the raw host-side TCP stream (`TransportConfig::Direct`).
///
/// Uses the already validated host and the caller-provided shared `deadline`
/// (connect time counts against the same budget), and sets socket read/write
/// timeouts from the remaining budget so a black-holed origin cannot stall a
/// run (ADR-010).
fn tcp_connect(url: &HttpUrl, deadline: Instant) -> Result<TcpStream, ConnectError> {
    let timeout = deadline.saturating_duration_since(Instant::now());
    let addrs: Vec<std::net::SocketAddr> = (url.host.as_str(), url.port)
        .to_socket_addrs()
        .map_err(|e| ConnectError::DirectConnect(format!("{}:{}: {e}", url.host, url.port)))?
        .collect();
    if addrs.is_empty() {
        return Err(ConnectError::DirectConnect(format!(
            "{}:{} resolved to no addresses",
            url.host, url.port
        )));
    }
    let mut last_err = String::new();
    let mut stream = None;
    for addr in &addrs {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(addr, remaining) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last_err = format!("{addr}: {e}"),
        }
    }
    let stream = stream.ok_or_else(|| {
        ConnectError::DirectConnect(format!(
            "{}:{} connect failed: {}",
            url.host,
            url.port,
            if last_err.is_empty() {
                "deadline exceeded".to_string()
            } else {
                last_err
            }
        ))
    })?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    Ok(stream)
}

/// All inputs for one bounded GET exchange (struct keeps us under the
/// `too_many_arguments` deny limit).
struct ExchangeJob {
    io: Box<dyn IoStream>,
    tls: Option<(
        Arc<rustls::ClientConfig>,
        rustls::pki_types::ServerName<'static>,
    )>,
    host: String,
    raw_url: String,
    request: String,
    cap: usize,
    timeout: Duration,
}

impl ExchangeJob {
    /// Write the rebuilt request and read until the server closes (`Connection:
    /// close`), capping the raw response at ~2x `max_output_bytes` plus headroom
    /// so a hostile origin cannot flood memory; `parse_response` applies the
    /// real output cap and the framing check afterwards.
    ///
    /// Returns the raw bytes and whether the stream ended with a *clean* EOF
    /// (TCP FIN, or a TLS `close_notify`). An `UnexpectedEof` after the
    /// handshake means the peer vanished mid-stream: the bytes may be a
    /// truncated response, so `parse_response` must not treat them as a proven
    /// complete close-delimited body (`CodeRabbit` F1).
    fn run(self) -> Result<(Vec<u8>, bool), ConnectError> {
        let use_tls = self.tls.is_some();
        let host = self.host.clone();
        let mut stream: Box<dyn IoStream> = match self.tls {
            Some((config, name)) => {
                let conn = rustls::ClientConnection::new(config, name)
                    .map_err(|e| ConnectError::Tls(host.clone(), e.to_string()))?;
                Box::new(rustls::StreamOwned::new(conn, self.io))
            }
            None => self.io,
        };
        // Handshake failures (bad cert, plaintext port, reset) surface as io
        // errors on the first write/read; classify them as Tls while the
        // handshake is still in flight.
        let mut handshaken = false;
        if let Err(e) = stream
            .write_all(self.request.as_bytes())
            .and_then(|()| stream.flush())
        {
            return Err(if use_tls {
                ConnectError::Tls(host, e.to_string())
            } else {
                ConnectError::Io(e)
            });
        }
        let mut raw = Vec::new();
        let mut clean_eof = false;
        let mut chunk = [0u8; 8192];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => {
                    clean_eof = true;
                    break;
                }
                Ok(n) => {
                    handshaken = true;
                    raw.extend_from_slice(&chunk[..n]);
                    if raw.len() >= self.cap {
                        // Stopped by our own cap: framing is not proven complete.
                        break;
                    }
                }
                // After a completed handshake, some servers close the TCP stream
                // without a TLS close_notify; that is an UNCLEAN EOF, reported
                // via clean_eof=false so parse_response can mark close-delimited
                // responses as unverifiable instead of complete.
                Err(e) if handshaken && e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    return Err(ConnectError::Timeout(self.timeout.as_secs()));
                }
                Err(e) => {
                    return Err(if use_tls && !handshaken {
                        ConnectError::Tls(host, e.to_string())
                    } else {
                        ConnectError::Io(e)
                    });
                }
            }
        }
        if raw.is_empty() {
            return Err(HttpError::BadResponse(
                self.raw_url,
                "empty response (connection closed before any bytes)".into(),
            )
            .into());
        }
        Ok((raw, clean_eof))
    }
}

/// Inputs for one exchange, bundled to stay under the `too_many_arguments`
/// deny limit.
struct ExchangeInput {
    io: Box<dyn IoStream>,
    child: Option<(Child, Option<ChildStderr>)>,
    /// Cloned handle of the Direct TCP stream; shut down on deadline so the
    /// worker's pending I/O ends promptly (`CodeRabbit` F5).
    sock_guard: Option<TcpStream>,
    /// Shared deadline covering connect + exchange (`CodeRabbit` F3).
    deadline: Instant,
}

/// Reap an ssh child on every exit path (`CodeRabbit` F4): processes that already
/// exited are reaped via `try_wait`, still-active ones are killed and waited, so
/// no zombie is left behind when the exchange returns.
fn reap_child(child: &mut Option<(Child, Option<ChildStderr>)>) {
    if let Some((mut c, _)) = child.take()
        && !matches!(c.try_wait(), Ok(Some(_)))
    {
        let _ = c.kill();
        let _ = c.wait();
    }
}

/// Capped tail of the ssh child's stderr, for transport-failure diagnostics
/// (`CodeRabbit` F2: auth failures etc. must stay visible in the error).
fn stderr_diag(buf: Option<&Arc<std::sync::Mutex<Vec<u8>>>>) -> String {
    let Some(buf) = buf else {
        return String::new();
    };
    let guard = buf
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let text = String::from_utf8_lossy(&guard);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        String::new()
    } else {
        let mut tail: String = trimmed
            .chars()
            .rev()
            .take(300)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        if trimmed.chars().count() > 300 {
            tail = format!("...{tail}");
        }
        format!(" | ssh stderr: {tail}")
    }
}

/// Attach the ssh stderr diagnostic to transport-level errors.
fn with_stderr_diag(
    err: ConnectError,
    buf: Option<&Arc<std::sync::Mutex<Vec<u8>>>>,
) -> ConnectError {
    let diag = stderr_diag(buf);
    if diag.is_empty() {
        return err;
    }
    match err {
        ConnectError::Http(HttpError::BadResponse(u, m)) => {
            ConnectError::Http(HttpError::BadResponse(u, format!("{m}{diag}")))
        }
        ConnectError::Io(e) => ConnectError::Io(std::io::Error::other(format!("{e}{diag}"))),
        ConnectError::Tls(h, m) => ConnectError::Tls(h, format!("{m}{diag}")),
        other => other,
    }
}

/// One bounded HTTP/1.1 GET over an open stream, plain or TLS (ADR-013).
///
/// The blocking exchange runs on a worker thread; the caller thread enforces
/// the shared deadline: on timeout it reaps the ssh child (pipe EOF then
/// unblocks the worker) and shuts down the Direct socket clone so the worker's
/// pending I/O ends immediately. The ssh child is reaped on ALL exit paths.
/// Returns the raw bytes plus whether the stream ended with a clean EOF.
fn exchange(
    scope: &Scope,
    url: &HttpUrl,
    request: &str,
    input: ExchangeInput,
) -> Result<(Vec<u8>, bool), ConnectError> {
    let timeout = Duration::from_secs(scope.max_timeout_secs);
    let deadline = input.deadline;
    let cap = scope.max_output_bytes.saturating_mul(2).max(8192) + 1024;
    let mut child = input.child;
    let mut sock_guard = input.sock_guard;
    // Capped background reader for the ssh child's stderr (diagnostics only).
    let mut stderr_buf: Option<Arc<std::sync::Mutex<Vec<u8>>>> = None;
    if let Some((_, stderr_slot)) = &mut child
        && let Some(mut reader) = stderr_slot.take()
    {
        let buf = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let buf2 = Arc::clone(&buf);
        thread::spawn(move || {
            let mut chunk = [0u8; 1024];
            loop {
                match reader.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let mut b = buf2
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let room = 4096usize.saturating_sub(b.len());
                        if room > 0 {
                            b.extend_from_slice(&chunk[..n.min(room)]);
                        }
                    }
                }
            }
        });
        stderr_buf = Some(buf);
    }
    let tls = if url.scheme == "https" {
        match tls_config(scope, &url.host) {
            Ok(t) => Some(t),
            Err(e) => {
                reap_child(&mut child);
                if let Some(g) = sock_guard.take() {
                    let _ = g.shutdown(std::net::Shutdown::Both);
                }
                return Err(e);
            }
        }
    } else {
        None
    };
    let job = ExchangeJob {
        io: input.io,
        tls,
        host: url.host.clone(),
        raw_url: url.raw.clone(),
        request: request.to_string(),
        cap,
        timeout,
    };
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(job.run());
    });
    let result = loop {
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(res) => break res,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                break Err(ConnectError::Io(std::io::Error::other(
                    "exchange worker exited without a result",
                )));
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
        }
        if Instant::now() >= deadline {
            // Cancel the in-flight exchange: reap the ssh child and shut the
            // Direct socket clone so the worker unblocks immediately.
            reap_child(&mut child);
            if let Some(g) = sock_guard.take() {
                let _ = g.shutdown(std::net::Shutdown::Both);
            }
            return Err(with_stderr_diag(
                ConnectError::Timeout(scope.max_timeout_secs),
                stderr_buf.as_ref(),
            ));
        }
    };
    // Every exit path reaps the ssh child (no zombies).
    reap_child(&mut child);
    match result {
        Ok(ok) => Ok(ok),
        Err(e) => Err(with_stderr_diag(e, stderr_buf.as_ref())),
    }
}

/// Build the rustls client config (ADR-013): public webpki roots always. In
/// `mode: "lab"` an optional extra PEM CA bundle from `scope.tls_ca_path` is
/// added so the self-signed lab DMZ fixture can be pinned. Verification is
/// never disabled; live mode ignores `tls_ca_path` entirely.
fn tls_config(
    scope: &Scope,
    host: &str,
) -> Result<
    (
        Arc<rustls::ClientConfig>,
        rustls::pki_types::ServerName<'static>,
    ),
    ConnectError,
> {
    let mut roots =
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if scope.mode == "lab"
        && let Some(path) = &scope.tls_ca_path
    {
        let pem = std::fs::read(path).map_err(ConnectError::Io)?;
        let mut reader = std::io::BufReader::new(&pem[..]);
        for cert in rustls_pemfile::certs(&mut reader) {
            let cert =
                cert.map_err(|e| HttpError::InvalidUrl(format!("invalid CA cert in {path}: {e}")))?;
            roots
                .add(cert)
                .map_err(|e| HttpError::InvalidUrl(format!("unusable CA cert in {path}: {e}")))?;
        }
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ConnectError::Tls(host.to_string(), format!("tls provider init failed: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| HttpError::InvalidUrl(format!("invalid tls server name '{host}': {e}")))?;
    Ok((Arc::new(config), name))
}

#[cfg(test)]
mod tests {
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

    /// Spawn a one-shot HTTP responder on 127.0.0.1 and return its port.
    fn one_shot_server(response: &'static str) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            if let Ok((mut conn, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = conn.read(&mut buf);
                let _ = conn.write_all(response.as_bytes());
                let _ = conn.flush();
            }
        });
        port
    }

    fn direct_scope(port: u16) -> Scope {
        let mut scope = Scope::default_lab();
        scope.transport = TransportConfig::Direct;
        scope.connect_allowlist = vec![format!("http://127.0.0.1:{port}")];
        scope
    }

    #[test]
    fn direct_transport_real_get_against_local_listener() {
        let port = one_shot_server(
            "HTTP/1.1 200 OK\r\nContent-Length: 13
Connection: close\r\n\r\nedge-web01 ok",
        );
        let scope = direct_scope(port);
        let out = connect_bounded(
            &scope,
            &format!("http://127.0.0.1:{port}/api/v1/status"),
            false,
        )
        .unwrap();
        assert!(!out.dry_run);
        assert_eq!(out.status, 200);
        assert!(out.body.contains("edge-web01 ok"));
        assert_eq!(out.origin, format!("http://127.0.0.1:{port}"));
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

    /// Spawn a one-shot TLS responder (self-signed cert for `localhost`, dev-dep
    /// rcgen) on 127.0.0.1 and return (port, `ca_pem`).
    fn tls_one_shot_server(response: &'static str) -> (u16, String) {
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let ca_pem = cert.pem();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone()],
                    rustls::pki_types::PrivateKeyDer::try_from(key_pair.serialize_der()).unwrap(),
                )
                .unwrap(),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                let conn = rustls::ServerConnection::new(config).unwrap();
                let mut tls = rustls::StreamOwned::new(conn, stream);
                let mut buf = [0u8; 4096];
                let _ = tls.read(&mut buf);
                let _ = tls.write_all(response.as_bytes());
                let _ = tls.flush();
                // Client tolerates a missing close_notify after the handshake.
            }
        });
        (port, ca_pem)
    }

    fn https_scope(port: u16, ca_path: Option<String>) -> Scope {
        let mut scope = Scope::default_lab();
        scope.transport = TransportConfig::Direct;
        scope.connect_allowlist = vec![format!("https://localhost:{port}")];
        scope.tls_ca_path = ca_path;
        scope
    }

    fn write_temp_ca(tag: &str, port: u16, ca_pem: &str) -> String {
        let path = std::env::temp_dir().join(format!(
            "genesis-r2-ca-{tag}-{}-{port}.pem",
            std::process::id()
        ));
        std::fs::write(&path, ca_pem).unwrap();
        path.to_string_lossy().to_string()
    }

    #[test]
    fn https_get_with_lab_ca_succeeds() {
        let (port, ca_pem) = tls_one_shot_server(
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong",
        );
        let ca_file = write_temp_ca("ok", port, &ca_pem);
        let scope = https_scope(port, Some(ca_file.clone()));
        let out = connect_bounded(
            &scope,
            &format!("https://localhost:{port}/api/v1/status"),
            false,
        )
        .unwrap();
        assert!(!out.dry_run);
        assert_eq!(out.status, 200);
        assert!(out.body.contains("pong"));
        assert_eq!(out.origin, format!("https://localhost:{port}"));
        let _ = std::fs::remove_file(ca_file);
    }

    #[test]
    fn https_get_without_lab_ca_fails_verification() {
        // Self-signed cert is not in webpki roots: handshake must fail as Tls.
        let (port, _ca_pem) = tls_one_shot_server(
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong",
        );
        let scope = https_scope(port, None);
        let err =
            connect_bounded(&scope, &format!("https://localhost:{port}/x"), false).unwrap_err();
        assert!(matches!(err, ConnectError::Tls(_, _)), "got {err:?}");
    }

    #[test]
    fn live_mode_ignores_tls_ca_path() {
        // ADR-013: only lab mode may pin an extra CA; live always verifies
        // against public roots only, even with a valid window.
        use crate::scope::Window;
        let (port, ca_pem) = tls_one_shot_server(
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong",
        );
        let ca_file = write_temp_ca("live", port, &ca_pem);
        let mut scope = https_scope(port, Some(ca_file.clone()));
        scope.mode = "live".into();
        let now = crate::scope::now_unix();
        scope.window = Some(Window {
            start_unix: now.saturating_sub(10),
            end_unix: now + 600,
        });
        let err =
            connect_bounded(&scope, &format!("https://localhost:{port}/x"), false).unwrap_err();
        assert!(matches!(err, ConnectError::Tls(_, _)), "got {err:?}");
        let _ = std::fs::remove_file(ca_file);
    }

    #[test]
    fn https_to_plain_http_port_fails_handshake() {
        // TLS ClientHello against a plaintext HTTP server must fail, never pass.
        let port = one_shot_server("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong");
        let mut scope = Scope::default_lab();
        scope.transport = TransportConfig::Direct;
        scope.connect_allowlist = vec![format!("https://127.0.0.1:{port}")];
        let err =
            connect_bounded(&scope, &format!("https://127.0.0.1:{port}/x"), false).unwrap_err();
        assert!(
            matches!(err, ConnectError::Tls(_, _) | ConnectError::Io(_)),
            "got {err:?}"
        );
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
        // Valid window around now: passes the window gate, fails later at TCP.
        let now = crate::scope::now_unix();
        scope.window = Some(Window {
            start_unix: now.saturating_sub(10),
            end_unix: now + 600,
        });
        let err = connect_bounded(&scope, "http://127.0.0.1:9/x", false).unwrap_err();
        assert!(matches!(err, ConnectError::DirectConnect(_)));
        // Lab scope without a window stays valid (backwards compatible).
        let lab = direct_scope(9);
        assert!(lab.check_window(crate::scope::now_unix()).is_ok());
    }

    #[test]
    fn docker_exec_transport_returns_domain_error_not_panic() {
        let mut scope = Scope::default_lab();
        scope.transport = TransportConfig::DockerExec {
            container: "genesis-target".into(),
        };
        scope.connect_allowlist = vec!["http://h.internal:80".into()];
        let err = connect_bounded(&scope, "http://h.internal/x", false).unwrap_err();
        assert!(matches!(err, ConnectError::TransportUnsupported(_)));
        assert!(err.to_string().contains("direct-tcpip"));
    }

    #[test]
    fn osint_origin_requires_pacing_and_enforces_budget_and_cross_class_redirect() {
        use crate::pacing::PacingConfig;

        struct VecSink(Vec<PacingRecord>);
        impl ConnectAuditSink for VecSink {
            fn on_pacing(&mut self, record: &PacingRecord) -> Result<(), AuditError> {
                self.0.push(record.clone());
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
        let mut sink = VecSink(Vec::new());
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
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::scope::Window;

        // Hop 1 target listener: must NEVER receive a connection after window expires.
        let hop1_hits = Arc::new(AtomicUsize::new(0));
        let hop1_hits_bg = Arc::clone(&hop1_hits);
        let hop1_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let hop1_port = hop1_listener.local_addr().unwrap().port();
        hop1_listener.set_nonblocking(true).unwrap();
        let _bg1 = thread::spawn(move || {
            for _ in 0..30 {
                if hop1_listener.accept().is_ok() {
                    hop1_hits_bg.fetch_add(1, Ordering::SeqCst);
                }
                thread::sleep(Duration::from_millis(100));
            }
        });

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
            matches!(err, ConnectError::WindowRefused(_)),
            "expected WindowRefused before hop 1 dispatch, got {err:?}"
        );
        assert_eq!(
            hop1_hits.load(Ordering::SeqCst),
            0,
            "hop 1 must never be dispatched after window expired"
        );
    }
}
