//! Wire I/O and TLS transport for `connect_bounded`.
//!
//! Owns only the raw stream layer: `ssh -W` direct-tcpip pipes (`PipeStream`),
//! host-side `Direct` TCP connect, rustls TLS configuration and handshake
//! (ADR-013), bounded HTTP/1.1 wire exchange with shared deadline and ssh
//! child reaping, and ssh stderr diagnostics.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use rustls::pki_types::{CertificateDer, pem::PemObject};

use crate::exec::direct_tcpip_command;
use crate::http::{EofKind, HttpError, HttpUrl};
use crate::scope::{Scope, ScopeMode, TransportConfig, remaining_window, timeout_secs_ceil};

use super::ConnectError;
use super::guard::validate_resolved_addrs;

/// Wire response returned by transport along with optional `peer_addr` detail.
pub(super) struct HttpWireResponse {
    pub(super) raw: Vec<u8>,
    pub(super) eof: EofKind,
    pub(super) peer_addr: Option<String>,
}

/// Pinned dial target for S19 `origin_policy` requests (ADR-027): transport
/// dials `ip` directly (TCP or `ssh -W <ip>:<port>`) without OS/remote DNS
/// resolution, while TLS SNI/cert verification uses `logical_hostname`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PinnedTarget {
    pub(super) ip: Ipv4Addr,
    pub(super) logical_hostname: String,
}

/// Byte stream usable for a (possibly TLS-wrapped) HTTP exchange.
trait IoStream: Read + Write + Send + 'static {
    fn set_response_read_timeout(&self, _timeout: Duration) {}
}
impl IoStream for TcpStream {
    fn set_response_read_timeout(&self, timeout: Duration) {
        let _ = self.set_read_timeout(Some(timeout));
    }
}
impl IoStream for PipeStream {}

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
/// Returns the raw response bytes plus how the stream ended (`EofKind`):
/// `Clean` (TCP FIN or TLS `close_notify`), `Unclean` (`UnexpectedEof` after
/// handshake), or `CapStop` (our own wire cap stopped reading).
/// S19-aware variant of `http_get`: when `pinned` is `Some`, dials the
/// resolved IPv4 directly (never `ToSocketAddrs` or remote SSH hostname
/// resolution) while using `pinned.logical_hostname` for TLS SNI/verification.
pub(super) fn http_get_pinned(
    scope: &Scope,
    url: &HttpUrl,
    request: &str,
    pinned: Option<&PinnedTarget>,
) -> Result<HttpWireResponse, ConnectError> {
    http_get_with_pinned(
        scope,
        url,
        request,
        TransportDial {
            pinned,
            resolver: Arc::new(default_resolve),
            dialer: &default_dial,
        },
    )
}

fn default_resolve(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    (host, port).to_socket_addrs().map(Iterator::collect)
}

fn default_dial(addr: SocketAddr, remaining: Duration) -> std::io::Result<TcpStream> {
    TcpStream::connect_timeout(&addr, remaining)
}

type Resolver = Arc<dyn Fn(&str, u16) -> std::io::Result<Vec<SocketAddr>> + Send + Sync>;

#[derive(Clone, Copy)]
struct HopBudget {
    connect_deadline: Instant,
    connect_timeout: Duration,
    response_timeout: Duration,
    window_cutoff: Option<Instant>,
}

impl HopBudget {
    fn new(scope: &Scope, url: &HttpUrl) -> Self {
        let configured = scope.connect_timeout();
        let response_timeout = scope.response_timeout(&url.origin);
        let start = Instant::now();
        // An arbitrarily distant window need never outlive both stage budgets.
        let window = remaining_window(scope.window, SystemTime::now());
        let window_cutoff = window.map(|left| {
            start
                .checked_add(left.min(configured.saturating_add(response_timeout)))
                .unwrap_or(start)
        });
        let connect_timeout = window_cutoff.map_or(configured, |end| configured.min(end - start));
        Self {
            connect_deadline: start + connect_timeout,
            connect_timeout,
            response_timeout,
            window_cutoff,
        }
    }

    fn response_at(self, flushed: Instant) -> Duration {
        self.window_cutoff.map_or(self.response_timeout, |end| {
            self.response_timeout
                .min(end.saturating_duration_since(flushed))
        })
    }

    fn connect_error(self) -> ConnectError {
        ConnectError::ConnectTimeout(timeout_secs_ceil(self.connect_timeout))
    }

    // DNS has no flush timestamp. An exchange switches stages once, at flush.
    // Check after receipt even if a result was already queued when we woke up.
    fn receive<T>(
        self,
        rx: &std::sync::mpsc::Receiver<T>,
        flushed: &OnceLock<Instant>,
    ) -> Result<T, ConnectError> {
        loop {
            let deadline = flushed
                .get()
                .map_or(self.connect_deadline, |&at| at + self.response_at(at));
            let wait = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(50));
            let received = rx.recv_timeout(wait);
            let now = Instant::now();
            self.check(flushed.get().copied(), now)?;
            match received {
                Ok(result) => return Ok(result),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(ConnectError::Io(std::io::Error::other(
                        "worker exited without a result",
                    )));
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
    }

    // A flush first observed at the deadline cannot start a new response phase.
    fn check(self, flushed: Option<Instant>, now: Instant) -> Result<(), ConnectError> {
        if self.window_cutoff.is_some() {
            if let Some(at) = flushed.filter(|at| *at < self.connect_deadline) {
                let budget = self.response_at(at);
                if now.saturating_duration_since(at) >= budget {
                    return Err(ConnectError::ResponseTimeout(timeout_secs_ceil(budget)));
                }
            } else if now >= self.connect_deadline {
                return Err(self.connect_error());
            }
        }
        Ok(())
    }
}

fn resolve_bounded(
    url: &HttpUrl,
    resolver: Resolver,
    budget: HopBudget,
) -> Result<Vec<SocketAddr>, ConnectError> {
    let map_error = |e| ConnectError::DirectConnect(format!("{}:{}: {e}", url.host, url.port));
    if budget.window_cutoff.is_none() {
        return resolver(&url.host, url.port).map_err(map_error);
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let host = url.host.clone();
    let port = url.port;
    budget.check(None, Instant::now())?;
    // A blocked OS lookup may outlive this hop. Only the caller can dial.
    thread::spawn(move || {
        if Instant::now() < budget.connect_deadline {
            let _ = tx.send(resolver(&host, port));
        }
    });
    budget.receive(&rx, &OnceLock::new())?.map_err(map_error)
}

fn prepare_tunnel(
    scope: &Scope,
    dial_host: &str,
    port: u16,
    budget: HopBudget,
    now: impl FnOnce() -> Instant,
) -> Result<std::process::Command, ConnectError> {
    let setup = direct_tcpip_command(&scope.transport, dial_host, port);
    budget.check(None, now())?;
    setup.map_err(|e| ConnectError::TransportUnsupported(e.to_string()))
}

pub(super) struct TransportDial<'a> {
    pub(super) pinned: Option<&'a PinnedTarget>,
    pub(super) resolver: Resolver,
    pub(super) dialer: &'a dyn Fn(SocketAddr, Duration) -> std::io::Result<TcpStream>,
}

#[cfg(test)]
pub(super) fn http_get_with(
    scope: &Scope,
    url: &HttpUrl,
    request: &str,
    resolver: Resolver,
    dialer: &dyn Fn(SocketAddr, Duration) -> std::io::Result<TcpStream>,
) -> Result<HttpWireResponse, ConnectError> {
    http_get_with_pinned(
        scope,
        url,
        request,
        TransportDial {
            pinned: None,
            resolver,
            dialer,
        },
    )
}

pub(super) fn http_get_with_pinned(
    scope: &Scope,
    url: &HttpUrl,
    request: &str,
    dial: TransportDial<'_>,
) -> Result<HttpWireResponse, ConnectError> {
    let mode = scope
        .mode_enum()
        .map_err(|e| ConnectError::ScopeInvalid(e.to_string()))?;
    let budget = HopBudget::new(scope, url);
    budget.check(None, Instant::now())?;
    let tls_host = dial
        .pinned
        .map_or(url.host.as_str(), |p| p.logical_hostname.as_str());
    if matches!(scope.transport, TransportConfig::Direct) {
        return http_get_direct(
            scope,
            url,
            request,
            DirectExchangeCtx {
                tls_host,
                mode,
                budget,
                dial,
            },
        );
    }
    http_get_tunnel(scope, url, request, budget, dial.pinned)
}

struct DirectExchangeCtx<'a> {
    tls_host: &'a str,
    mode: ScopeMode,
    budget: HopBudget,
    dial: TransportDial<'a>,
}

fn http_get_direct(
    scope: &Scope,
    url: &HttpUrl,
    request: &str,
    ctx: DirectExchangeCtx<'_>,
) -> Result<HttpWireResponse, ConnectError> {
    let DirectExchangeCtx {
        tls_host,
        mode,
        budget,
        dial:
            TransportDial {
                pinned,
                resolver,
                dialer,
            },
    } = ctx;
    let addrs = if let Some(p) = pinned {
        vec![SocketAddr::new(IpAddr::V4(p.ip), url.port)]
    } else {
        resolve_bounded(url, resolver, budget)?
    };
    if mode == ScopeMode::Live {
        validate_resolved_addrs(&url.origin, &addrs)?;
    } else if addrs.is_empty() {
        return Err(ConnectError::DirectConnect(format!(
            "{}:{} resolved to no addresses",
            url.host, url.port
        )));
    }
    let (stream, pinned_addr) = tcp_connect_pinned(
        url,
        &addrs,
        DialBudget {
            mode,
            deadline: budget.connect_deadline,
            timeout: budget.connect_timeout,
        },
        dialer,
    )?;
    let peer_addr = if mode == ScopeMode::Live {
        "peer_addr=redacted class=global guard=pass".to_string()
    } else {
        format!("peer_addr={pinned_addr}")
    };
    let guard = stream.try_clone().map_err(ConnectError::Io)?;
    let (raw, eof) = exchange(
        scope,
        url,
        tls_host,
        request,
        ExchangeInput {
            io: Box::new(stream),
            child: None,
            sock_guard: Some(guard),
            budget,
        },
    )?;
    Ok(HttpWireResponse {
        raw,
        eof,
        peer_addr: Some(peer_addr),
    })
}

fn http_get_tunnel(
    scope: &Scope,
    url: &HttpUrl,
    request: &str,
    budget: HopBudget,
    pinned: Option<&PinnedTarget>,
) -> Result<HttpWireResponse, ConnectError> {
    let tls_host = pinned.map_or(url.host.as_str(), |p| p.logical_hostname.as_str());
    let dial_host = pinned.map_or_else(|| url.host.clone(), |p| p.ip.to_string());
    let mut cmd = prepare_tunnel(scope, &dial_host, url.port, budget, Instant::now)?;
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    budget.check(None, Instant::now())?;
    let mut child = cmd.spawn().map_err(|err| {
        budget
            .check(None, Instant::now())
            .err()
            .unwrap_or(ConnectError::Io(err))
    })?;
    let pipe = match (child.stdout.take(), child.stdin.take()) {
        (Some(reader), Some(writer)) => PipeStream { reader, writer },
        (reader, _) => {
            let missing = if reader.is_none() { "stdout" } else { "stdin" };
            let checked = budget.check(None, Instant::now());
            reap_child(&mut Some((child, None)));
            checked?;
            return Err(ConnectError::Io(std::io::Error::other(format!(
                "ssh {missing} pipe missing"
            ))));
        }
    };
    let stderr = child.stderr.take();
    let (raw, eof) = exchange(
        scope,
        url,
        tls_host,
        request,
        ExchangeInput {
            io: Box::new(pipe),
            child: Some((child, stderr)),
            sock_guard: None,
            budget,
        },
    )?;
    Ok(HttpWireResponse {
        raw,
        eof,
        peer_addr: None,
    })
}

#[derive(Clone, Copy)]
struct DialBudget {
    mode: ScopeMode,
    deadline: Instant,
    timeout: Duration,
}

/// Connect a raw host-side TCP stream to the already-resolved and validated
/// `addrs` slice (`TransportConfig::Direct`), pinning the connected `SocketAddr`
/// without any second DNS lookup (anti-DNS-rebinding / TOCTOU).
fn tcp_connect_pinned(
    url: &HttpUrl,
    addrs: &[SocketAddr],
    budget: DialBudget,
    dialer: &dyn Fn(SocketAddr, Duration) -> std::io::Result<TcpStream>,
) -> Result<(TcpStream, SocketAddr), ConnectError> {
    let timeout_secs = timeout_secs_ceil(budget.timeout);
    let mut last_err = String::new();
    let mut timed_out = false;
    let mut connected: Option<(TcpStream, SocketAddr)> = None;
    for &addr in addrs {
        let remaining = budget.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            timed_out = true;
            break;
        }
        match dialer(addr, remaining) {
            Ok(s) => {
                connected = Some((s, addr));
                break;
            }
            Err(e) => {
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) {
                    timed_out = true;
                }
                last_err = if budget.mode == ScopeMode::Live {
                    format!("peer_addr=redacted ({:?})", e.kind())
                } else {
                    format!("{addr}: {e}")
                };
            }
        }
    }
    let Some((stream, pinned_addr)) = connected else {
        if timed_out || Instant::now() >= budget.deadline {
            return Err(ConnectError::ConnectTimeout(timeout_secs));
        }
        return Err(ConnectError::DirectConnect(format!(
            "{}:{} connect failed: {last_err}",
            url.host, url.port
        )));
    };
    let io_timeout = budget.deadline.saturating_duration_since(Instant::now());
    if io_timeout.is_zero() {
        return Err(ConnectError::ConnectTimeout(timeout_secs));
    }
    stream.set_read_timeout(Some(io_timeout))?;
    stream.set_write_timeout(Some(io_timeout))?;
    Ok((stream, pinned_addr))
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
    budget: HopBudget,
    request_flushed: Arc<AtomicBool>,
    flushed_at: Arc<OnceLock<Instant>>,
}

enum TransportStream {
    Plain(Box<dyn IoStream>),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, Box<dyn IoStream>>>),
}

impl Read for TransportStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(t) => t.read(buf),
        }
    }
}

impl Write for TransportStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(t) => t.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(t) => t.flush(),
        }
    }
}

impl TransportStream {
    fn set_response_read_timeout(&self, timeout: Duration) {
        match self {
            Self::Plain(s) => s.set_response_read_timeout(timeout),
            Self::Tls(t) => t.get_ref().set_response_read_timeout(timeout),
        }
    }
}

impl ExchangeJob {
    /// Write the rebuilt request and read until the server closes (`Connection:
    /// close`), capping the raw response at ~2x `max_output_bytes` plus headroom
    /// so a hostile origin cannot flood memory; `parse_response_for_connect`
    /// enforces HTTP framing afterwards and `CanonicalEffect` applies the single
    /// presentation cap.
    ///
    /// Returns the raw bytes and how the stream ended (`EofKind`). A `Clean`
    /// EOF proves completeness; `Unclean` (`UnexpectedEof` after handshake)
    /// indicates the peer vanished mid-stream below the cap; `CapStop`
    /// indicates our own bounded wire cap (`raw.len() >= self.cap`) stopped
    /// reading (ADR-016).
    fn run(self) -> Result<(Vec<u8>, EofKind), ConnectError> {
        self.budget.check(None, Instant::now())?;
        let use_tls = self.tls.is_some();
        let host = self.host.clone();
        let mut stream = match self.tls {
            Some((config, name)) => {
                let conn = rustls::ClientConnection::new(config, name)
                    .map_err(|e| ConnectError::Tls(host.clone(), e.to_string()))?;
                TransportStream::Tls(Box::new(rustls::StreamOwned::new(conn, self.io)))
            }
            None => TransportStream::Plain(self.io),
        };
        // Handshake failures (bad cert, plaintext port, reset) surface as io
        // errors on the first write/read; classify them as Tls while the
        // handshake is still in flight.
        let mut handshaken = false;
        self.budget.check(None, Instant::now())?;
        if let Err(e) = stream.write_all(self.request.as_bytes()).and_then(|()| {
            if self.budget.window_cutoff.is_some() && Instant::now() >= self.budget.connect_deadline
            {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            stream.flush()
        }) {
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) {
                return Err(self.budget.connect_error());
            }
            return Err(if use_tls {
                ConnectError::Tls(host, e.to_string())
            } else {
                ConnectError::Io(e)
            });
        }
        // Request write+flush completed (for rustls StreamOwned this also implies
        // the TLS handshake finished). Switch the active socket handle's read
        // timeout to the per-origin response budget before starting the read loop.
        let response_timeout = if self.budget.window_cutoff.is_some() {
            let at = Instant::now();
            self.budget.check(None, at)?;
            let _ = self.flushed_at.set(at);
            self.budget.response_at(at)
        } else {
            self.budget.response_timeout
        };
        if response_timeout.is_zero() {
            return Err(ConnectError::ResponseTimeout(0));
        }
        stream.set_response_read_timeout(response_timeout);
        if self.budget.window_cutoff.is_none() {
            let _ = self.flushed_at.set(Instant::now());
        }
        self.request_flushed.store(true, Ordering::Release);
        let mut raw = Vec::new();
        let mut chunk = [0u8; 8192];
        let eof = loop {
            match stream.read(&mut chunk) {
                Ok(0) => break EofKind::Clean,
                Ok(n) => {
                    handshaken = true;
                    raw.extend_from_slice(&chunk[..n]);
                    if raw.len() >= self.cap {
                        // Stopped by our own wire cap (ADR-016): framing is
                        // truncated by us, not malformed by the peer.
                        break EofKind::CapStop;
                    }
                }
                // After a completed handshake, some servers close the TCP stream
                // without a TLS close_notify; that is an UNCLEAN EOF, reported
                // via EofKind::Unclean so parse_response can mark close-delimited
                // responses as unverifiable instead of complete while keeping
                // sub-cap framed truncation an error.
                Err(e) if handshaken && e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    break EofKind::Unclean;
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    return Err(ConnectError::ResponseTimeout(timeout_secs_ceil(
                        response_timeout,
                    )));
                }
                Err(e) => {
                    return Err(if use_tls && !handshaken {
                        ConnectError::Tls(host, e.to_string())
                    } else {
                        ConnectError::Io(e)
                    });
                }
            }
        };
        if raw.is_empty() {
            return Err(HttpError::BadResponse(
                self.raw_url,
                "empty response (connection closed before any bytes)".into(),
            )
            .into());
        }
        Ok((raw, eof))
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
    budget: HopBudget,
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

fn spawn_stderr_reader(
    child: &mut Option<(Child, Option<ChildStderr>)>,
) -> Option<Arc<std::sync::Mutex<Vec<u8>>>> {
    let (_, stderr_slot) = child.as_mut()?;
    let mut reader = stderr_slot.take()?;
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
    Some(buf)
}

/// One bounded HTTP/1.1 GET over an open stream, plain or TLS (ADR-013).
///
/// The blocking exchange runs on a worker thread; the caller thread enforces
/// the split connect and response deadlines: on timeout it reaps the ssh child
/// (pipe EOF then unblocks the worker) and shuts down the Direct socket clone
/// so the worker's pending I/O ends immediately. The ssh child is reaped on
/// ALL exit paths.
/// Returns the raw bytes plus how the stream ended (`EofKind`).
fn exchange(
    scope: &Scope,
    url: &HttpUrl,
    tls_host: &str,
    request: &str,
    input: ExchangeInput,
) -> Result<(Vec<u8>, EofKind), ConnectError> {
    let budget = input.budget;
    let cap = scope.max_output_bytes.saturating_mul(2).max(8192) + 1024;
    let mut child = input.child;
    let mut sock_guard = input.sock_guard;
    let stderr_buf = spawn_stderr_reader(&mut child);
    let mut cleanup = || {
        reap_child(&mut child);
        if let Some(g) = sock_guard.take() {
            let _ = g.shutdown(std::net::Shutdown::Both);
        }
    };
    let tls = if url.scheme == "https" {
        match tls_config(scope, tls_host) {
            Ok(t) => Some(t),
            Err(e) => {
                let error = budget.check(None, Instant::now()).err().unwrap_or(e);
                cleanup();
                return Err(error);
            }
        }
    } else {
        None
    };
    let request_flushed = Arc::new(AtomicBool::new(false));
    let flushed_at = Arc::new(OnceLock::new());
    let job = ExchangeJob {
        io: input.io,
        tls,
        host: tls_host.to_string(),
        raw_url: url.raw.clone(),
        request: request.to_string(),
        cap,
        budget,
        request_flushed: Arc::clone(&request_flushed),
        flushed_at: Arc::clone(&flushed_at),
    };
    let (tx, rx) = std::sync::mpsc::channel();
    if let Err(error) = budget.check(None, Instant::now()) {
        cleanup();
        return Err(error);
    }
    thread::spawn(move || {
        let _ = tx.send(job.run());
    });
    let result = if budget.window_cutoff.is_some() {
        budget.receive(&rx, &flushed_at).flatten()
    } else {
        loop {
            match rx.recv_timeout(Duration::from_millis(50)) {
                Ok(res) => {
                    if res.is_ok()
                        && let Some(&flushed) = flushed_at.get()
                        && Instant::now() >= flushed + budget.response_timeout
                    {
                        break Err(ConnectError::ResponseTimeout(timeout_secs_ceil(
                            budget.response_timeout,
                        )));
                    }
                    break res;
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    break Err(ConnectError::Io(std::io::Error::other(
                        "exchange worker exited without a result",
                    )));
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            }
            if request_flushed.load(Ordering::Acquire) {
                if let Some(&flushed) = flushed_at.get()
                    && Instant::now() >= flushed + budget.response_timeout
                {
                    cleanup();
                    return Err(with_stderr_diag(
                        ConnectError::ResponseTimeout(timeout_secs_ceil(budget.response_timeout)),
                        stderr_buf.as_ref(),
                    ));
                }
            } else if Instant::now() >= budget.connect_deadline {
                cleanup();
                return Err(with_stderr_diag(
                    ConnectError::ConnectTimeout(timeout_secs_ceil(budget.connect_timeout)),
                    stderr_buf.as_ref(),
                ));
            }
        }
    };
    if result.is_err() && budget.window_cutoff.is_some() {
        cleanup();
    } else {
        reap_child(&mut child);
    }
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
        for cert in CertificateDer::pem_slice_iter(&pem) {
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
pub(super) mod tests {
    use super::*;
    use crate::connect::connect_bounded;

    /// Spawn a one-shot HTTP responder on 127.0.0.1 and return its port.
    pub(in crate::connect) fn one_shot_server(response: &'static str) -> u16 {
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

    pub(in crate::connect) fn direct_scope(port: u16) -> Scope {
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

    /// Spawn a one-shot TLS responder (self-signed cert for `localhost`, dev-dep
    /// rcgen) on 127.0.0.1 and return (port, `ca_pem`).
    pub(in crate::connect) fn tls_one_shot_server(response: &'static str) -> (u16, String) {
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

    pub(in crate::connect) fn https_scope(port: u16, ca_path: Option<String>) -> Scope {
        let mut scope = Scope::default_lab();
        scope.transport = TransportConfig::Direct;
        scope.connect_allowlist = vec![format!("https://localhost:{port}")];
        scope.tls_ca_path = ca_path;
        scope
    }

    pub(in crate::connect) fn write_temp_ca(tag: &str, port: u16, ca_pem: &str) -> String {
        let path = std::env::temp_dir().join(format!(
            "genesis-r2-ca-{tag}-{}-{port}.pem",
            std::process::id()
        ));
        std::fs::write(&path, ca_pem).unwrap();
        path.to_string_lossy().to_string()
    }

    #[test]
    fn malformed_pem_preserves_invalid_ca_cert_error() {
        let path = write_temp_ca(
            "malformed-pem",
            0,
            "-----BEGIN CERTIFICATE-----\n%%%\n-----END CERTIFICATE-----\n",
        );
        let mut scope = Scope::default_lab();
        scope.tls_ca_path = Some(path.clone());

        let result = tls_config(&scope, "localhost");
        std::fs::remove_file(&path).unwrap();

        let err = result.expect_err("malformed PEM must fail during parsing");
        assert!(
            matches!(&err, ConnectError::Http(HttpError::InvalidUrl(message))
                if message.starts_with(&format!("invalid CA cert in {path}: "))),
            "got {err:?}"
        );
    }

    #[test]
    fn invalid_certificate_der_preserves_unusable_ca_cert_error() {
        let path = write_temp_ca(
            "invalid-der",
            0,
            "-----BEGIN CERTIFICATE-----\nAAECAwQ=\n-----END CERTIFICATE-----\n",
        );
        let mut scope = Scope::default_lab();
        scope.tls_ca_path = Some(path.clone());

        let result = tls_config(&scope, "localhost");
        std::fs::remove_file(&path).unwrap();

        let err = result.expect_err("invalid DER must fail during root insertion");
        assert!(
            matches!(&err, ConnectError::Http(HttpError::InvalidUrl(message))
                if message.starts_with(&format!("unusable CA cert in {path}: "))),
            "got {err:?}"
        );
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
    fn live_mode_ignores_tls_ca_path_and_refuses_loopback() {
        // ADR-013 + S17: Direct live refuses localhost (loopback) at the Egress IP Guard,
        // and when resolving to a global IP it still ignores tls_ca_path (webpki roots only).
        use crate::scope::Window;
        let (port, ca_pem) = tls_one_shot_server(
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong",
        );
        let ca_file = write_temp_ca("live", port, &ca_pem);
        let mut scope = https_scope(port, Some(ca_file.clone()));
        scope.mode = "live".into();
        scope.targets = vec!["localhost".into()];
        let now = crate::scope::now_unix();
        scope.window = Some(Window {
            start_unix: now.saturating_sub(10),
            end_unix: now + 600,
        });

        // 1. Real DNS resolves localhost -> 127.0.0.1 -> refused by Egress IP Guard.
        let err =
            connect_bounded(&scope, &format!("https://localhost:{port}/x"), false).unwrap_err();
        assert!(
            matches!(
                err,
                ConnectError::EgressGuardRefused {
                    reason_class: "loopback",
                    ..
                }
            ),
            "got {err:?}"
        );

        // 2. With a global IP resolution bridged to the local TLS listener, live mode
        // passes the guard and still rejects the self-signed cert (ignores tls_ca_path).
        let url = crate::http::parse_http_url(&format!("https://localhost:{port}/x")).unwrap();
        let req = crate::http::build_request(&url);
        let Err(err2) = http_get_with(
            &scope,
            &url,
            &req,
            Arc::new(|_h, p| Ok(vec![SocketAddr::new("93.184.216.34".parse().unwrap(), p)])),
            &|_addr, rem| {
                TcpStream::connect_timeout(
                    &SocketAddr::new("127.0.0.1".parse().unwrap(), port),
                    rem,
                )
            },
        ) else {
            panic!("expected Tls error when live mode ignores tls_ca_path");
        };
        assert!(matches!(err2, ConnectError::Tls(_, _)), "got {err2:?}");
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
    fn connect_bounded_cap_stop_chunked_returns_truncated_and_subcap_errors() {
        fn one_shot_bytes(response: Vec<u8>) -> u16 {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            thread::spawn(move || {
                if let Ok((mut conn, _)) = listener.accept() {
                    let mut buf = [0u8; 4096];
                    let _ = conn.read(&mut buf);
                    let _ = conn.write_all(&response);
                    let _ = conn.flush();
                }
            });
            port
        }

        // > 9216-byte wire cap chunked body -> Ok, status=200, truncated=true, body prefix.
        let mut big =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        for i in 0..16 {
            let hdr = format!("chunk-{i:02}:");
            let pad = "A".repeat(1024 - hdr.len());
            big.extend_from_slice(b"400\r\n");
            big.extend_from_slice(hdr.as_bytes());
            big.extend_from_slice(pad.as_bytes());
            big.extend_from_slice(b"\r\n");
        }
        big.extend_from_slice(b"0\r\n\r\n");

        let port_big = one_shot_bytes(big);
        let scope_big = direct_scope(port_big);
        let out = connect_bounded(
            &scope_big,
            &format!("http://127.0.0.1:{port_big}/big"),
            false,
        )
        .unwrap();
        assert_eq!(out.status, 200);
        assert!(out.truncated);
        assert!(out.body.starts_with("chunk-00:"));

        // Sub-cap mid-chunk close -> ConnectError::Http(BadResponse).
        let subcap =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n400\r\nonly-64"
                .to_vec();
        let port_sub = one_shot_bytes(subcap);
        let scope_sub = direct_scope(port_sub);
        let err = connect_bounded(
            &scope_sub,
            &format!("http://127.0.0.1:{port_sub}/cut"),
            false,
        )
        .unwrap_err();
        assert!(
            matches!(err, ConnectError::Http(HttpError::BadResponse(_, _))),
            "got {err:?}"
        );
        assert!(err.to_string().contains("incomplete chunked body"));
    }

    fn check_stalled_lookup(fail: bool) {
        use std::sync::{Mutex, mpsc};
        let mut scope = direct_scope(80);
        let url = crate::http::parse_http_url("http://127.0.0.1:80/").unwrap();
        let (release, unblock) = mpsc::channel();
        let unblock = Mutex::new(unblock);
        let (done, completed) = mpsc::channel();
        let caller = thread::current().id();
        let resolver = Arc::new(move |_: &str, port| {
            assert_ne!(thread::current().id(), caller);
            unblock
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(6))
                .unwrap();
            let result = if fail {
                Err(std::io::Error::other("late DNS"))
            } else {
                Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
            };
            done.send(()).unwrap();
            result
        });
        let dials = std::cell::Cell::new(0);
        let now = crate::scope::now_unix();
        scope.window = Some(crate::scope::Window {
            start_unix: now,
            end_unix: now + 1,
        });
        let start = Instant::now();
        let result = http_get_with(&scope, &url, "", resolver, &|_, _| {
            dials.set(dials.get() + 1);
            Err(std::io::Error::other("unexpected dial"))
        });
        assert!(matches!(result, Err(ConnectError::ConnectTimeout(1 | 2))));
        assert!((Duration::from_millis(950)..Duration::from_secs(4)).contains(&start.elapsed()));
        assert!(completed.try_recv().is_err());
        release.send(()).unwrap();
        completed.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(dials.get(), 0);
    }

    fn check_stalled_exchange(scheme: &str) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut bytes = Vec::new();
            if let Err(error) = socket.read_to_end(&mut bytes) {
                assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
            }
            bytes
        });
        let mut scope = direct_scope(addr.port());
        let url = crate::http::parse_http_url(&format!("{scheme}://{addr}/")).unwrap();
        let now = crate::scope::now_unix();
        scope.window = Some(crate::scope::Window {
            start_unix: now,
            end_unix: now + 1,
        });
        let start = Instant::now();
        let result = http_get_with(
            &scope,
            &url,
            &crate::http::build_request(&url),
            Arc::new(move |_, _| Ok(vec![addr])),
            &|peer, left| {
                assert_eq!(peer, addr);
                assert!(!left.is_zero() && left <= Duration::from_secs(2));
                default_dial(peer, left)
            },
        );
        assert!((Duration::from_millis(950)..Duration::from_secs(4)).contains(&start.elapsed()));
        let bytes = server.join().unwrap();
        if scheme == "https" {
            assert!(matches!(result, Err(ConnectError::ConnectTimeout(1 | 2))));
            assert_eq!(bytes.first(), Some(&22)); // TLS handshake
        } else {
            assert!(matches!(result, Err(ConnectError::ResponseTimeout(1 | 2))));
            assert!(bytes.starts_with(b"GET / HTTP/1.1"));
        }
    }

    fn check_tunnel_setup_cutoff(url: &HttpUrl, budget: HopBudget) {
        use crate::connect::dispatch_and_parse_hop;
        use crate::pacing::{Pacer, PacingConfig};

        let mut scope = Scope::default_lab();
        scope.transport = TransportConfig::DockerExec {
            container: "unused".into(),
        };
        let cutoff = budget.connect_deadline;
        let before = cutoff.checked_sub(Duration::from_nanos(1)).unwrap();
        let mut pacer = Pacer::new(&PacingConfig::default());
        for (at, window, expect_timeout) in [
            (before, true, false),
            (cutoff, false, false),
            (cutoff, true, true),
            (cutoff + Duration::from_millis(1), true, true),
        ] {
            let mut current = budget;
            if !window {
                current.window_cutoff = None;
            }
            let result =
                dispatch_and_parse_hop(&scope, url, None, Some(&mut pacer), &|s, u, _, _| {
                    prepare_tunnel(s, &u.host, u.port, current, || at)?;
                    panic!("failed setup reached spawn")
                });
            if expect_timeout {
                assert!(matches!(result, Err(ConnectError::ConnectTimeout(2))));
            } else {
                assert!(matches!(result, Err(ConnectError::TransportUnsupported(_))));
            }
            // ADR-026: transport classification never mutates pacing directly;
            // paced timeout emission/commit happens in the caller loop.
            assert_eq!(pacer.backoff_level(&url.origin), 0);
        }
        let lab = Scope::default_lab();
        assert!(prepare_tunnel(&lab, &url.host, url.port, budget, || before).is_ok());
        assert!(matches!(
            prepare_tunnel(&lab, &url.host, url.port, budget, || cutoff),
            Err(ConnectError::ConnectTimeout(2))
        ));
    }

    #[test]
    fn connect_window_clamp_reaches_dns_dial_and_exchange() {
        let mut scope = direct_scope(80);
        scope.connect_timeout_ms = 0;
        let url = crate::http::parse_http_url("http://127.0.0.1:80/").unwrap();
        let caller = thread::current().id();
        let result = http_get_with(
            &scope,
            &url,
            "",
            Arc::new(move |_, _| {
                assert_eq!(thread::current().id(), caller);
                Err(std::io::Error::other("synchronous DNS"))
            }),
            &|_, _| panic!("unexpected dial"),
        );
        assert!(
            matches!(result, Err(ConnectError::DirectConnect(msg)) if msg.contains("synchronous DNS"))
        );

        // Force a queued Ok and Err at the exact cutoff for each worker phase.
        let cutoff = Instant::now();
        let budget = HopBudget {
            connect_deadline: cutoff,
            connect_timeout: Duration::from_millis(1001),
            response_timeout: Duration::from_secs(10),
            window_cutoff: Some(cutoff),
        };
        check_tunnel_setup_cutoff(&url, budget);
        let at = cutoff.checked_sub(Duration::from_millis(200)).unwrap();
        for result in [Ok("late"), Err("late error")] {
            for flushed in [None, Some(at)] {
                let (tx, rx) = std::sync::mpsc::channel();
                tx.send(result).unwrap();
                let stamp = OnceLock::new();
                if let Some(t) = flushed {
                    stamp.set(t).unwrap();
                }
                let error = budget.receive(&rx, &stamp).unwrap_err();
                if flushed.is_some() {
                    assert!(matches!(error, ConnectError::ResponseTimeout(1)));
                } else {
                    assert!(matches!(error, ConnectError::ConnectTimeout(2)));
                }
                assert!(
                    budget
                        .check(
                            flushed,
                            cutoff.checked_sub(Duration::from_nanos(1)).unwrap()
                        )
                        .is_ok()
                );
                assert!(budget.check(flushed, cutoff).is_err());
            }
        }
        check_stalled_lookup(false);
        check_stalled_lookup(true);
        check_stalled_exchange("https");
        check_stalled_exchange("http");
    }

    #[test]
    fn timeout_split_accept_then_stall_returns_response_timeout() {
        // Plain HTTP listener: accepts TCP, reads request, then stalls without replying.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        thread::spawn(move || {
            if let Ok((mut conn, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = conn.read(&mut buf);
                let _ = done_rx.recv_timeout(Duration::from_secs(5));
            }
        });
        let mut scope = direct_scope(port);
        scope.max_timeout_secs = 1;
        let err =
            connect_bounded(&scope, &format!("http://127.0.0.1:{port}/stall"), false).unwrap_err();
        let _ = done_tx.send(());
        assert!(
            matches!(err, ConnectError::ResponseTimeout(1)),
            "expected ResponseTimeout(1), got {err:?}"
        );
    }

    #[test]
    fn timeout_split_tls_handshake_complete_then_stall_returns_response_timeout() {
        // crt.sh-style stall: TCP + TLS handshake succeed and request is read,
        // then server stalls before sending any HTTP response bytes -> ResponseTimeout.
        use std::sync::atomic::AtomicBool;
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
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
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let read_req = Arc::new(AtomicBool::new(false));
        let read_req_bg = Arc::clone(&read_req);
        thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                let conn = rustls::ServerConnection::new(config).unwrap();
                let mut tls = rustls::StreamOwned::new(conn, stream);
                let mut buf = [0u8; 4096];
                // Reads ClientHello, completes TLS handshake, and reads HTTP request.
                if tls.read(&mut buf).is_ok() {
                    read_req_bg.store(true, Ordering::SeqCst);
                }
                let _ = done_rx.recv_timeout(Duration::from_secs(5));
            }
        });
        let ca_file = write_temp_ca("tls-stall-after-hs", port, &ca_pem);
        let mut scope = Scope::default_lab();
        scope.transport = TransportConfig::Direct;
        scope.connect_allowlist = vec![format!("https://127.0.0.1:{port}")];
        scope.tls_ca_path = Some(ca_file.clone());
        scope.max_timeout_secs = 1;
        let err =
            connect_bounded(&scope, &format!("https://127.0.0.1:{port}/stall"), false).unwrap_err();
        let _ = done_tx.send(());
        let _ = std::fs::remove_file(ca_file);
        assert!(
            read_req.load(Ordering::SeqCst),
            "server must have completed TLS handshake and read request"
        );
        assert!(
            matches!(err, ConnectError::ResponseTimeout(1)),
            "expected ResponseTimeout(1) after completed TLS handshake, got {err:?}"
        );
    }

    #[test]
    fn timeout_split_tls_handshake_stall_and_expired_dial_return_connect_timeout() {
        // 1. TLS listener accepts TCP and stalls without sending ServerHello -> ConnectTimeout.
        use std::sync::atomic::AtomicBool;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let accepted = Arc::new(AtomicBool::new(false));
        let accepted_bg = Arc::clone(&accepted);
        thread::spawn(move || {
            if let Ok((_stream, _)) = listener.accept() {
                accepted_bg.store(true, Ordering::SeqCst);
                let _ = done_rx.recv_timeout(Duration::from_secs(5));
            }
        });
        let mut scope = Scope::default_lab();
        scope.transport = TransportConfig::Direct;
        scope.connect_allowlist = vec![format!("https://127.0.0.1:{port}")];
        scope.connect_timeout_ms = 1000;
        let err = connect_bounded(&scope, &format!("https://127.0.0.1:{port}/hs-stall"), false)
            .unwrap_err();
        let _ = done_tx.send(());
        assert!(
            accepted.load(Ordering::SeqCst),
            "TCP accept must have succeeded before TLS handshake stall"
        );
        assert!(
            matches!(err, ConnectError::ConnectTimeout(1)),
            "expected ConnectTimeout(1) on TLS handshake stall, got {err:?}"
        );

        // 2. Expired dial deadline (connect_timeout_ms = 0) -> ConnectTimeout(0).
        let mut dial_scope = direct_scope(9);
        dial_scope.connect_timeout_ms = 0;
        let dial_err = connect_bounded(&dial_scope, "http://127.0.0.1:9/x", false).unwrap_err();
        assert!(
            matches!(dial_err, ConnectError::ConnectTimeout(0)),
            "expected ConnectTimeout(0) on expired dial deadline, got {dial_err:?}"
        );
    }

    #[test]
    fn connect_timeout_ms_and_per_origin_response_timeout_ms_honored_independently() {
        use std::sync::atomic::AtomicBool;
        // 1. connect_timeout_ms = 200 fires on TLS handshake stall even when max_timeout_secs = 10.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        thread::spawn(move || {
            if let Ok((_stream, _)) = listener.accept() {
                let _ = done_rx.recv_timeout(Duration::from_secs(5));
            }
        });
        let mut scope = Scope::default_lab();
        scope.transport = TransportConfig::Direct;
        scope.connect_allowlist = vec![format!("https://127.0.0.1:{port}")];
        scope.max_timeout_secs = 10;
        scope.connect_timeout_ms = 200;
        let t0 = Instant::now();
        let err =
            connect_bounded(&scope, &format!("https://127.0.0.1:{port}/hs"), false).unwrap_err();
        let elapsed = t0.elapsed();
        let _ = done_tx.send(());
        assert!(
            matches!(err, ConnectError::ConnectTimeout(1)),
            "got {err:?}"
        );
        assert!(
            elapsed < Duration::from_secs(3),
            "connect_timeout_ms=200 should not wait for max_timeout_secs=10 (took {elapsed:?})"
        );

        // 2. Per-origin response_timeout_ms = 2500 allows slow response even when max_timeout_secs = 1.
        let slow_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let slow_port = slow_listener.local_addr().unwrap().port();
        let replied = Arc::new(AtomicBool::new(false));
        let replied_bg = Arc::clone(&replied);
        thread::spawn(move || {
            if let Ok((mut conn, _)) = slow_listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = conn.read(&mut buf);
                thread::sleep(Duration::from_millis(1200));
                let _ = conn.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow",
                );
                let _ = conn.flush();
                replied_bg.store(true, Ordering::SeqCst);
            }
        });
        let origin = format!("http://127.0.0.1:{slow_port}");
        let mut slow_scope = direct_scope(slow_port);
        slow_scope.max_timeout_secs = 1;
        slow_scope.connect_timeout_ms = 500;
        slow_scope.response_timeout_ms.insert(origin.clone(), 2500);
        let out = connect_bounded(&slow_scope, &format!("{origin}/slow"), false).unwrap();
        assert_eq!(out.status, 200);
        assert_eq!(out.body, "slow");
        assert!(replied.load(Ordering::SeqCst));
        assert_eq!(
            out.peer_addr.as_deref(),
            Some(format!("peer_addr=127.0.0.1:{slow_port}").as_str())
        );

        // 3. Per-origin response_timeout_ms = 200 fires ResponseTimeout even when max_timeout_secs = 10.
        let stall_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stall_port = stall_listener.local_addr().unwrap().port();
        let (tx2, rx2) = std::sync::mpsc::channel::<()>();
        thread::spawn(move || {
            if let Ok((mut conn, _)) = stall_listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = conn.read(&mut buf);
                let _ = rx2.recv_timeout(Duration::from_secs(5));
            }
        });
        let stall_origin = format!("http://127.0.0.1:{stall_port}");
        let mut fast_timeout_scope = direct_scope(stall_port);
        fast_timeout_scope.max_timeout_secs = 10;
        fast_timeout_scope
            .response_timeout_ms
            .insert(stall_origin.clone(), 200);
        let t1 = Instant::now();
        let err2 = connect_bounded(&fast_timeout_scope, &format!("{stall_origin}/stall"), false)
            .unwrap_err();
        let elapsed2 = t1.elapsed();
        let _ = tx2.send(());
        assert!(
            matches!(err2, ConnectError::ResponseTimeout(1)),
            "got {err2:?}"
        );
        assert!(
            elapsed2 < Duration::from_secs(3),
            "response_timeout_ms=200 should not wait for max_timeout_secs=10 (took {elapsed2:?})"
        );
    }

    fn spawn_tls_with_san(san: Vec<String>) -> (u16, String) {
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(san).unwrap();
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
                let _ = tls.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
                let _ = tls.flush();
            }
        });
        (port, ca_pem)
    }

    #[test]
    fn tls_verifies_origin_hostname_not_pinned_ip_negative_control() {
        // Positive control: server cert has SAN DNS:edge.example.invalid (no IP SAN).
        // Connecting to pinned IP 93.184.216.34 (bridged to local listener) succeeds
        // when TLS verifies against the origin hostname.
        let (ok_port, ok_ca) = spawn_tls_with_san(vec!["edge.example.invalid".into()]);
        let ok_ca_file = write_temp_ca("tls-host-ok", ok_port, &ok_ca);
        let mut ok_scope = Scope::default_lab();
        ok_scope.transport = TransportConfig::Direct;
        ok_scope.connect_allowlist = vec![format!("https://edge.example.invalid:{ok_port}")];
        ok_scope.tls_ca_path = Some(ok_ca_file.clone());
        let ok_url =
            crate::http::parse_http_url(&format!("https://edge.example.invalid:{ok_port}/"))
                .unwrap();
        let ok_req = crate::http::build_request(&ok_url);
        let ok_wire = http_get_with(
            &ok_scope,
            &ok_url,
            &ok_req,
            Arc::new(|_h, p| Ok(vec![SocketAddr::new("93.184.216.34".parse().unwrap(), p)])),
            &|_addr, rem| {
                TcpStream::connect_timeout(
                    &SocketAddr::new("127.0.0.1".parse().unwrap(), ok_port),
                    rem,
                )
            },
        )
        .unwrap();
        assert!(String::from_utf8_lossy(&ok_wire.raw).contains("ok"));
        let _ = std::fs::remove_file(ok_ca_file);

        // Negative controls: IP-only SAN and SAN-less certs must both fail TLS
        // hostname verification when verified against `edge.example.invalid`.
        for (tag, san) in [
            ("tls-ip-only", vec!["93.184.216.34".to_string()]),
            ("tls-sanless", Vec::new()),
        ] {
            let (port, ca) = spawn_tls_with_san(san);
            let ca_file = write_temp_ca(tag, port, &ca);
            let mut scope = Scope::default_lab();
            scope.transport = TransportConfig::Direct;
            scope.connect_allowlist = vec![format!("https://edge.example.invalid:{port}")];
            scope.tls_ca_path = Some(ca_file.clone());
            let url = crate::http::parse_http_url(&format!("https://edge.example.invalid:{port}/"))
                .unwrap();
            let req = crate::http::build_request(&url);
            let Err(err) = http_get_with(
                &scope,
                &url,
                &req,
                Arc::new(|_h, p| Ok(vec![SocketAddr::new("93.184.216.34".parse().unwrap(), p)])),
                &|_addr, rem| {
                    TcpStream::connect_timeout(
                        &SocketAddr::new("127.0.0.1".parse().unwrap(), port),
                        rem,
                    )
                },
            ) else {
                panic!("{tag} cert must fail TLS hostname verification");
            };
            assert!(matches!(err, ConnectError::Tls(_, _)), "{tag}: got {err:?}");
            let _ = std::fs::remove_file(ca_file);
        }
    }

    #[test]
    fn live_dial_failure_omits_resolved_peer_ip_and_dribble_enforces_total_response_budget() {
        use crate::scope::Window;

        // 1. Failed Direct live dial must never echo the resolved peer IP in DirectConnect error.
        let now = crate::scope::now_unix();
        let mut live_scope = Scope::default_lab();
        live_scope.mode = "live".into();
        live_scope.targets = vec!["down.example.invalid".into()];
        live_scope.transport = TransportConfig::Direct;
        live_scope.window = Some(Window {
            start_unix: now.saturating_sub(10),
            end_unix: now + 600,
        });
        live_scope.connect_allowlist = vec!["http://down.example.invalid:443".into()];
        let url = crate::http::parse_http_url("http://down.example.invalid:443/").unwrap();
        let req = crate::http::build_request(&url);
        let Err(dial_err) = http_get_with(
            &live_scope,
            &url,
            &req,
            Arc::new(|_h, p| Ok(vec![SocketAddr::new("93.184.216.34".parse().unwrap(), p)])),
            &|_addr, _rem| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "refused",
                ))
            },
        ) else {
            panic!("expected dial error");
        };
        let msg = dial_err.to_string();
        assert!(msg.contains("peer_addr=redacted"), "msg: {msg}");
        assert!(
            !msg.contains("93.184.216.34"),
            "live dial failure leaked resolved IP: {msg}"
        );

        // 2. Total response budget is enforced even when slow chunks arrive before single-read SO_RCVTIMEO.
        let dribble_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dribble_port = dribble_listener.local_addr().unwrap().port();
        thread::spawn(move || {
            if let Ok((mut conn, _)) = dribble_listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = conn.read(&mut buf);
                let _ = conn.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n",
                );
                let _ = conn.flush();
                for byte in b"slow" {
                    thread::sleep(Duration::from_millis(80));
                    let _ = conn.write_all(&[*byte]);
                    let _ = conn.flush();
                }
            }
        });
        let origin = format!("http://127.0.0.1:{dribble_port}");
        let mut scope = direct_scope(dribble_port);
        scope.response_timeout_ms.insert(origin.clone(), 180);
        let err = connect_bounded(&scope, &format!("{origin}/dribble"), false).unwrap_err();
        assert!(
            matches!(err, ConnectError::ResponseTimeout(1)),
            "expected ResponseTimeout(1) when total dribble time > 180ms, got {err:?}"
        );
    }

    #[test]
    fn s19_pinned_transport_skips_os_resolver_and_pins_ssh_tunnel_ip() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // 1. Direct pinned dial never invokes OS ToSocketAddrs resolver and dials exact pinned IP.
        let port =
            one_shot_server("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        let scope = direct_scope(port);
        let url = crate::url::parse_http_url_for_origin_policy(&format!(
            "http://api.s19.invalid:{port}/s19/host"
        ))
        .unwrap();
        let req = crate::http::build_request(&url);
        let resolver_calls = Arc::new(AtomicUsize::new(0));
        let resolver_bg = Arc::clone(&resolver_calls);
        let pinned = PinnedTarget {
            ip: Ipv4Addr::LOCALHOST,
            logical_hostname: "api.s19.invalid".into(),
        };
        let wire = http_get_with_pinned(
            &scope,
            &url,
            &req,
            TransportDial {
                pinned: Some(&pinned),
                resolver: Arc::new(move |_, _| {
                    resolver_bg.fetch_add(1, Ordering::SeqCst);
                    Err(std::io::Error::other("OS resolver must not be called"))
                }),
                dialer: &default_dial,
            },
        )
        .unwrap();
        assert_eq!(resolver_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            wire.peer_addr.as_deref(),
            Some(format!("peer_addr=127.0.0.1:{port}").as_str())
        );

        // 2. SSH lab prepare_tunnel passes resolved IPv4 to `ssh -W <ip>:<port>`, never hostname.
        let ssh_lab = Scope::default_lab();
        let ssh_url = crate::url::parse_http_url_for_origin_policy(
            "http://inventory-api.lab.internal:8080/api/v1/services",
        )
        .unwrap();
        let budget = HopBudget::new(&ssh_lab, &ssh_url);
        let cmd = prepare_tunnel(&ssh_lab, "10.219.0.2", 8080, budget, Instant::now).unwrap();
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(
            args.windows(2)
                .any(|w| w[0] == "-W" && w[1] == "10.219.0.2:8080"),
            "expected ssh -W 10.219.0.2:8080, got {args:?}"
        );
        assert!(
            !args
                .iter()
                .any(|a| a.contains("inventory-api.lab.internal")),
            "ssh tunnel must not pass hostname to remote resolver: {args:?}"
        );
    }
}
