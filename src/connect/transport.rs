//! Wire I/O and TLS transport for `connect_bounded`.
//!
//! Owns only the raw stream layer: `ssh -W` direct-tcpip pipes (`PipeStream`),
//! host-side `Direct` TCP connect, rustls TLS configuration and handshake
//! (ADR-013), bounded HTTP/1.1 wire exchange with shared deadline and ssh
//! child reaping, and ssh stderr diagnostics.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use rustls::pki_types::{CertificateDer, pem::PemObject};

use crate::exec::direct_tcpip_command;
use crate::http::{EofKind, HttpError, HttpUrl};
use crate::scope::{Scope, ScopeMode, TransportConfig};

use super::ConnectError;
use super::guard::validate_resolved_addrs;

/// Wire response returned by transport along with optional `peer_addr` detail.
pub(super) struct HttpWireResponse {
    pub(super) raw: Vec<u8>,
    pub(super) eof: EofKind,
    pub(super) peer_addr: Option<String>,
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
pub(super) fn http_get(
    scope: &Scope,
    url: &HttpUrl,
    request: &str,
) -> Result<HttpWireResponse, ConnectError> {
    http_get_with(scope, url, request, &default_resolve, &default_dial)
}

fn default_resolve(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    (host, port).to_socket_addrs().map(Iterator::collect)
}

fn default_dial(addr: SocketAddr, remaining: Duration) -> std::io::Result<TcpStream> {
    TcpStream::connect_timeout(&addr, remaining)
}

fn timeout_secs_ceil(duration: Duration) -> u64 {
    let ms = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
    ms.div_ceil(1000)
}

pub(super) fn http_get_with(
    scope: &Scope,
    url: &HttpUrl,
    request: &str,
    resolver: &dyn Fn(&str, u16) -> std::io::Result<Vec<SocketAddr>>,
    dialer: &dyn Fn(SocketAddr, Duration) -> std::io::Result<TcpStream>,
) -> Result<HttpWireResponse, ConnectError> {
    let mode = scope
        .mode_enum()
        .map_err(|e| ConnectError::ScopeInvalid(e.to_string()))?;
    let connect_timeout = scope.connect_timeout();
    let response_timeout = scope.response_timeout(&url.origin);
    let connect_deadline = Instant::now() + connect_timeout;

    if matches!(scope.transport, TransportConfig::Direct) {
        let addrs = resolver(&url.host, url.port)
            .map_err(|e| ConnectError::DirectConnect(format!("{}:{}: {e}", url.host, url.port)))?;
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
                deadline: connect_deadline,
                timeout: connect_timeout,
            },
            dialer,
        )?;
        let peer_addr = if mode == ScopeMode::Live {
            "peer_addr=redacted class=global guard=pass".to_string()
        } else {
            format!("peer_addr={pinned_addr}")
        };
        // Keep a cloned handle so the caller can shut the socket down on
        // deadline and promptly end the worker's pending I/O (`CodeRabbit` F5).
        let guard = stream.try_clone().map_err(ConnectError::Io)?;
        let (raw, eof) = exchange(
            scope,
            url,
            request,
            ExchangeInput {
                io: Box::new(stream),
                child: None,
                sock_guard: Some(guard),
                connect_deadline,
                connect_timeout,
                response_timeout,
            },
        )?;
        return Ok(HttpWireResponse {
            raw,
            eof,
            peer_addr: Some(peer_addr),
        });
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
    let (raw, eof) = exchange(
        scope,
        url,
        request,
        ExchangeInput {
            io: Box::new(pipe),
            child: Some((child, stderr)),
            sock_guard: None,
            connect_deadline,
            connect_timeout,
            response_timeout,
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
    connect_timeout: Duration,
    response_timeout: Duration,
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
    /// so a hostile origin cannot flood memory; `parse_response` applies the
    /// real output cap and the framing check afterwards.
    ///
    /// Returns the raw bytes and how the stream ended (`EofKind`). A `Clean`
    /// EOF proves completeness; `Unclean` (`UnexpectedEof` after handshake)
    /// indicates the peer vanished mid-stream below the cap; `CapStop`
    /// indicates our own bounded wire cap (`raw.len() >= self.cap`) stopped
    /// reading (ADR-016).
    fn run(self) -> Result<(Vec<u8>, EofKind), ConnectError> {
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
        if let Err(e) = stream
            .write_all(self.request.as_bytes())
            .and_then(|()| stream.flush())
        {
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) {
                return Err(ConnectError::ConnectTimeout(timeout_secs_ceil(
                    self.connect_timeout,
                )));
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
        if self.response_timeout.is_zero() {
            return Err(ConnectError::ResponseTimeout(0));
        }
        stream.set_response_read_timeout(self.response_timeout);
        let _ = self.flushed_at.set(Instant::now());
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
                        self.response_timeout,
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
    /// Deadline for TCP connect + TLS handshake + request flush.
    connect_deadline: Instant,
    connect_timeout: Duration,
    response_timeout: Duration,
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
    request: &str,
    input: ExchangeInput,
) -> Result<(Vec<u8>, EofKind), ConnectError> {
    let connect_deadline = input.connect_deadline;
    let connect_timeout = input.connect_timeout;
    let response_timeout = input.response_timeout;
    let cap = scope.max_output_bytes.saturating_mul(2).max(8192) + 1024;
    let mut child = input.child;
    let mut sock_guard = input.sock_guard;
    let stderr_buf = spawn_stderr_reader(&mut child);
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
    let request_flushed = Arc::new(AtomicBool::new(false));
    let flushed_at = Arc::new(OnceLock::new());
    let job = ExchangeJob {
        io: input.io,
        tls,
        host: url.host.clone(),
        raw_url: url.raw.clone(),
        request: request.to_string(),
        cap,
        connect_timeout,
        response_timeout,
        request_flushed: Arc::clone(&request_flushed),
        flushed_at: Arc::clone(&flushed_at),
    };
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(job.run());
    });
    let result = loop {
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(res) => {
                if res.is_ok()
                    && let Some(&flushed) = flushed_at.get()
                    && Instant::now() >= flushed + response_timeout
                {
                    break Err(ConnectError::ResponseTimeout(timeout_secs_ceil(
                        response_timeout,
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
                && Instant::now() >= flushed + response_timeout
            {
                reap_child(&mut child);
                if let Some(g) = sock_guard.take() {
                    let _ = g.shutdown(std::net::Shutdown::Both);
                }
                return Err(with_stderr_diag(
                    ConnectError::ResponseTimeout(timeout_secs_ceil(response_timeout)),
                    stderr_buf.as_ref(),
                ));
            }
        } else if Instant::now() >= connect_deadline {
            reap_child(&mut child);
            if let Some(g) = sock_guard.take() {
                let _ = g.shutdown(std::net::Shutdown::Both);
            }
            return Err(with_stderr_diag(
                ConnectError::ConnectTimeout(timeout_secs_ceil(connect_timeout)),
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
            &|_h, p| Ok(vec![SocketAddr::new("93.184.216.34".parse().unwrap(), p)]),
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
            &|_h, p| Ok(vec![SocketAddr::new("93.184.216.34".parse().unwrap(), p)]),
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
                &|_h, p| Ok(vec![SocketAddr::new("93.184.216.34".parse().unwrap(), p)]),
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
            &|_h, p| Ok(vec![SocketAddr::new("93.184.216.34".parse().unwrap(), p)]),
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
}
