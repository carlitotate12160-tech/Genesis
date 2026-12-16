//! Wire I/O and TLS transport for `connect_bounded`.
//!
//! Owns only the raw stream layer: `ssh -W` direct-tcpip pipes (`PipeStream`),
//! host-side `Direct` TCP connect, rustls TLS configuration and handshake
//! (ADR-013), bounded HTTP/1.1 wire exchange with shared deadline and ssh
//! child reaping, and ssh stderr diagnostics.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::exec::direct_tcpip_command;
use crate::http::{EofKind, HttpError, HttpUrl};
use crate::scope::{Scope, TransportConfig};

use super::ConnectError;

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
/// Returns the raw response bytes plus how the stream ended (`EofKind`):
/// `Clean` (TCP FIN or TLS `close_notify`), `Unclean` (`UnexpectedEof` after
/// handshake), or `CapStop` (our own wire cap stopped reading).
pub(super) fn http_get(
    scope: &Scope,
    url: &HttpUrl,
    request: &str,
) -> Result<(Vec<u8>, EofKind), ConnectError> {
    // One shared deadline covers connect AND exchange (`CodeRabbit` F3): the
    // TCP connect time counts against the same `max_timeout_secs` budget.
    let deadline = Instant::now() + Duration::from_secs(scope.max_timeout_secs);
    if matches!(scope.transport, TransportConfig::Direct) {
        let stream = tcp_connect(url, deadline, scope.max_timeout_secs)?;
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
fn tcp_connect(
    url: &HttpUrl,
    deadline: Instant,
    timeout_secs: u64,
) -> Result<TcpStream, ConnectError> {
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
    let mut timed_out = false;
    let mut stream = None;
    for addr in &addrs {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            timed_out = true;
            break;
        }
        match TcpStream::connect_timeout(addr, remaining) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => {
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) {
                    timed_out = true;
                }
                last_err = format!("{addr}: {e}");
            }
        }
    }
    let Some(stream) = stream else {
        if timed_out || Instant::now() >= deadline {
            return Err(ConnectError::ConnectTimeout(timeout_secs));
        }
        return Err(ConnectError::DirectConnect(format!(
            "{}:{} connect failed: {last_err}",
            url.host, url.port
        )));
    };
    let io_timeout = deadline.saturating_duration_since(Instant::now());
    if io_timeout.is_zero() {
        return Err(ConnectError::ConnectTimeout(timeout_secs));
    }
    stream.set_read_timeout(Some(io_timeout))?;
    stream.set_write_timeout(Some(io_timeout))?;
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
    request_flushed: Arc<AtomicBool>,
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
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) {
                return Err(ConnectError::ConnectTimeout(self.timeout.as_secs()));
            }
            return Err(if use_tls {
                ConnectError::Tls(host, e.to_string())
            } else {
                ConnectError::Io(e)
            });
        }
        // Request write+flush completed (for rustls StreamOwned this also implies
        // the TLS handshake finished). Any timeout in the read loop is a
        // ResponseTimeout waiting for HTTP bytes, never ConnectTimeout (C3).
        // Note: over `ssh -W` (`PipeStream`), plain `http://` writes into the
        // local child stdin pipe without an external channel-open signal, so
        // remote TCP connect stalls on that transport fall under
        // ResponseTimeout unless wrapped in TLS (`https://`).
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
                    return Err(ConnectError::ResponseTimeout(self.timeout.as_secs()));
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
/// Returns the raw bytes plus how the stream ended (`EofKind`).
fn exchange(
    scope: &Scope,
    url: &HttpUrl,
    request: &str,
    input: ExchangeInput,
) -> Result<(Vec<u8>, EofKind), ConnectError> {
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
    let request_flushed = Arc::new(AtomicBool::new(false));
    let job = ExchangeJob {
        io: input.io,
        tls,
        host: url.host.clone(),
        raw_url: url.raw.clone(),
        request: request.to_string(),
        cap,
        timeout,
        request_flushed: Arc::clone(&request_flushed),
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
            let err = if request_flushed.load(Ordering::Acquire) {
                ConnectError::ResponseTimeout(scope.max_timeout_secs)
            } else {
                ConnectError::ConnectTimeout(scope.max_timeout_secs)
            };
            return Err(with_stderr_diag(err, stderr_buf.as_ref()));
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
        scope.max_timeout_secs = 1;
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

        // 2. Expired dial deadline (max_timeout_secs = 0) -> ConnectTimeout(0).
        let mut dial_scope = direct_scope(9);
        dial_scope.max_timeout_secs = 0;
        let dial_err = connect_bounded(&dial_scope, "http://127.0.0.1:9/x", false).unwrap_err();
        assert!(
            matches!(dial_err, ConnectError::ConnectTimeout(0)),
            "expected ConnectTimeout(0) on expired dial deadline, got {dial_err:?}"
        );
    }
}
