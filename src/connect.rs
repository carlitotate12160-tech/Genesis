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

use crate::exec::{direct_tcpip_command, truncate_utf8};
use crate::scope::{Scope, TransportConfig};

/// Maximum redirect hops, even between allowlisted origins (no infinite loops).
pub const MAX_REDIRECTS: usize = 3;

/// Errors for the bounded connect primitive.
#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("connect timed out after {0}s and was killed")]
    Timeout(u64),
    #[error("url rejected: {0}")]
    InvalidUrl(String),
    #[error("tls error for {0}: {1}")]
    Tls(String, String),
    #[error("origin not in scope connect_allowlist: {0}")]
    OriginNotAllowlisted(String),
    #[error("authorization window refused connect (ADR-009/011): {0}")]
    WindowRefused(String),
    #[error("transport does not support direct-tcpip streams: {0}")]
    TransportUnsupported(String),
    #[error("direct tcp connect failed: {0}")]
    DirectConnect(String),
    #[error("malformed HTTP response from {0}: {1}")]
    BadResponse(String, String),
}

/// One parsed and validated http(s):// URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpUrl {
    /// Canonical origin scheme://host:port (host lowercased, default port filled).
    pub origin: String,
    /// `host:port` without the scheme (authority / Host-header form).
    pub authority: String,
    /// `http` or `https`.
    pub scheme: String,
    pub host: String,
    pub port: u16,
    /// Request target; always starts with '/'.
    pub path: String,
    pub raw: String,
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

/// Connect runner abstraction: the real impl goes over the scope transport, fakes in tests.
pub trait ConnectRunner {
    /// Perform one bounded GET of `url`.
    ///
    /// # Errors
    /// Returns `ConnectError` on invalid URL, refused origin, transport, or timeout.
    fn connect(&self, url: &str, dry_run: bool) -> Result<ConnectOutcome, ConnectError>;
}

/// Real connect runner bound to a scope.
pub struct ScopeConnector<'a> {
    pub scope: &'a Scope,
}

impl ConnectRunner for ScopeConnector<'_> {
    fn connect(&self, url: &str, dry_run: bool) -> Result<ConnectOutcome, ConnectError> {
        connect_bounded(self.scope, url, dry_run)
    }
}

/// Parse and validate a URL into its canonical scheme://host:port form.
///
/// Accepts `http://` and `https://` (ADR-013; https gets default port 443 and
/// is TLS-wrapped later). Rejects control characters and spaces anywhere
/// (request/header injection guard), userinfo, IPv6 literals, and any other
/// scheme.
///
/// # Errors
/// Returns `ConnectError::InvalidUrl`.
pub fn parse_http_url(raw: &str) -> Result<HttpUrl, ConnectError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConnectError::InvalidUrl("empty url".into()));
    }
    if trimmed.chars().any(|c| c.is_control() || c == ' ') {
        return Err(ConnectError::InvalidUrl(
            "control characters and spaces are not allowed in the url".into(),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    let scheme = if lower.starts_with("https://") {
        "https"
    } else if lower.starts_with("http://") {
        "http"
    } else {
        return Err(ConnectError::InvalidUrl(format!(
            "only http:// and https:// urls are accepted: {trimmed}"
        )));
    };
    let after_scheme = &trimmed[scheme.len() + 3..];
    let (authority, path) = match after_scheme.find('/') {
        Some(i) => (&after_scheme[..i], after_scheme[i..].to_string()),
        None => (after_scheme, "/".to_string()),
    };
    if authority.is_empty() {
        return Err(ConnectError::InvalidUrl("empty host".into()));
    }
    if authority.contains('@') {
        return Err(ConnectError::InvalidUrl(
            "userinfo (user@host) is rejected".into(),
        ));
    }
    if authority.contains('[') || authority.contains(']') {
        return Err(ConnectError::InvalidUrl(
            "IPv6 literals are not supported in this slice".into(),
        ));
    }
    let default_port = if scheme == "https" { 443 } else { 80 };
    let (host_raw, port) = match authority.rsplit_once(':') {
        Some((h, p)) => {
            let port: u16 = p
                .parse()
                .map_err(|_| ConnectError::InvalidUrl(format!("invalid port: {p}")))?;
            (h, port)
        }
        None => (authority, default_port),
    };
    if host_raw.is_empty()
        || !host_raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    {
        return Err(ConnectError::InvalidUrl(format!(
            "invalid host: {host_raw}"
        )));
    }
    let host = host_raw.to_ascii_lowercase();
    let origin = format!("{scheme}://{host}:{port}");
    let path = if path.is_empty() {
        "/".to_string()
    } else {
        path
    };
    Ok(HttpUrl {
        origin,
        authority: format!("{host}:{port}"),
        scheme: scheme.to_string(),
        host,
        port,
        path,
        raw: trimmed.to_string(),
    })
}

/// Perform one bounded GET of `raw_url` from the scoped target's network position.
///
/// The origin must be in `scope.connect_allowlist`; redirects are followed at
/// most `MAX_REDIRECTS` hops and every redirect origin must itself be allowlisted.
/// `dry_run` returns the request that would be sent without spawning anything.
///
/// # Errors
/// Returns `ConnectError` on invalid URL, refused origin/scheme, unsupported
/// transport, timeout, or malformed response.
pub fn connect_bounded(
    scope: &Scope,
    raw_url: &str,
    dry_run: bool,
) -> Result<ConnectOutcome, ConnectError> {
    // Defense in depth (ADR-011): the reasoner gates every step, but the
    // window invariant must not depend on any single caller. In live mode a
    // valid, unexpired authorization window is required even for read-only
    // connects.
    scope
        .check_window(crate::scope::now_unix())
        .map_err(|e| ConnectError::WindowRefused(e.to_string()))?;
    let first = parse_http_url(raw_url)?;
    check_origin(scope, &first.origin)?;
    if dry_run {
        return Ok(ConnectOutcome {
            url: first.raw.clone(),
            final_url: first.raw.clone(),
            origin: first.origin.clone(),
            hops: Vec::new(),
            status: 0,
            status_line: "dry-run: request not sent".to_string(),
            headers: String::new(),
            body: build_request(&first),
            truncated: false,
            dry_run: true,
        });
    }
    let mut current = first.clone();
    let mut hops: Vec<String> = Vec::new();
    let (status, status_line, headers, body, truncated) = loop {
        let request = build_request(&current);
        let raw = http_get(scope, &current, &request)?;
        let parsed = parse_response(&current, &raw, scope.max_output_bytes)?;
        if !is_redirect(parsed.0) {
            break parsed;
        }
        if hops.len() >= MAX_REDIRECTS {
            return Err(ConnectError::InvalidUrl(format!(
                "redirect limit exceeded ({MAX_REDIRECTS}) at {}",
                current.raw
            )));
        }
        let Some(location) = header_value(&parsed.2, "location") else {
            break parsed;
        };
        let next_raw = resolve_location(&current, &location)?;
        let next = parse_http_url(&next_raw)?;
        check_origin(scope, &next.origin)?;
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

fn check_origin(scope: &Scope, origin: &str) -> Result<(), ConnectError> {
    scope
        .check_connect_origin(origin)
        .map_err(|_| ConnectError::OriginNotAllowlisted(origin.to_string()))
}

/// Rebuild the HTTP/1.1 request from the validated URL parts only.
/// Always sends Connection: close so the stream cannot hang on keep-alive.
fn build_request(url: &HttpUrl) -> String {
    format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: genesis-connect-bounded/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        url.path, url.authority
    )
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
fn http_get(scope: &Scope, url: &HttpUrl, request: &str) -> Result<Vec<u8>, ConnectError> {
    if matches!(scope.transport, TransportConfig::Direct) {
        let stream = tcp_connect(scope, url)?;
        return exchange(scope, url, request, Box::new(stream), None);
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
    exchange(scope, url, request, Box::new(pipe), Some((child, stderr)))
}

/// Resolve and connect the raw host-side TCP stream (`TransportConfig::Direct`).
///
/// Uses the already validated host, a hard connect timeout derived from
/// `Scope::max_timeout_secs`, and socket read/write timeouts so a black-holed
/// origin cannot stall a run (ADR-010).
fn tcp_connect(scope: &Scope, url: &HttpUrl) -> Result<TcpStream, ConnectError> {
    let timeout = Duration::from_secs(scope.max_timeout_secs);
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
    let deadline = Instant::now() + timeout;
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
    /// real output cap afterwards.
    fn run(self) -> Result<Vec<u8>, ConnectError> {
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
        let mut chunk = [0u8; 8192];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    handshaken = true;
                    raw.extend_from_slice(&chunk[..n]);
                    if raw.len() >= self.cap {
                        break;
                    }
                }
                // After a completed handshake, some servers close the TCP stream
                // without a TLS close_notify; treat that as a clean EOF (the
                // response is capped and Content-Length-checked downstream).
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
            return Err(ConnectError::BadResponse(
                self.raw_url,
                "empty response (connection closed before any bytes)".into(),
            ));
        }
        Ok(raw)
    }
}

/// One bounded HTTP/1.1 GET over an open stream, plain or TLS (ADR-013).
///
/// The blocking exchange runs on a worker thread; the caller thread enforces
/// the deadline and kills the ssh child on timeout (pipe EOF then unblocks the
/// worker). Direct streams carry socket read/write timeouts instead.
fn exchange(
    scope: &Scope,
    url: &HttpUrl,
    request: &str,
    io: Box<dyn IoStream>,
    child: Option<(Child, Option<ChildStderr>)>,
) -> Result<Vec<u8>, ConnectError> {
    let timeout = Duration::from_secs(scope.max_timeout_secs);
    let deadline = Instant::now() + timeout;
    let cap = scope.max_output_bytes.saturating_mul(2).max(8192) + 1024;
    let tls = if url.scheme == "https" {
        Some(tls_config(scope, &url.host)?)
    } else {
        None
    };
    let job = ExchangeJob {
        io,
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
    let mut child = child;
    loop {
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(res) => return res,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err(ConnectError::Io(std::io::Error::other(
                    "exchange worker exited without a result",
                )));
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
        }
        if Instant::now() >= deadline {
            if let Some((mut c, _)) = child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
            return Err(ConnectError::Timeout(scope.max_timeout_secs));
        }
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
            let cert = cert
                .map_err(|e| ConnectError::InvalidUrl(format!("invalid CA cert in {path}: {e}")))?;
            roots.add(cert).map_err(|e| {
                ConnectError::InvalidUrl(format!("unusable CA cert in {path}: {e}"))
            })?;
        }
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ConnectError::Tls(host.to_string(), format!("tls provider init failed: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| ConnectError::InvalidUrl(format!("invalid tls server name '{host}': {e}")))?;
    Ok((Arc::new(config), name))
}

/// Split one raw HTTP/1.1 response into status, headers, and a capped body.
fn parse_response(
    url: &HttpUrl,
    raw: &[u8],
    max_bytes: usize,
) -> Result<(u16, String, String, String, bool), ConnectError> {
    let text = String::from_utf8_lossy(raw);
    let Some(pos) = text.find("\r\n\r\n") else {
        return Err(ConnectError::BadResponse(
            url.raw.clone(),
            "no header/body separator".into(),
        ));
    };
    let head = &text[..pos];
    let body_full = &text[pos + 4..];
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or_default().to_string();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            ConnectError::BadResponse(url.raw.clone(), format!("bad status line: {status_line}"))
        })?;
    let headers_raw = lines.collect::<Vec<_>>().join("\r\n");
    let (headers, h_trunc) = truncate_utf8(headers_raw.as_bytes(), max_bytes);
    let (body, b_trunc) = truncate_utf8(body_full.as_bytes(), max_bytes);
    Ok((status, status_line, headers, body, h_trunc || b_trunc))
}

fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn header_value(headers: &str, name: &str) -> Option<String> {
    let needle = format!("{}:", name.to_ascii_lowercase());
    headers.lines().find_map(|l| {
        l.to_ascii_lowercase()
            .strip_prefix(&needle)
            .map(|v| v.trim().to_string())
    })
}

/// Resolve a redirect Location against the current URL (absolute or path-relative).
fn resolve_location(current: &HttpUrl, location: &str) -> Result<String, ConnectError> {
    let loc = location.trim();
    if loc.is_empty() {
        return Err(ConnectError::InvalidUrl("empty redirect location".into()));
    }
    if loc.starts_with("http://") || loc.starts_with("https://") {
        return Ok(loc.to_string());
    }
    if let Some(path) = loc.strip_prefix('/') {
        return Ok(format!("{}/{path}", current.origin));
    }
    let base = match current.path.rfind('/') {
        Some(i) => &current.path[..=i],
        None => "/",
    };
    Ok(format!("{}{}{}", current.origin, base, loc))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scope::TransportConfig;

    #[test]
    fn parse_http_url_canonicalizes_origin() {
        let u = parse_http_url("HTTP://Inventory-API.Lab.Internal:8080/api/v1/services").unwrap();
        assert_eq!(u.origin, "http://inventory-api.lab.internal:8080");
        assert_eq!(u.host, "inventory-api.lab.internal");
        assert_eq!(u.port, 8080);
        assert_eq!(u.path, "/api/v1/services");
        let d = parse_http_url("http://example.internal/path").unwrap();
        assert_eq!(d.origin, "http://example.internal:80");
        assert_eq!(d.port, 80);
        assert_eq!(d.path, "/path");
        let bare = parse_http_url("http://example.internal").unwrap();
        assert_eq!(bare.path, "/");
    }

    #[test]
    fn parse_http_url_https_canonicalizes_origin() {
        // ADR-013: https is accepted, default port 443, origin keeps the scheme.
        let u = parse_http_url("HTTPS://Example.Internal").unwrap();
        assert_eq!(u.scheme, "https");
        assert_eq!(u.origin, "https://example.internal:443");
        assert_eq!(u.authority, "example.internal:443");
        assert_eq!(u.port, 443);
        let u = parse_http_url("https://example.internal:8443/x").unwrap();
        assert_eq!(u.origin, "https://example.internal:8443");
        assert_eq!(u.port, 8443);
        // http keeps default port 80.
        let d = parse_http_url("http://example.internal").unwrap();
        assert_eq!(d.origin, "http://example.internal:80");
    }

    #[test]
    fn parse_rejects_userinfo_spaces_and_control_chars() {
        assert!(matches!(
            parse_http_url("http://user@host/"),
            Err(ConnectError::InvalidUrl(_))
        ));
        assert!(matches!(
            parse_http_url("http://host/a b"),
            Err(ConnectError::InvalidUrl(_))
        ));
        assert!(matches!(
            parse_http_url("http://host/a\r\nX-Injected: y"),
            Err(ConnectError::InvalidUrl(_))
        ));
        assert!(matches!(
            parse_http_url("ftp://host/"),
            Err(ConnectError::InvalidUrl(_))
        ));
        assert!(matches!(
            parse_http_url("http://[::1]/"),
            Err(ConnectError::InvalidUrl(_))
        ));
    }

    #[test]
    fn request_is_rebuilt_with_connection_close() {
        let u = parse_http_url("http://h.internal:8080/x").unwrap();
        let req = build_request(&u);
        assert!(req.starts_with("GET /x HTTP/1.1\r\n"));
        assert!(req.contains("Host: h.internal:8080\r\n"));
        assert!(req.contains("Connection: close\r\n"));
        assert!(req.ends_with("\r\n\r\n"));
    }

    #[test]
    fn redirect_and_header_helpers() {
        assert!(is_redirect(302));
        assert!(!is_redirect(200));
        let u = parse_http_url("http://h.internal:80/a/b").unwrap();
        assert_eq!(
            resolve_location(&u, "/c").unwrap(),
            "http://h.internal:80/c"
        );
        assert_eq!(
            resolve_location(&u, "http://other.internal:8080/d").unwrap(),
            "http://other.internal:8080/d"
        );
        assert_eq!(
            resolve_location(&u, "c").unwrap(),
            "http://h.internal:80/a/c"
        );
        assert_eq!(
            header_value(
                "Content-Type: application/json\r\nLocation: /x\r\n",
                "location"
            )
            .unwrap(),
            "/x"
        );
    }

    #[test]
    fn parse_response_splits_head_and_body_and_truncates() {
        let u = parse_http_url("http://h.internal/x").unwrap();
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
        let (status, status_line, headers, body, trunc) = parse_response(&u, raw, 4096).unwrap();
        assert_eq!(status, 200);
        assert_eq!(status_line, "HTTP/1.1 200 OK");
        assert!(headers.contains("Content-Length: 2"));
        assert_eq!(body, "hi");
        assert!(!trunc);
        assert!(parse_response(&u, b"garbage", 4096).is_err());
        let long = vec![b'a'; 9000];
        let mut raw2 = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        raw2.extend_from_slice(&long);
        let (_, _, _, body, trunc) = parse_response(&u, &raw2, 4096).unwrap();
        assert!(trunc);
        assert!(body.len() <= 4200);
    }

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
            "HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nedge-web01 ok",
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
}
