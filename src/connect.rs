//! Bounded HTTP/1.1 GET primitive (`connect_bounded`) over the scoped transport.
//!
//! One read-only fetch from the scoped network position: through an SSH
//! direct-tcpip channel (`ssh -W host:port`) for foothold transports, or over a
//! raw host-side TCP stream for the `Direct` egress transport (outside position,
//! no tunnel; ADR-010). Plain http:// only: TLS is postponed to a future slice
//! that explicitly approves a TLS crate (ADR-006). Zero new dependencies; the
//! request is rebuilt only from a validated URL, so no request-line/header
//! injection is possible.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::Stdio;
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
    #[error(
        "scheme not allowed: only http:// is supported in this slice (https:// refused deterministically; TLS postponed, ADR-006): {0}"
    )]
    SchemeNotAllowed(String),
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

/// One parsed and validated http:// URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpUrl {
    /// Canonical origin http://host:port (host lowercased, default port filled).
    pub origin: String,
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

/// Parse and validate a URL into its canonical http:// form.
///
/// Rejects control characters and spaces anywhere (request/header injection
/// guard), userinfo, IPv6 literals, and non-http schemes; https:// is refused
/// deterministically (TLS is a later slice).
///
/// # Errors
/// Returns `ConnectError::InvalidUrl` or `SchemeNotAllowed`.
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
    if lower.starts_with("https://") {
        return Err(ConnectError::SchemeNotAllowed(trimmed.to_string()));
    }
    if !lower.starts_with("http://") {
        return Err(ConnectError::InvalidUrl(format!(
            "only http:// urls are accepted in this slice: {trimmed}"
        )));
    }
    let after_scheme = &trimmed["http://".len()..];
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
    let (host_raw, port) = match authority.rsplit_once(':') {
        Some((h, p)) => {
            let port: u16 = p
                .parse()
                .map_err(|_| ConnectError::InvalidUrl(format!("invalid port: {p}")))?;
            (h, port)
        }
        None => (authority, 80),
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
    let origin = format!("http://{host}:{port}");
    let path = if path.is_empty() {
        "/".to_string()
    } else {
        path
    };
    Ok(HttpUrl {
        origin,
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
    let authority = url.origin.strip_prefix("http://").unwrap_or(&url.origin);
    format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: genesis-connect-bounded/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        url.path, authority
    )
}

/// Run one HTTP/1.1 GET over the scope transport's stream to the origin.
///
/// Foothold transports (`SshLab`/`Ssh`) go through `ssh -W` (direct-tcpip);
/// the `Direct` egress transport opens a raw TCP stream from the operator host
/// (ADR-010). All slice6 gates (scheme, origin allowlist, redirects, caps)
/// are transport-independent and already applied by the caller.
fn http_get(scope: &Scope, url: &HttpUrl, request: &str) -> Result<Vec<u8>, ConnectError> {
    if matches!(scope.transport, TransportConfig::Direct) {
        return direct_tcp_get(scope, url, request);
    }
    let mut cmd = direct_tcpip_command(&scope.transport, &url.host, url.port)
        .map_err(|e| ConnectError::TransportUnsupported(e.to_string()))?;
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| ConnectError::Io(std::io::Error::other("ssh stdin pipe missing")))?;
    stdin.write_all(request.as_bytes())?;
    // Keep stdin open: with Connection: close the server closes the stream after
    // the response, which ends ssh and the read below.
    let stdout_handle = spawn_pipe_reader(child.stdout.take());
    let stderr_handle = spawn_pipe_reader(child.stderr.take());

    let deadline = Instant::now() + Duration::from_secs(scope.max_timeout_secs);
    loop {
        if child.try_wait()?.is_some() {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(ConnectError::Timeout(scope.max_timeout_secs));
        }
        thread::sleep(Duration::from_millis(25));
    }
    drop(stdin);
    let raw = stdout_handle.join().unwrap_or_default();
    let err = stderr_handle.join().unwrap_or_default();
    if raw.is_empty() {
        return Err(ConnectError::BadResponse(
            url.raw.clone(),
            String::from_utf8_lossy(&err).trim().to_string(),
        ));
    }
    Ok(raw)
}

/// One HTTP/1.1 GET over a raw host-side TCP stream (`TransportConfig::Direct`).
///
/// Resolves the (already validated) host, connects with a hard timeout, writes
/// the rebuilt request, and reads until the server closes (we always send
/// `Connection: close`). The raw response is capped at ~2x `max_output_bytes`
/// plus headroom so a hostile origin cannot flood memory; `parse_response`
/// applies the real output cap afterwards. No new dependencies (ADR-010).
fn direct_tcp_get(scope: &Scope, url: &HttpUrl, request: &str) -> Result<Vec<u8>, ConnectError> {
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
    let mut stream = stream.ok_or_else(|| {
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
    stream.write_all(request.as_bytes())?;
    stream.flush()?;
    // With `Connection: close` the server ends the stream after the response.
    let cap = scope.max_output_bytes.saturating_mul(2).max(8192) + 1024;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        if Instant::now() >= deadline {
            return Err(ConnectError::Timeout(scope.max_timeout_secs));
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if raw.len() >= cap {
                    break;
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Err(ConnectError::Timeout(scope.max_timeout_secs));
            }
            Err(e) => return Err(ConnectError::Io(e)),
        }
    }
    if raw.is_empty() {
        return Err(ConnectError::BadResponse(
            url.raw.clone(),
            "empty response (connection closed before any bytes)".into(),
        ));
    }
    Ok(raw)
}

fn spawn_pipe_reader<R: Read + Send + 'static>(pipe: Option<R>) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut reader) = pipe {
            let _ = reader.read_to_end(&mut buf);
        }
        buf
    })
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
    fn parse_rejects_https_userinfo_spaces_and_control_chars() {
        assert!(matches!(
            parse_http_url("https://example.internal"),
            Err(ConnectError::SchemeNotAllowed(_))
        ));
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
        assert!(matches!(
            connect_bounded(&scope, "https://h.internal/x", true),
            Err(ConnectError::SchemeNotAllowed(_))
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
    fn direct_transport_refuses_non_allowlisted_origin_and_https() {
        let scope = direct_scope(9);
        assert!(matches!(
            connect_bounded(&scope, "http://127.0.0.1:8/", false),
            Err(ConnectError::OriginNotAllowlisted(_))
        ));
        assert!(matches!(
            connect_bounded(&scope, &format!("https://127.0.0.1:{}/", 9), false),
            Err(ConnectError::SchemeNotAllowed(_))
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
