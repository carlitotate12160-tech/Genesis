//! HTTP/1.1 wire protocol for `connect_bounded`: URL parsing/validation,
//! request building, and response parsing with framing-completeness checks.
//!
//! Pure protocol code: no I/O, no `Scope`, no transport. Everything in this
//! module parses bytes that may come from a hostile origin, so it is the prime
//! target of the pre-push adversarial pass (overflow, out-of-range slicing,
//! framing, header injection). The I/O and policy side lives in
//! `src/connect.rs`; this module only turns validated URLs into requests and
//! raw response bytes into structured parts.

use crate::exec::truncate_utf8;

/// Errors from parsing untrusted URLs or HTTP responses.
#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    #[error("url rejected: {0}")]
    InvalidUrl(String),
    #[error("malformed HTTP response from {0}: {1}")]
    BadResponse(String, String),
}

/// Maximum redirect hops, even between allowlisted origins (no infinite loops).
pub const MAX_REDIRECTS: usize = 3;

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

/// Parse and validate a URL into its canonical scheme://host:port form.
///
/// Accepts `http://` and `https://` (ADR-013; https gets default port 443 and
/// is TLS-wrapped later). Rejects control characters and spaces anywhere
/// (request/header injection guard), userinfo, IPv6 literals, and any other
/// scheme.
///
/// # Errors
/// Returns `HttpError::InvalidUrl`.
pub fn parse_http_url(raw: &str) -> Result<HttpUrl, HttpError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(HttpError::InvalidUrl("empty url".into()));
    }
    if trimmed.chars().any(|c| c.is_control() || c == ' ') {
        return Err(HttpError::InvalidUrl(
            "control characters and spaces are not allowed in the url".into(),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    let scheme = if lower.starts_with("https://") {
        "https"
    } else if lower.starts_with("http://") {
        "http"
    } else {
        return Err(HttpError::InvalidUrl(
            "only http:// and https:// urls are accepted".into(),
        ));
    };
    let after_scheme = &trimmed[scheme.len() + 3..];
    let (authority, path) = match after_scheme.find('/') {
        Some(i) => (&after_scheme[..i], after_scheme[i..].to_string()),
        None => (after_scheme, "/".to_string()),
    };
    if authority.is_empty() {
        return Err(HttpError::InvalidUrl("empty host".into()));
    }
    if authority.contains('@') {
        return Err(HttpError::InvalidUrl(
            "userinfo (user@host) is rejected".into(),
        ));
    }
    if authority.contains('[') || authority.contains(']') {
        return Err(HttpError::InvalidUrl(
            "IPv6 literals are not supported in this slice".into(),
        ));
    }
    let default_port = if scheme == "https" { 443 } else { 80 };
    let (host_raw, port) = match authority.rsplit_once(':') {
        Some((h, p)) => {
            let port: u16 = p
                .parse()
                .map_err(|_| HttpError::InvalidUrl("invalid port".into()))?;
            (h, port)
        }
        None => (authority, default_port),
    };
    if host_raw.is_empty()
        || !host_raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    {
        return Err(HttpError::InvalidUrl("invalid host".into()));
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

/// Rebuild the HTTP/1.1 request from the validated URL parts only.
/// Always sends Connection: close so the stream cannot hang on keep-alive.
#[must_use]
pub fn build_request(url: &HttpUrl) -> String {
    format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: genesis-connect-bounded/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        url.path, url.authority
    )
}

/// First occurrence of `needle` in `haystack`.
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Decode a `Transfer-Encoding: chunked` body; `None` if the stream ends
/// mid-chunk (truncated response).
fn decode_chunked(mut input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = find_subslice(input, b"\r\n")?;
        let size_str = std::str::from_utf8(&input[..line_end]).ok()?;
        let size_str = size_str.split(';').next()?.trim();
        let size = usize::from_str_radix(size_str, 16).ok()?;
        input = &input[line_end + 2..];
        if size == 0 {
            // Final chunk; optional trailers follow, tolerate a missing
            // terminator (Connection: close).
            return Some(out);
        }
        // checked_add: a hostile chunk size like FFFFFFFFFFFFFFFF must not
        // overflow `size + 2` and panic the process (slice index / add overflow).
        let end = size.checked_add(2)?;
        if input.len() < end || &input[size..end] != b"\r\n" {
            return None;
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
}

/// Split one raw HTTP/1.1 response into status, headers, and a capped body.
///
/// HTTP framing decides whether the body is complete (`CodeRabbit` F1): a
/// `Content-Length` that is not met before EOF is an error, a chunked body that
/// ends mid-chunk is an error, and a close-delimited body (no Content-Length,
/// no chunked) is only proven complete by a clean EOF — on an unclean EOF
/// (e.g. TLS without `close_notify`) the response is reported `truncated=true`,
/// never as a silently complete body.
///
/// # Errors
/// Returns `HttpError::BadResponse` on a missing header/body separator, an
/// unparsable status line, or incomplete body framing (unmet Content-Length,
/// mid-chunk EOF).
pub fn parse_response(
    url: &HttpUrl,
    raw: &[u8],
    max_bytes: usize,
    clean_eof: bool,
) -> Result<(u16, String, String, String, bool), HttpError> {
    let Some(pos) = find_subslice(raw, b"\r\n\r\n") else {
        return Err(HttpError::BadResponse(
            url.origin.clone(),
            "no header/body separator".into(),
        ));
    };
    let head = String::from_utf8_lossy(&raw[..pos]).to_string();
    let body_raw = &raw[pos + 4..];
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or_default().to_string();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            // F1: never copy attacker-controlled raw response text into the
            // error diagnostic (may contain unredacted query credentials or
            // fabricated tokens); emit a fixed diagnostic with sanitized origin.
            HttpError::BadResponse(url.origin.clone(), "invalid status line".to_string())
        })?;
    let headers_raw = lines.collect::<Vec<_>>().join("\r\n");

    // Framing: chunked > Content-Length > close-delimited (clean EOF only).
    let te = header_value(&head, "transfer-encoding")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let cl = header_value(&head, "content-length").and_then(|v| v.trim().parse::<usize>().ok());
    let mut framing_unverified = false;
    let chunked: Option<Vec<u8>> = if te.contains("chunked") {
        Some(decode_chunked(body_raw).ok_or_else(|| {
            HttpError::BadResponse(
                url.origin.clone(),
                "incomplete chunked body (stream ended mid-chunk)".into(),
            )
        })?)
    } else {
        None
    };
    let body_bytes: &[u8] = if let Some(b) = &chunked {
        b
    } else if let Some(cl) = cl {
        if body_raw.len() < cl {
            return Err(HttpError::BadResponse(
                url.origin.clone(),
                format!(
                    "incomplete body: {} of {cl} content-length bytes before EOF",
                    body_raw.len()
                ),
            ));
        }
        &body_raw[..cl]
    } else {
        if !clean_eof {
            framing_unverified = true;
        }
        body_raw
    };
    let (headers, h_trunc) = truncate_utf8(headers_raw.as_bytes(), max_bytes);
    let (body, b_trunc) = truncate_utf8(body_bytes, max_bytes);
    Ok((
        status,
        status_line,
        headers,
        body,
        h_trunc || b_trunc || framing_unverified,
    ))
}

/// Whether a status code is a redirect hop.
#[must_use]
pub fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// Case-insensitive header lookup by name.
#[must_use]
pub fn header_value(headers: &str, name: &str) -> Option<String> {
    let needle = format!("{}:", name.to_ascii_lowercase());
    headers.lines().find_map(|l| {
        l.to_ascii_lowercase()
            .strip_prefix(&needle)
            .map(|v| v.trim().to_string())
    })
}

/// Resolve a redirect Location against the current URL (absolute or path-relative).
///
/// # Errors
/// Returns `HttpError::InvalidUrl` on an empty redirect location.
pub fn resolve_location(current: &HttpUrl, location: &str) -> Result<String, HttpError> {
    let loc = location.trim();
    if loc.is_empty() {
        return Err(HttpError::InvalidUrl("empty redirect location".into()));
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
            Err(HttpError::InvalidUrl(_))
        ));
        assert!(matches!(
            parse_http_url("http://host/a b"),
            Err(HttpError::InvalidUrl(_))
        ));
        assert!(matches!(
            parse_http_url("http://host/a\r\nX-Injected: y"),
            Err(HttpError::InvalidUrl(_))
        ));
        assert!(matches!(
            parse_http_url("ftp://host/"),
            Err(HttpError::InvalidUrl(_))
        ));
        assert!(matches!(
            parse_http_url("http://[::1]/"),
            Err(HttpError::InvalidUrl(_))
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
        let (status, status_line, headers, body, trunc) =
            parse_response(&u, raw, 4096, true).unwrap();
        assert_eq!(status, 200);
        assert_eq!(status_line, "HTTP/1.1 200 OK");
        assert!(headers.contains("Content-Length: 2"));
        assert_eq!(body, "hi");
        assert!(!trunc);
        assert!(parse_response(&u, b"garbage", 4096, true).is_err());
        let long = vec![b'a'; 9000];
        let mut raw2 = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        raw2.extend_from_slice(&long);
        let (_, _, _, body, trunc) = parse_response(&u, &raw2, 4096, true).unwrap();
        assert!(trunc);
        assert!(body.len() <= 4200);
    }

    #[test]
    fn parse_response_enforces_http_framing_completeness() {
        let u = parse_http_url("http://h.internal/x").unwrap();
        // Content-Length unmet before EOF is an error, clean EOF or not.
        let short = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npong";
        assert!(parse_response(&u, short, 4096, true).is_err());
        assert!(parse_response(&u, short, 4096, false).is_err());
        // Content-Length met: complete even on an UNCLEAN eof (no close_notify).
        let full = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong";
        let (_, _, _, body, trunc) = parse_response(&u, full, 4096, false).unwrap();
        assert_eq!(body, "pong");
        assert!(!trunc);
        // Close-delimited (no Content-Length): clean EOF proves completeness,
        // unclean EOF must be reported truncated, never silently complete.
        let close_delim = b"HTTP/1.1 200 OK\r\n\r\npong";
        let (_, _, _, body, trunc) = parse_response(&u, close_delim, 4096, true).unwrap();
        assert_eq!(body, "pong");
        assert!(!trunc);
        let (_, _, _, body, trunc) = parse_response(&u, close_delim, 4096, false).unwrap();
        assert_eq!(body, "pong");
        assert!(
            trunc,
            "unclean EOF on close-delimited body must be truncated=true"
        );
        // Chunked: decoded when complete, error when the stream ends mid-chunk.
        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npong\r\n0\r\n\r\n";
        let (_, _, _, body, trunc) = parse_response(&u, chunked, 4096, false).unwrap();
        assert_eq!(body, "pong");
        assert!(!trunc);
        let cut = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npo";
        assert!(parse_response(&u, cut, 4096, false).is_err());
        // Hostile chunk size at usize::MAX must error, never panic on
        // `size + 2` overflow / out-of-range slicing.
        let evil = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFFFFFFFFFF\r\npo";
        assert!(parse_response(&u, evil, 4096, false).is_err());
        assert!(decode_chunked(b"FFFFFFFFFFFFFFFF\r\npo").is_none());
    }

    #[test]
    fn bad_status_line_never_echoes_raw_response_text() {
        // F1: a hostile server echoing a URL with query parameters in a malformed
        // status line must never leak into the HttpError diagnostic.
        let canary = concat!("qval_", "canary_f1");
        let u = parse_http_url("http://127.0.0.1:18090/probe").unwrap();
        let raw = format!("HTTP/1.1 ERR https://host.invalid/x?q={canary}\r\n\r\n");
        let err = parse_response(&u, raw.as_bytes(), 4096, true).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("invalid status line"), "msg: {msg}");
        assert!(!msg.contains(canary), "leaked raw status line: {msg}");
        assert!(!msg.contains("host.invalid"), "leaked raw host: {msg}");
    }
}
