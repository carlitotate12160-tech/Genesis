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

/// How the underlying transport stream ended for a received HTTP response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EofKind {
    /// Stream ended cleanly (TCP FIN or TLS `close_notify`).
    Clean,
    /// Stream ended prematurely after handshake without a clean close (`UnexpectedEof`).
    Unclean,
    /// Reader stopped because our own bounded wire cap (`raw.len() >= cap`) was reached.
    CapStop,
}

/// First occurrence of `needle` in `haystack`.
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

enum ChunkSize {
    Exact(usize),
    Overflow,
}

/// Parse one chunk-size header line (before `\r\n`), rejecting invalid UTF-8,
/// ASCII control characters (other than HTAB), empty tokens, leading whitespace,
/// non-SP/HTAB whitespace, or non-ASCII-hex tokens (such as `+4` or `-1`).
/// Pure-hex tokens that overflow `usize` represent a chunk larger than any
/// in-memory buffer.
fn parse_chunk_size(line: &[u8]) -> Option<ChunkSize> {
    if std::str::from_utf8(line).is_err()
        || line.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return None;
    }
    let mut size_bytes = match line.iter().position(|&b| b == b';') {
        Some(i) => &line[..i],
        None => line,
    };
    while let Some(&b) = size_bytes.last() {
        if b == b' ' || b == b'\t' {
            size_bytes = &size_bytes[..size_bytes.len() - 1];
        } else {
            break;
        }
    }
    if size_bytes.is_empty() || !size_bytes.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let size_str = std::str::from_utf8(size_bytes).ok()?;
    match usize::from_str_radix(size_str, 16) {
        Ok(size) => Some(ChunkSize::Exact(size)),
        Err(_) => Some(ChunkSize::Overflow),
    }
}

/// Decode a `Transfer-Encoding: chunked` body; `None` if the stream ends
/// mid-chunk (truncated response).
fn decode_chunked(mut input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = find_subslice(input, b"\r\n")?;
        let line = &input[..line_end];
        input = &input[line_end + 2..];
        let size = match parse_chunk_size(line)? {
            ChunkSize::Exact(0) => {
                // Final chunk; optional trailers follow, tolerate a missing
                // terminator (Connection: close).
                return Some(out);
            }
            ChunkSize::Exact(s) => s,
            ChunkSize::Overflow => return None,
        };
        // checked_add: a hostile chunk size like FFFFFFFFFFFFFFFF must not
        // overflow `size + 2` and panic the process (slice index / add overflow).
        let end = size.checked_add(2)?;
        if input.len() < end || &input[size..end] != b"\r\n" {
            return None;
        }
        out.extend_from_slice(&input[..size]);
        input = &input[end..];
    }
}

/// Fallible prefix decoder for a `Transfer-Encoding: chunked` stream cut by
/// our own wire cap (`EofKind::CapStop`).
///
/// Returns `None` on actual framing syntax corruption within the received bytes
/// (non-hex/empty chunk size, invalid CRLF after a complete chunk payload),
/// and `Some((decoded_prefix, saw_zero_chunk))` when all received bytes are a
/// syntactically valid chunked prefix so far.
fn decode_chunked_prefix(mut input: &[u8]) -> Option<(Vec<u8>, bool)> {
    let mut out = Vec::new();
    loop {
        let Some(line_end) = find_subslice(input, b"\r\n") else {
            if input.is_empty() {
                return Some((out, false));
            }
            // Cap cut mid-size-line (possibly right after a trailing `\r`):
            // validate the partial size token before `;` so corrupt non-hex
            // bytes cannot be laundered as an incomplete size line, then
            // discard the partial size line without appending it.
            let partial = input.strip_suffix(b"\r").unwrap_or(input);
            if partial.contains(&b'\r') || partial.contains(&b'\n') {
                return None;
            }
            let _ = parse_chunk_size(partial)?;
            return Some((out, false));
        };
        let line = &input[..line_end];
        input = &input[line_end + 2..];
        match parse_chunk_size(line)? {
            ChunkSize::Exact(0) => return Some((out, true)),
            ChunkSize::Overflow => {
                // Multi-digit pure hex exceeding `usize::MAX` is strictly
                // larger than `input.len()`; append the remaining prefix
                // without computing `size + 2`.
                out.extend_from_slice(input);
                return Some((out, false));
            }
            ChunkSize::Exact(size) => {
                if input.len() <= size {
                    // In-progress chunk cut before its payload (or exact end
                    // of payload before `\r\n`): never compute `size + 2`.
                    out.extend_from_slice(input);
                    return Some((out, false));
                }
                if input.len() - size == 1 {
                    // Cap cut between `\r` and `\n` after a complete payload.
                    if input[size] != b'\r' {
                        return None;
                    }
                    out.extend_from_slice(&input[..size]);
                    return Some((out, false));
                }
                let end = size + 2;
                if &input[size..end] != b"\r\n" {
                    return None;
                }
                out.extend_from_slice(&input[..size]);
                input = &input[end..];
            }
        }
    }
}

/// Parsed response tuple `(status, status_line, headers, body, truncated)`.
pub(crate) type ParsedResponse = (u16, String, String, String, bool);

/// Split one raw HTTP/1.1 response into status, headers, and a capped body.
///
/// HTTP framing decides whether the body is complete (`CodeRabbit` F1): a
/// sub-cap `Content-Length` that is not met before EOF is an error, a sub-cap
/// chunked body that ends mid-chunk is an error, and a close-delimited body
/// (no Content-Length, no chunked) is only proven complete by `EofKind::Clean`.
/// When our own wire cap stopped the read (`EofKind::CapStop`, ADR-016),
/// valid framing prefixes are returned as `truncated=true` observations while
/// actual framing syntax corruption and missing header/body separators stay
/// `HttpError::BadResponse`.
///
/// # Errors
/// Returns `HttpError::BadResponse` on a missing header/body separator, an
/// unparsable status line, or incomplete/corrupt body framing.
pub fn parse_response(
    url: &HttpUrl,
    raw: &[u8],
    max_bytes: usize,
    eof: EofKind,
) -> Result<(u16, String, String, String, bool), HttpError> {
    parse_response_for_connect(url, raw, max_bytes, eof).map(|(parsed, _)| parsed)
}

/// Parse one raw HTTP/1.1 response and also return any complete `Location`
/// header extracted from the untruncated head before `truncate_utf8` caps
/// display headers at `max_bytes`, so redirect orchestration never follows a
/// display-truncated path.
pub(crate) fn parse_response_for_connect(
    url: &HttpUrl,
    raw: &[u8],
    max_bytes: usize,
    eof: EofKind,
) -> Result<(ParsedResponse, Option<String>), HttpError> {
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
    let mut framing_unverified = eof == EofKind::CapStop;
    let chunked: Option<Vec<u8>> = if te.contains("chunked") {
        let decoded = match eof {
            EofKind::CapStop => {
                decode_chunked_prefix(body_raw)
                    .map(|(b, _)| b)
                    .ok_or_else(|| {
                        HttpError::BadResponse(
                            url.origin.clone(),
                            "incomplete chunked body (corrupt chunked framing before wire cap)"
                                .into(),
                        )
                    })?
            }
            EofKind::Clean | EofKind::Unclean => decode_chunked(body_raw).ok_or_else(|| {
                HttpError::BadResponse(
                    url.origin.clone(),
                    "incomplete chunked body (stream ended mid-chunk)".into(),
                )
            })?,
        };
        Some(decoded)
    } else {
        None
    };
    let body_bytes: &[u8] = if let Some(b) = &chunked {
        b
    } else if let Some(cl) = cl {
        if eof == EofKind::CapStop {
            &body_raw[..cl.min(body_raw.len())]
        } else {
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
        }
    } else {
        if eof != EofKind::Clean {
            framing_unverified = true;
        }
        body_raw
    };
    let redirect_location = if is_redirect(status) {
        header_value(&headers_raw, "location")
    } else {
        None
    };
    let (headers, h_trunc) = truncate_utf8(headers_raw.as_bytes(), max_bytes);
    let (body, b_trunc) = truncate_utf8(body_bytes, max_bytes);
    Ok((
        (
            status,
            status_line,
            headers,
            body,
            h_trunc || b_trunc || framing_unverified,
        ),
        redirect_location,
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
            parse_response(&u, raw, 4096, EofKind::Clean).unwrap();
        assert_eq!(status, 200);
        assert_eq!(status_line, "HTTP/1.1 200 OK");
        assert!(headers.contains("Content-Length: 2"));
        assert_eq!(body, "hi");
        assert!(!trunc);
        assert!(parse_response(&u, b"garbage", 4096, EofKind::Clean).is_err());
        let long = vec![b'a'; 9000];
        let mut raw2 = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        raw2.extend_from_slice(&long);
        let (_, _, _, body, trunc) = parse_response(&u, &raw2, 4096, EofKind::Clean).unwrap();
        assert!(trunc);
        assert!(body.len() <= 4200);
    }

    #[test]
    fn parse_response_enforces_http_framing_completeness() {
        let u = parse_http_url("http://h.internal/x").unwrap();
        // Content-Length unmet before EOF is an error, clean EOF or not.
        let short = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npong";
        assert!(parse_response(&u, short, 4096, EofKind::Clean).is_err());
        assert!(parse_response(&u, short, 4096, EofKind::Unclean).is_err());
        // Content-Length met: complete even on an UNCLEAN eof (no close_notify).
        let full = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong";
        let (_, _, _, body, trunc) = parse_response(&u, full, 4096, EofKind::Unclean).unwrap();
        assert_eq!(body, "pong");
        assert!(!trunc);
        // Close-delimited (no Content-Length): clean EOF proves completeness,
        // unclean EOF must be reported truncated, never silently complete.
        let close_delim = b"HTTP/1.1 200 OK\r\n\r\npong";
        let (_, _, _, body, trunc) = parse_response(&u, close_delim, 4096, EofKind::Clean).unwrap();
        assert_eq!(body, "pong");
        assert!(!trunc);
        let (_, _, _, body, trunc) =
            parse_response(&u, close_delim, 4096, EofKind::Unclean).unwrap();
        assert_eq!(body, "pong");
        assert!(
            trunc,
            "unclean EOF on close-delimited body must be truncated=true"
        );
        // Chunked: decoded when complete, error when the stream ends mid-chunk.
        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npong\r\n0\r\n\r\n";
        let (_, _, _, body, trunc) = parse_response(&u, chunked, 4096, EofKind::Unclean).unwrap();
        assert_eq!(body, "pong");
        assert!(!trunc);
        let (_, _, _, body, trunc) = parse_response(&u, chunked, 4096, EofKind::Clean).unwrap();
        assert_eq!(body, "pong");
        assert!(!trunc);
        let cut = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npo";
        assert!(parse_response(&u, cut, 4096, EofKind::Unclean).is_err());
        assert!(parse_response(&u, cut, 4096, EofKind::Clean).is_err());
        // Hostile chunk size at usize::MAX must error, never panic on
        // `size + 2` overflow / out-of-range slicing.
        let evil = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFFFFFFFFFF\r\npo";
        assert!(parse_response(&u, evil, 4096, EofKind::Unclean).is_err());
        assert!(decode_chunked(b"FFFFFFFFFFFFFFFF\r\npo").is_none());
    }

    #[test]
    fn cap_stop_behavior_matrix_adr016() {
        let u = parse_http_url("http://h.internal/x").unwrap();

        // 1. CapStop + valid chunked prefix -> Ok, status/headers preserved, truncated=true.
        let chunked_mid_payload =
            b"HTTP/1.1 200 OK\r\nX-Custom: keep\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n4\r\nwo";
        let (status, status_line, headers, body, trunc) =
            parse_response(&u, chunked_mid_payload, 4096, EofKind::CapStop).unwrap();
        assert_eq!(status, 200);
        assert_eq!(status_line, "HTTP/1.1 200 OK");
        assert!(headers.contains("X-Custom: keep"));
        assert_eq!(body, "hellowo");
        assert!(trunc);

        // Output cap still applies after chunked decode.
        let (_, _, _, capped_body, trunc) =
            parse_response(&u, chunked_mid_payload, 5, EofKind::CapStop).unwrap();
        assert_eq!(capped_body, "hello\n... [truncated 2 bytes]");
        assert!(trunc);

        // 2. CapStop before `\r\n\r\n` separator -> still BadResponse.
        let no_sep = b"HTTP/1.1 200 OK\r\nX-Huge: aaaaa";
        let err = parse_response(&u, no_sep, 4096, EofKind::CapStop).unwrap_err();
        assert!(
            err.to_string().contains("no header/body separator"),
            "err: {err}"
        );

        // 3. CapStop + Content-Length (both unmet and met) -> Ok with prefix, truncated=true.
        let cl_unmet = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nprefix";
        let (status, _, _, body, trunc) =
            parse_response(&u, cl_unmet, 4096, EofKind::CapStop).unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, "prefix");
        assert!(trunc);

        let cl_met = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nprefix";
        let (_, _, _, body, trunc) = parse_response(&u, cl_met, 4096, EofKind::CapStop).unwrap();
        assert_eq!(body, "pre");
        assert!(trunc);

        // 4. CapStop + close-delimited -> Ok, truncated=true.
        let close_delim = b"HTTP/1.1 200 OK\r\n\r\nclose-prefix";
        let (_, _, _, body, trunc) =
            parse_response(&u, close_delim, 4096, EofKind::CapStop).unwrap();
        assert_eq!(body, "close-prefix");
        assert!(trunc);

        // 5. CapStop + hostile chunk size near/above usize::MAX -> NO panic, Ok, truncated=true.
        let huge_usize_max =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFFFFFFFFFF\r\npo";
        let (_, _, _, body, trunc) =
            parse_response(&u, huge_usize_max, 4096, EofKind::CapStop).unwrap();
        assert_eq!(body, "po");
        assert!(trunc);

        let huge_overflow =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10000000000000000\r\nabcd";
        let (_, _, _, body, trunc) =
            parse_response(&u, huge_overflow, 4096, EofKind::CapStop).unwrap();
        assert_eq!(body, "abcd");
        assert!(trunc);

        // 6. CapStop + corrupt framing within received bytes -> BadResponse (no laundering).
        for corrupt in [
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZZZ\r\nhello".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+4\r\nping\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n;ext=1\r\nping\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npingXY".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npingX".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nping\r\nNOTHEX".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\n4\r\nping\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\n\r\nping\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\r\nping\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n 4\r\nping\r\n".as_slice(),
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\u{00A0}".as_bytes(),
        ] {
            assert!(
                parse_response(&u, corrupt, 4096, EofKind::CapStop).is_err(),
                "expected BadResponse for corrupt chunked prefix: {:?}",
                String::from_utf8_lossy(corrupt)
            );
        }
    }

    #[test]
    fn decode_chunked_prefix_boundary_positions() {
        // Empty input (cut right after header separator or previous chunk CRLF).
        assert_eq!(decode_chunked_prefix(b""), Some((Vec::new(), false)));
        // Mid-size-line (with extension or trailing \r): discarded, not appended.
        assert_eq!(
            decode_chunked_prefix(b"4\r\nping\r\n1a"),
            Some((b"ping".to_vec(), false))
        );
        assert_eq!(
            decode_chunked_prefix(b"4\r\nping\r\n1a;ext=1"),
            Some((b"ping".to_vec(), false))
        );
        assert_eq!(
            decode_chunked_prefix(b"4\r\nping\r\n1a\r"),
            Some((b"ping".to_vec(), false))
        );
        // Cut at exact payload end before `\r\n` (`input.len() == size`).
        assert_eq!(
            decode_chunked_prefix(b"4\r\nping"),
            Some((b"ping".to_vec(), false))
        );
        // Cut between `\r` and `\n` (`input.len() == size + 1`, `input[size] == b'\r'`).
        assert_eq!(
            decode_chunked_prefix(b"4\r\nping\r"),
            Some((b"ping".to_vec(), false))
        );
        // Cut right after complete chunk `\r\n`.
        assert_eq!(
            decode_chunked_prefix(b"4\r\nping\r\n"),
            Some((b"ping".to_vec(), false))
        );
        // Zero-size terminator chunk seen.
        assert_eq!(
            decode_chunked_prefix(b"4\r\nping\r\n0\r\n\r\n"),
            Some((b"ping".to_vec(), true))
        );
        // Corrupt partial size lines, leading whitespace, invalid UTF-8/ctrl in extension, or bare LF must fail.
        assert_eq!(decode_chunked_prefix(b"\r"), None);
        assert_eq!(decode_chunked_prefix(b"4\nping"), None);
        assert_eq!(decode_chunked_prefix(b";ext"), None);
        assert_eq!(decode_chunked_prefix(b" 4"), None);
        assert_eq!(decode_chunked_prefix(b"4\n;ext\r\nping\r\n"), None);
        assert_eq!(decode_chunked_prefix(b"4;\xff\xfe\r\nping\r\n"), None);
        assert_eq!(decode_chunked(b"4;\xff\xfe\r\nping\r\n0\r\n\r\n"), None);
        assert_eq!(decode_chunked_prefix(b"4;\x07\r\nping\r\n"), None);
    }

    #[test]
    fn bad_status_line_never_echoes_raw_response_text() {
        // F1: a hostile server echoing a URL with query parameters in a malformed
        // status line must never leak into the HttpError diagnostic.
        let canary = concat!("qval_", "canary_f1");
        let u = parse_http_url("http://127.0.0.1:18090/probe").unwrap();
        let raw = format!("HTTP/1.1 ERR https://host.invalid/x?q={canary}\r\n\r\n");
        let err = parse_response(&u, raw.as_bytes(), 4096, EofKind::Clean).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("invalid status line"), "msg: {msg}");
        assert!(!msg.contains(canary), "leaked raw status line: {msg}");
        assert!(!msg.contains("host.invalid"), "leaked raw host: {msg}");
    }
}
