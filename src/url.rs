//! Parsing and validation for HTTP and HTTPS URLs.

/// Errors from parsing untrusted URLs or HTTP responses.
#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    #[error("url rejected: {0}")]
    InvalidUrl(String),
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

/// Policy-aware URL parser used ONLY when `scope.origin_policy` is present
/// (S19 / ADR-027).
///
/// Canonicalizes recognized IPv4 URL forms (including numeric, hex, octal,
/// shortened, and trailing-dot forms) via the shared `origin::parse_canonical_ip`
/// parser, rejects IPv6 literals, and normalizes Unicode/IDNA/mixed-case/
/// trailing-dot hostnames via `origin::normalize_hostname`.
///
/// # Errors
/// Returns `HttpError::InvalidUrl`.
pub fn parse_http_url_for_origin_policy(raw: &str) -> Result<HttpUrl, HttpError> {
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
            if port == 0 {
                return Err(HttpError::InvalidUrl("port 0 is rejected".into()));
            }
            (h, port)
        }
        None => (authority, default_port),
    };
    if host_raw.is_empty() {
        return Err(HttpError::InvalidUrl("empty host".into()));
    }
    let host = if crate::origin::is_ip_literal(host_raw) {
        match crate::origin::parse_canonical_ip(host_raw) {
            Some(std::net::IpAddr::V4(v4)) => v4.to_string(),
            Some(std::net::IpAddr::V6(_)) => {
                return Err(HttpError::InvalidUrl(
                    "IPv6 literals are not supported in this slice".into(),
                ));
            }
            None => {
                return Err(HttpError::InvalidUrl("invalid IP literal host".into()));
            }
        }
    } else {
        crate::origin::normalize_hostname(host_raw)
            .map_err(|e| HttpError::InvalidUrl(e.to_string()))?
    };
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
    fn policy_aware_url_parser_canonicalizes_ip_variants_and_idna() {
        for raw in [
            "http://2130706433:18080/s19/host",
            "http://0x7f000001:18080/s19/host",
            "http://0177.0.0.1:18080/s19/host",
            "http://127.1:18080/s19/host",
            "http://127.0.0.1.:18080/s19/host",
        ] {
            let parsed = parse_http_url_for_origin_policy(raw).unwrap();
            assert_eq!(parsed.host, "127.0.0.1", "raw={raw}");
            assert_eq!(parsed.origin, "http://127.0.0.1:18080", "raw={raw}");
        }
        let idna =
            parse_http_url_for_origin_policy("https://Bücher.s19.invalid.:18444/s19/host").unwrap();
        assert_eq!(idna.host, "xn--bcher-kva.s19.invalid");
        assert_eq!(idna.origin, "https://xn--bcher-kva.s19.invalid:18444");

        // Legacy wrapper stays unchanged on Unicode and trailing dots.
        assert!(parse_http_url("https://Bücher.s19.invalid:18444/s19/host").is_err());
        assert_eq!(
            parse_http_url("http://127.1:18080/x").unwrap().host,
            "127.1"
        );
        assert!(parse_http_url_for_origin_policy("http://[::1]:18080/").is_err());
        assert!(parse_http_url_for_origin_policy("http://08.0.0.1:18080/").is_err());
        assert!(parse_http_url_for_origin_policy("http://api..s19.invalid:18080/").is_err());
    }
}
