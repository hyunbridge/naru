//! Host and path canonicalization.
//!
//! Routing decisions are made against canonical forms, so canonicalization is
//! deliberately strict: ambiguous or malformed targets are rejected rather than
//! silently rewritten. An attacker must not be able to reach one route with a
//! target that a different layer reads as another.

use std::net::IpAddr;
use unicode_normalization::UnicodeNormalization;

/// A canonical request authority: a normalized host name plus optional port.
///
/// `name` is ASCII lowercase. Internationalized names are stored in Punycode
/// (IDNA `to_ascii`). IP literals are stored verbatim (lowercased). Routing
/// matches on `name` only; the port is carried for logging and forwarding.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Host {
    pub name: String,
    pub port: Option<u16>,
}

impl Host {
    #[cfg(test)]
    pub fn new(name: impl Into<String>, port: Option<u16>) -> Self {
        Host {
            name: name.into(),
            port,
        }
    }

    /// The authority as it should be forwarded upstream.
    pub fn authority(&self) -> String {
        match self.port {
            Some(port) => format!("{}:{port}", self.name),
            None => self.name.clone(),
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid authority")]
pub struct HostError;

/// Parse and canonicalize an HTTP `Host` / `:authority` value.
pub fn canonicalize_host(authority: &str) -> Result<Host, HostError> {
    if authority != authority.trim() || authority.is_empty() {
        return Err(HostError);
    }

    // Split host and optional port, respecting IPv6 bracket literals.
    let (host_part, port) = if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']').ok_or(HostError)?;
        let ip = &rest[..end];
        let port = match &rest[end + 1..] {
            "" => None,
            p if p.starts_with(':') => Some(parse_port(&p[1..])?),
            _ => return Err(HostError),
        };
        (ip.to_string(), port)
    } else {
        match authority.rfind(':') {
            Some(idx) => {
                let (h, p) = authority.split_at(idx);
                (h.to_string(), Some(parse_port(&p[1..])?))
            }
            None => (authority.to_string(), None),
        }
    };

    Ok(Host {
        name: canonicalize_host_name(&host_part)?,
        port,
    })
}

fn parse_port(s: &str) -> Result<u16, HostError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(HostError);
    }
    s.parse::<u16>().map_err(|_| HostError)
}

/// Canonicalize a bare host name (no port).
pub fn canonicalize_host_name(host: &str) -> Result<String, HostError> {
    let host = host.trim();
    if host.is_empty() {
        return Err(HostError);
    }
    // Strip a single trailing root-label dot: "example.com." -> "example.com".
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() {
        return Err(HostError);
    }
    let lower = host.to_ascii_lowercase();

    // Reject whitespace and control characters outright. IDNA processing is
    // permissive about some of these and we want strict, unambiguous hosts.
    if lower
        .chars()
        .any(|c| c.is_whitespace() || (c as u32) < 0x20 || (c as u32) == 0x7f)
    {
        return Err(HostError);
    }

    // IP literals are kept verbatim (validated); everything else goes through IDNA.
    if lower.parse::<IpAddr>().is_ok() {
        return Ok(lower);
    }

    let ascii = idna::domain_to_ascii(&lower).map_err(|_| HostError)?;
    if ascii.is_empty() || ascii.len() > 253 {
        return Err(HostError);
    }
    let ascii = ascii.to_ascii_lowercase();
    if ascii.split('.').any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return Err(HostError);
    }
    Ok(ascii)
}

/// What every URL Naru accepts — from configuration or from the control plane —
/// has in common: a real host, and nothing smuggled into the userinfo, query, or
/// fragment. Scheme and path rules differ by caller and stay with the caller.
///
/// Stated once because the two checks had drifted apart: one rejected a path and
/// the other allowed one, and nothing said which difference was deliberate.
pub fn parse_origin(raw: &str) -> Option<url::Url> {
    let url = url::Url::parse(raw).ok()?;
    (url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none())
    .then_some(url)
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PathError {
    #[error("path must start with '/'")]
    NotOriginForm,
    #[error("invalid percent escape")]
    BadEscape,
    #[error("encoded or backslash separator")]
    EncodedSeparator,
    #[error("path is not valid UTF-8")]
    NotUtf8,
    #[error("control character in path")]
    ControlChar,
    #[error("dot segment in path")]
    DotSegment,
    #[error("empty interior path segment (duplicate slash)")]
    EmptySegment,
    #[error("path too long")]
    TooLong,
}

/// Canonicalize a request path (origin-form, no query string).
///
/// Performs exactly one percent-decoding pass, UTF-8 validation, NFC
/// normalization, and strict structural validation. Exactly one decoding pass
/// matters: `%252F` becomes the literal text `%2F`, never a separator. One
/// terminal slash is retained because it is semantically meaningful upstream.
pub fn canonicalize_path(raw: &str) -> Result<String, PathError> {
    canonicalize_path_with_limit(raw, u64::MAX)
}

/// Like [`canonicalize_path`] but rejects paths longer than `max_bytes`.
pub fn canonicalize_path_with_limit(raw: &str, max_bytes: u64) -> Result<String, PathError> {
    if raw.len() as u64 > max_bytes {
        return Err(PathError::TooLong);
    }
    if !raw.starts_with('/') {
        return Err(PathError::NotOriginForm);
    }

    let bytes = raw.as_bytes();
    let mut decoded: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            if i + 2 >= bytes.len() {
                return Err(PathError::BadEscape);
            }
            let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) else {
                return Err(PathError::BadEscape);
            };
            let v = hi << 4 | lo;
            // Encoded separators would create paths that different layers read
            // differently. Reject rather than normalize.
            if v == b'/' || v == b'\\' {
                return Err(PathError::EncodedSeparator);
            }
            decoded.push(v);
            i += 3;
        } else if b == b'\\' {
            return Err(PathError::EncodedSeparator);
        } else {
            decoded.push(b);
            i += 1;
        }
    }

    let s = String::from_utf8(decoded).map_err(|_| PathError::NotUtf8)?;
    if s.chars().any(|c| (c as u32) < 0x20 || (c as u32) == 0x7f) {
        return Err(PathError::ControlChar);
    }

    let nfc: String = s.nfc().collect();
    if nfc == "/" {
        return Ok("/".to_string());
    }
    if !nfc.starts_with('/') {
        return Err(PathError::NotOriginForm);
    }

    let body = &nfc[1..];
    let trailing_slash = body.ends_with('/');
    let mut segments = body.split('/').peekable();
    while let Some(seg) = segments.next() {
        if seg.is_empty() && trailing_slash && segments.peek().is_none() {
            continue;
        }
        if seg.is_empty() {
            return Err(PathError::EmptySegment);
        }
        if seg == "." || seg == ".." {
            return Err(PathError::DotSegment);
        }
    }
    Ok(nfc)
}

fn hex_val(b: u8) -> Option<u8> {
    char::from(b).to_digit(16).map(|v| v as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_basic() {
        assert_eq!(
            canonicalize_host("Example.COM").unwrap().name,
            "example.com"
        );
        assert_eq!(
            canonicalize_host("example.com.").unwrap().name,
            "example.com"
        );
        assert_eq!(
            canonicalize_host("example.com:8080").unwrap(),
            Host::new("example.com", Some(8080))
        );
        assert_eq!(
            canonicalize_host("example.com:8080").unwrap().authority(),
            "example.com:8080"
        );
    }

    #[test]
    fn host_idna_and_ip_literals() {
        assert_eq!(
            canonicalize_host("Bücher.example").unwrap().name,
            "xn--bcher-kva.example"
        );
        assert_eq!(canonicalize_host("127.0.0.1").unwrap().name, "127.0.0.1");
        assert_eq!(canonicalize_host("[::1]:443").unwrap().name, "::1");
        assert_eq!(canonicalize_host("[::1]:443").unwrap().port, Some(443));
    }

    #[test]
    fn host_invalid() {
        for authority in ["", "example.com:99999", "exa mple.com", "[::1", " x.com"] {
            assert!(canonicalize_host(authority).is_err(), "{authority}");
        }
    }

    #[test]
    fn path_ok() {
        assert_eq!(canonicalize_path("/").unwrap(), "/");
        assert_eq!(canonicalize_path("/a/b/c").unwrap(), "/a/b/c");
        assert_eq!(canonicalize_path("/About").unwrap(), "/About");
        assert_eq!(canonicalize_path("/a%20b").unwrap(), "/a b");
        assert_eq!(canonicalize_path("/a/").unwrap(), "/a/");
        // NFD "e + combining acute" normalizes to a single codepoint.
        assert_eq!(canonicalize_path("/e\u{0301}").unwrap(), "/\u{00e9}");
    }

    #[test]
    fn path_rejects() {
        use PathError::*;
        assert_eq!(canonicalize_path("a/b").unwrap_err(), NotOriginForm);
        assert_eq!(canonicalize_path("/a//b").unwrap_err(), EmptySegment);
        assert_eq!(canonicalize_path("/./a").unwrap_err(), DotSegment);
        assert_eq!(canonicalize_path("/a/../b").unwrap_err(), DotSegment);
        assert_eq!(canonicalize_path("/a%2Fb").unwrap_err(), EncodedSeparator);
        assert_eq!(canonicalize_path("/a%5Cb").unwrap_err(), EncodedSeparator);
        assert_eq!(canonicalize_path("/a\\b").unwrap_err(), EncodedSeparator);
        assert_eq!(canonicalize_path("/a%2").unwrap_err(), BadEscape);
        assert_eq!(canonicalize_path("/a%zz").unwrap_err(), BadEscape);
        assert_eq!(canonicalize_path("/a%00b").unwrap_err(), ControlChar);
    }

    #[test]
    fn path_decodes_exactly_once() {
        // %252F is the literal text "%2F", not a slash.
        assert_eq!(canonicalize_path("/a%252Fb").unwrap(), "/a%2Fb");
    }
}
