//! Host and path canonicalization.
//!
//! Routing decisions are made against canonical forms, so canonicalization is
//! deliberately strict: ambiguous or malformed targets are rejected rather than
//! silently rewritten. An attacker must not be able to reach one route with a
//! target that a different layer reads as another.

use std::borrow::Cow;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::ops::Deref;
use std::ops::Range;
use unicode_normalization::UnicodeNormalization;

/// Canonical text that retains the parsed HTTP storage when no rewrite was
/// needed.
///
/// `http` keeps each of these inputs in reference-counted bytes. Cloning that
/// owner makes the view independent of `Parts` without allocating and copying
/// the text on the ordinary, already-canonical request path.
#[derive(Clone)]
pub struct CanonicalString {
    source: CanonicalSource,
    range: Range<usize>,
}

#[derive(Clone)]
enum CanonicalSource {
    Owned(String),
    Header(http::HeaderValue),
    Authority(http::uri::Authority),
    PathAndQuery(http::uri::PathAndQuery),
}

impl CanonicalString {
    pub(crate) fn owned(value: String) -> Self {
        let end = value.len();
        Self {
            source: CanonicalSource::Owned(value),
            range: 0..end,
        }
    }

    fn header(value: http::HeaderValue, range: Range<usize>) -> Self {
        Self {
            source: CanonicalSource::Header(value),
            range,
        }
    }

    fn authority(value: http::uri::Authority, range: Range<usize>) -> Self {
        Self {
            source: CanonicalSource::Authority(value),
            range,
        }
    }

    pub(crate) fn path_and_query(value: http::uri::PathAndQuery, range: Range<usize>) -> Self {
        Self {
            source: CanonicalSource::PathAndQuery(value),
            range,
        }
    }

    pub fn as_str(&self) -> &str {
        let value = match &self.source {
            CanonicalSource::Owned(value) => value.as_str(),
            CanonicalSource::Header(value) => value
                .to_str()
                .expect("a canonical host came from a visible ASCII header"),
            CanonicalSource::Authority(value) => value.as_str(),
            CanonicalSource::PathAndQuery(value) => value.as_str(),
        };
        &value[self.range.clone()]
    }

    #[cfg(test)]
    pub(crate) fn reuses_http_storage(&self) -> bool {
        !matches!(self.source, CanonicalSource::Owned(_))
    }
}

impl From<String> for CanonicalString {
    fn from(value: String) -> Self {
        Self::owned(value)
    }
}

impl Deref for CanonicalString {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl AsRef<str> for CanonicalString {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Debug for CanonicalString {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_str().fmt(formatter)
    }
}

impl fmt::Display for CanonicalString {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl PartialEq for CanonicalString {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for CanonicalString {}

impl PartialEq<str> for CanonicalString {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for CanonicalString {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl Hash for CanonicalString {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

/// A canonical request authority: a normalized host name plus optional port.
///
/// `name` is ASCII lowercase. Internationalized names are stored in Punycode
/// (IDNA `to_ascii`). IP literals are stored verbatim (lowercased). Routing
/// matches on `name` only; the port is carried for logging and forwarding.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Host {
    pub name: CanonicalString,
    pub port: Option<u16>,
}

impl Host {
    #[cfg(test)]
    pub fn new(name: impl Into<String>, port: Option<u16>) -> Self {
        Host {
            name: CanonicalString::owned(name.into()),
            port,
        }
    }

    /// The authority as it should be forwarded upstream.
    ///
    /// Borrows the stored name when no port needs to be appended.
    pub fn authority(&self) -> std::borrow::Cow<'_, str> {
        match self.port {
            Some(port) => std::borrow::Cow::Owned(format!("{}:{port}", self.name)),
            None => std::borrow::Cow::Borrowed(&self.name),
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid authority")]
pub struct HostError;

/// Parse and canonicalize an HTTP `Host` / `:authority` value.
#[cfg(test)]
pub fn canonicalize_host(authority: &str) -> Result<Host, HostError> {
    let parsed = canonicalize_host_parts(authority)?;
    Ok(Host {
        name: CanonicalString::owned(parsed.name.into_owned()),
        port: parsed.port,
    })
}

pub(crate) fn canonicalize_host_header(value: &http::HeaderValue) -> Result<Host, HostError> {
    let authority = value.to_str().map_err(|_| HostError)?;
    let parsed = canonicalize_host_parts(authority)?;
    let name = match parsed.name {
        Cow::Borrowed(_) => CanonicalString::header(value.clone(), parsed.name_range),
        Cow::Owned(name) => CanonicalString::owned(name),
    };
    Ok(Host {
        name,
        port: parsed.port,
    })
}

pub(crate) fn canonicalize_uri_authority(value: &http::uri::Authority) -> Result<Host, HostError> {
    let parsed = canonicalize_host_parts(value.as_str())?;
    let name = match parsed.name {
        Cow::Borrowed(_) => CanonicalString::authority(value.clone(), parsed.name_range),
        Cow::Owned(name) => CanonicalString::owned(name),
    };
    Ok(Host {
        name,
        port: parsed.port,
    })
}

struct CanonicalHost<'a> {
    name: Cow<'a, str>,
    name_range: Range<usize>,
    port: Option<u16>,
}

fn canonicalize_host_parts(authority: &str) -> Result<CanonicalHost<'_>, HostError> {
    if authority != authority.trim() || authority.is_empty() {
        return Err(HostError);
    }

    // Split host and optional port, respecting IPv6 bracket literals.
    let (host_range, port) = if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']').ok_or(HostError)?;
        let port = match &rest[end + 1..] {
            "" => None,
            p if p.starts_with(':') => Some(parse_port(&p[1..])?),
            _ => return Err(HostError),
        };
        (1..end + 1, port)
    } else {
        match authority.rfind(':') {
            Some(idx) => {
                let (_, p) = authority.split_at(idx);
                (0..idx, Some(parse_port(&p[1..])?))
            }
            None => (0..authority.len(), None),
        }
    };

    let host_part = &authority[host_range.clone()];
    let name = canonicalize_host_name_cow(host_part)?;
    let name_range = if matches!(name, Cow::Borrowed(_)) && host_part.ends_with('.') {
        host_range.start..host_range.end - 1
    } else {
        host_range
    };
    Ok(CanonicalHost {
        name,
        name_range,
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
    canonicalize_host_name_cow(host).map(Cow::into_owned)
}

fn canonicalize_host_name_cow(host: &str) -> Result<Cow<'_, str>, HostError> {
    let host = host.trim();
    if host.is_empty() {
        return Err(HostError);
    }
    // Strip a single trailing root-label dot: "example.com." -> "example.com".
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() {
        return Err(HostError);
    }
    let lower = if host.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(host.to_ascii_lowercase())
    } else {
        Cow::Borrowed(host)
    };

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

    // Almost every request carries a plain ASCII host, and for those IDNA is an
    // identity function with an allocation and a UTS-46 pass attached — it was
    // 7us of every proxied request. The one ASCII input where it is not the
    // identity is an A-label: "xn--" means Punycode, which has to be decoded
    // and re-encoded to be sure it is well formed. Those go the long way. The
    // label rules below are unchanged and still run on both paths, so the fast
    // path narrows what reaches IDNA rather than what is enforced.
    let ascii = if lower.is_ascii() && !has_a_label(&lower) {
        lower
    } else {
        idna::domain_to_ascii(&lower)
            .map_err(|_| HostError)?
            .to_ascii_lowercase()
            .into()
    };
    if ascii.is_empty() || ascii.len() > 253 {
        return Err(HostError);
    }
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

/// Whether any label is Punycode, and so cannot be taken at face value.
fn has_a_label(host: &str) -> bool {
    host.split('.').any(|label| label.starts_with("xn--"))
}

/// What every URL Naru accepts — from configuration or from Supabase —
/// has in common: a real host, and nothing smuggled into the userinfo, query, or
/// fragment. Scheme and path rules remain caller-specific.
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
    canonicalize_path_cow_with_limit(raw, u64::MAX).map(Cow::into_owned)
}

/// Like [`canonicalize_path`] but rejects paths longer than `max_bytes`.
#[cfg(test)]
pub fn canonicalize_path_with_limit(raw: &str, max_bytes: u64) -> Result<String, PathError> {
    canonicalize_path_cow_with_limit(raw, max_bytes).map(Cow::into_owned)
}

pub(crate) fn canonicalize_path_cow_with_limit(
    raw: &str,
    max_bytes: u64,
) -> Result<Cow<'_, str>, PathError> {
    if raw.len() as u64 > max_bytes {
        return Err(PathError::TooLong);
    }
    if !raw.starts_with('/') {
        return Err(PathError::NotOriginForm);
    }

    let bytes = raw.as_bytes();
    let mut escaped = false;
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
            escaped = true;
            i += 3;
        } else if b == b'\\' {
            return Err(PathError::EncodedSeparator);
        } else {
            i += 1;
        }
    }

    let s = if escaped {
        let mut decoded = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                let hi = hex_val(bytes[i + 1]).expect("escapes were validated above");
                let lo = hex_val(bytes[i + 2]).expect("escapes were validated above");
                decoded.push(hi << 4 | lo);
                i += 3;
            } else {
                decoded.push(bytes[i]);
                i += 1;
            }
        }
        Cow::Owned(String::from_utf8(decoded).map_err(|_| PathError::NotUtf8)?)
    } else {
        Cow::Borrowed(raw)
    };
    if s.chars().any(|c| (c as u32) < 0x20 || (c as u32) == 0x7f) {
        return Err(PathError::ControlChar);
    }

    // ASCII is already NFC; normalize only non-ASCII input that needs it.
    let nfc = if s.is_ascii() || unicode_normalization::is_nfc(&s) {
        s
    } else {
        Cow::Owned(s.nfc().collect())
    };
    if nfc == "/" {
        return Ok(nfc);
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

    /// The vectors in `canonical-vectors.json` are the byte-identical contract
    /// Naru shares with origins such as Haein that canonicalize again.
    const VECTORS: &str = include_str!("../canonical-vectors.json");
    const VECTORS_SHA256: &str = "c3c21362bffbc5a131c28177c86c32182317b5549d538ce233a4a09b371430fb";

    fn path_error_name(error: PathError) -> &'static str {
        match error {
            PathError::NotOriginForm => "not-origin-form",
            PathError::BadEscape => "bad-escape",
            PathError::EncodedSeparator => "encoded-separator",
            PathError::NotUtf8 => "not-utf8",
            PathError::ControlChar => "control-char",
            PathError::DotSegment => "dot-segment",
            PathError::EmptySegment => "empty-segment",
            PathError::TooLong => "too-long",
        }
    }

    /// Fast paths must agree with the general implementations.
    #[test]
    fn the_fast_paths_agree_with_the_general_ones_they_skip() {
        use unicode_normalization::UnicodeNormalization;

        /// Reference implementation that sends non-IP names through IDNA.
        fn always_idna(host: &str) -> Result<String, HostError> {
            let host = host.trim();
            if host.is_empty() {
                return Err(HostError);
            }
            let host = host.strip_suffix('.').unwrap_or(host);
            if host.is_empty() {
                return Err(HostError);
            }
            let lower = host.to_ascii_lowercase();
            if lower
                .chars()
                .any(|c| c.is_whitespace() || (c as u32) < 0x20 || (c as u32) == 0x7f)
            {
                return Err(HostError);
            }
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

        // Structure first, then the awkward edges: empty labels, hyphens where
        // they are forbidden, digits, the length boundaries, uppercase, a
        // trailing root dot, IP literals, and A-labels both valid and not.
        let mut hosts: Vec<String> = vec![
            "example.com",
            "EXAMPLE.COM",
            "example.com.",
            "a.b.c.d.e.f",
            "x",
            "0",
            "9a",
            "a-b.example",
            "-a.example",
            "a-.example",
            "a--b.example",
            "a..b",
            ".a",
            "a.",
            "xn--bcher-kva.example",
            "xn--.example",
            "xn--a.example",
            "xn--zckzah",
            "XN--BCHER-KVA.EXAMPLE",
            "b\u{fc}cher.example",
            "\u{5317}\u{4eac}.example",
            "127.0.0.1",
            "::1",
            "0:0:0:0:0:0:0:1",
            "255.255.255.255",
            "1.2.3",
            "localhost",
            "under_score.example",
            "sp ace.example",
            "tab\tx.example",
            "a*b.example",
            "a%2Eb.example",
            "a:b.example",
            "",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        hosts.push(format!("{}.example", "a".repeat(63)));
        hosts.push(format!("{}.example", "a".repeat(64)));
        hosts.push(format!("{}.com", vec!["a".repeat(50); 5].join(".")));

        for host in &hosts {
            assert_eq!(
                canonicalize_host_name(host),
                always_idna(host),
                "host {host:?} decided differently by the fast path"
            );
        }

        // And the path: NFC is skipped only for ASCII, so every ASCII path must
        // come out byte-identical to one that was normalized anyway.
        for path in [
            "/",
            "/a",
            "/a/b/c",
            "/a.b-c_d~e",
            "/%41%42",
            "/a%25b",
            "/trailing/",
            "/~user/file.txt",
            "/a+b/c=d",
            "/'quote'",
            "/(paren)",
            "/!bang",
        ] {
            let ours = canonicalize_path(path).expect(path);
            let normalized: String = ours.nfc().collect();
            assert_eq!(ours, normalized, "path {path:?} was not already NFC");
        }
    }

    #[test]
    fn borrowed_canonicalization_agrees_with_the_allocating_pipeline() {
        fn always_decode_and_normalize(raw: &str, max_bytes: u64) -> Result<String, PathError> {
            if raw.len() as u64 > max_bytes {
                return Err(PathError::TooLong);
            }
            if !raw.starts_with('/') {
                return Err(PathError::NotOriginForm);
            }

            let bytes = raw.as_bytes();
            let mut decoded = Vec::with_capacity(bytes.len());
            let mut i = 0;
            while i < bytes.len() {
                let b = bytes[i];
                if b == b'%' {
                    if i + 2 >= bytes.len() {
                        return Err(PathError::BadEscape);
                    }
                    let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
                    else {
                        return Err(PathError::BadEscape);
                    };
                    let value = hi << 4 | lo;
                    if value == b'/' || value == b'\\' {
                        return Err(PathError::EncodedSeparator);
                    }
                    decoded.push(value);
                    i += 3;
                } else if b == b'\\' {
                    return Err(PathError::EncodedSeparator);
                } else {
                    decoded.push(b);
                    i += 1;
                }
            }

            let decoded = String::from_utf8(decoded).map_err(|_| PathError::NotUtf8)?;
            if decoded
                .chars()
                .any(|c| (c as u32) < 0x20 || (c as u32) == 0x7f)
            {
                return Err(PathError::ControlChar);
            }
            let normalized: String = decoded.nfc().collect();
            if normalized == "/" {
                return Ok("/".to_string());
            }
            let body = &normalized[1..];
            let trailing_slash = body.ends_with('/');
            let mut segments = body.split('/').peekable();
            while let Some(segment) = segments.next() {
                if segment.is_empty() && trailing_slash && segments.peek().is_none() {
                    continue;
                }
                if segment.is_empty() {
                    return Err(PathError::EmptySegment);
                }
                if segment == "." || segment == ".." {
                    return Err(PathError::DotSegment);
                }
            }
            Ok(normalized)
        }

        for (path, limit) in [
            ("/", 1),
            ("/ordinary/path", 4096),
            ("/trailing/", 4096),
            ("/%41%25", 4096),
            ("/caf\u{e9}", 4096),
            ("/cafe\u{301}", 4096),
            ("/%C3%A9", 4096),
            ("/%E2%28%A1", 4096),
            ("/%2f", 4096),
            ("/a//b", 4096),
            ("/../b", 4096),
            ("/control%00", 4096),
            ("/too-long", 3),
            ("relative", 4096),
        ] {
            assert_eq!(
                canonicalize_path_cow_with_limit(path, limit).map(Cow::into_owned),
                always_decode_and_normalize(path, limit),
                "path {path:?} differed from the allocating pipeline"
            );
        }

        assert!(matches!(
            canonicalize_path_cow_with_limit("/ordinary/path", 4096),
            Ok(Cow::Borrowed(_))
        ));
        assert!(matches!(
            canonicalize_path_cow_with_limit("/%41", 4096),
            Ok(Cow::Owned(_))
        ));

        for authority in [
            "example.com",
            "example.com.",
            "example.com:443",
            "[::1]:443",
            "EXAMPLE.COM",
            "xn--bcher-kva.example",
            "-bad.example",
            "bad..example",
        ] {
            let header = http::HeaderValue::from_str(authority).unwrap();
            assert_eq!(
                canonicalize_host_header(&header),
                canonicalize_host(authority),
                "authority {authority:?} differed from the owning parser"
            );
        }

        let header = http::HeaderValue::from_static("example.com.:443");
        let host = canonicalize_host_header(&header).unwrap();
        drop(header);
        assert_eq!(host.name, "example.com");
        assert!(host.name.reuses_http_storage());

        let path_and_query: http::uri::PathAndQuery = "/path?awkward=%25".parse().unwrap();
        let query = CanonicalString::path_and_query(path_and_query.clone(), 6..17);
        drop(path_and_query);
        assert_eq!(query, "awkward=%25");
        assert!(query.reuses_http_storage());

        assert_eq!(
            canonicalize_path_with_limit("/within", 7).as_deref(),
            Ok("/within")
        );
    }

    #[test]
    fn the_shared_vectors_are_the_file_both_projects_carry() {
        use sha2::{Digest, Sha256};
        assert_eq!(
            hex::encode(Sha256::digest(VECTORS.as_bytes())),
            VECTORS_SHA256,
            "canonical-vectors.json changed; update Haein's copy and both digests"
        );
    }

    #[test]
    fn matches_the_shared_canonicalization_vectors() {
        let doc: serde_json::Value = serde_json::from_str(VECTORS).unwrap();

        for case in doc["paths"].as_array().unwrap() {
            let input = case["in"].as_str().unwrap();
            match (case.get("ok"), case.get("err")) {
                (Some(expected), None) => assert_eq!(
                    canonicalize_path(input).as_deref(),
                    Ok(expected.as_str().unwrap()),
                    "path {input:?}"
                ),
                (None, Some(expected)) => assert_eq!(
                    canonicalize_path(input).map_err(path_error_name),
                    Err(expected.as_str().unwrap()),
                    "path {input:?}"
                ),
                _ => panic!("vector {input:?} must have exactly one of `ok` or `err`"),
            }
        }

        for case in doc["hosts"].as_array().unwrap() {
            let input = case["in"].as_str().unwrap();
            match case.get("err") {
                Some(_) => assert!(canonicalize_host(input).is_err(), "host {input:?}"),
                None => {
                    let host = canonicalize_host(input).expect(input);
                    assert_eq!(host.name, case["name"].as_str().unwrap(), "host {input:?}");
                    assert_eq!(
                        host.port,
                        case["port"].as_u64().map(|port| port as u16),
                        "host {input:?}"
                    );
                }
            }
        }
    }

    /// The property the `%` re-encoding in `proxy.rs` rests on.
    ///
    /// Naru sends Haein a canonical path with every `%` written `%25`, so that
    /// Haein's single decode pass yields the same string back. That only holds
    /// if a canonical path is a fixed point of the round trip — and if it ever
    /// stops holding, the re-encoding silently becomes a path rewrite.
    #[test]
    fn a_canonical_path_survives_the_round_trip_to_the_origin() {
        let doc: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
        for case in doc["paths"].as_array().unwrap() {
            let Some(canonical) = case.get("ok").and_then(|v| v.as_str()) else {
                continue;
            };
            let on_the_wire = canonical.replace('%', "%25");
            assert_eq!(
                canonicalize_path(&on_the_wire).as_deref(),
                Ok(canonical),
                "{canonical:?} did not survive being re-encoded and decoded again"
            );
        }
    }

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
