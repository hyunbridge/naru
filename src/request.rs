//! The transport-independent request.
//!
//! Every listener — HTTP/1.1, HTTP/2, and later HTTP/3 — normalizes its wire
//! request into [`Request`] exactly once. Nothing downstream of this module
//! knows which protocol carried the request, which is what keeps adding a
//! transport from touching routing or proxying.

use crate::canonical::{canonicalize_host, canonicalize_path_with_limit, Host, PathError};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpVersion {
    Http10,
    Http11,
    Http2,
    Http3,
}

/// A normalized request.
#[derive(Debug, Clone)]
pub struct Request {
    pub method: http::Method,
    pub version: HttpVersion,
    pub host: Host,
    /// Canonical path: leading slash, NFC, single slashes, no dot segments.
    pub path: String,
    /// Raw query string without the leading `?`, if present.
    pub query: Option<String>,
    /// Socket peer address. The L4 load balancer preserves the source IP, so
    /// this is the true client address; forwarded-IP headers are never trusted.
    pub peer: IpAddr,
}

impl Request {
    /// Safe methods are the only ones eligible to answer a challenge.
    pub fn is_safe(&self) -> bool {
        self.method == http::Method::GET || self.method == http::Method::HEAD
    }
}

impl HttpVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            HttpVersion::Http10 => "1.0",
            HttpVersion::Http11 => "1.1",
            HttpVersion::Http2 => "2",
            HttpVersion::Http3 => "3",
        }
    }
}

/// Why a request was rejected before routing.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RequestError {
    #[error("invalid authority")]
    BadAuthority,
    #[error("authority and Host header disagree")]
    AuthorityMismatch,
    #[error("invalid path")]
    BadPath,
    #[error("request target too long")]
    TooLong,
    #[error("request headers exceed configured limits")]
    HeadersTooLarge,
}

impl RequestError {
    pub fn status(&self) -> u16 {
        match self {
            RequestError::TooLong => 414,
            RequestError::HeadersTooLarge => 431,
            _ => 400,
        }
    }
}

/// Bounds applied while normalizing. Kept separate from the full config so
/// normalization stays callable from tests without building an environment.
#[derive(Debug, Clone, Copy)]
pub struct RequestLimits {
    pub max_target_bytes: u64,
    pub max_path_bytes: u64,
    pub max_headers: u64,
    pub max_header_bytes: u64,
}

/// Normalize a request from `http` crate parts.
///
/// Taking [`http::request::Parts`] rather than a hyper request is deliberate:
/// `hyper::Request` *is* `http::Request`, and the HTTP/3 stack produces the
/// same `http` types, so a third transport reuses this unchanged.
pub fn normalize(
    parts: &http::request::Parts,
    peer: IpAddr,
    limits: &RequestLimits,
) -> Result<Request, RequestError> {
    if parts.headers.len() as u64 > limits.max_headers {
        return Err(RequestError::HeadersTooLarge);
    }
    let header_bytes = parts
        .headers
        .iter()
        .try_fold(0u64, |total, (name, value)| {
            total
                .checked_add(name.as_str().len() as u64)
                .and_then(|n| n.checked_add(value.as_bytes().len() as u64))
        })
        .ok_or(RequestError::HeadersTooLarge)?;
    if header_bytes > limits.max_header_bytes {
        return Err(RequestError::HeadersTooLarge);
    }

    // More than one Host header is a request-smuggling primitive.
    let host_values: Vec<_> = parts.headers.get_all(http::header::HOST).iter().collect();
    if host_values.len() > 1 {
        return Err(RequestError::BadAuthority);
    }
    let host_header = host_values
        .first()
        .map(|v| v.to_str().map_err(|_| RequestError::BadAuthority))
        .transpose()?;
    let uri_authority = parts.uri.authority().map(|a| a.as_str());

    // When both are present they must agree after canonicalization. Front and
    // back ends that disagree about the authority is the other half of the
    // smuggling primitive above.
    if let (Some(a), Some(h)) = (uri_authority, host_header) {
        let a = canonicalize_host(a).map_err(|_| RequestError::BadAuthority)?;
        let h = canonicalize_host(h).map_err(|_| RequestError::BadAuthority)?;
        if a != h {
            return Err(RequestError::AuthorityMismatch);
        }
    }

    let authority = uri_authority
        .or(host_header)
        .ok_or(RequestError::BadAuthority)?;
    let host = canonicalize_host(authority).map_err(|_| RequestError::BadAuthority)?;

    let target = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    if target.len() as u64 > limits.max_target_bytes {
        return Err(RequestError::TooLong);
    }
    let (raw_path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q.to_string())),
        None => (target, None),
    };
    // asterisk-form and authority-form are not valid origin-form targets.
    if raw_path == "*" || !raw_path.starts_with('/') {
        return Err(RequestError::BadPath);
    }
    let path =
        canonicalize_path_with_limit(raw_path, limits.max_path_bytes).map_err(|e| match e {
            PathError::TooLong => RequestError::TooLong,
            _ => RequestError::BadPath,
        })?;

    Ok(Request {
        method: parts.method.clone(),
        version: match parts.version {
            http::Version::HTTP_10 => HttpVersion::Http10,
            http::Version::HTTP_2 => HttpVersion::Http2,
            http::Version::HTTP_3 => HttpVersion::Http3,
            _ => HttpVersion::Http11,
        },
        host,
        path,
        query,
        peer,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> RequestLimits {
        RequestLimits {
            max_target_bytes: 8192,
            max_path_bytes: 4096,
            max_headers: 100,
            max_header_bytes: 16384,
        }
    }

    fn parts(builder: http::request::Builder) -> http::request::Parts {
        builder.body(()).unwrap().into_parts().0
    }

    fn peer() -> IpAddr {
        "203.0.113.9".parse().unwrap()
    }

    #[test]
    fn normalizes_target_and_authority() {
        let p = parts(
            http::Request::builder()
                .uri("/a/b?x=1")
                .header(http::header::HOST, "Example.COM"),
        );
        let request = normalize(&p, peer(), &limits()).unwrap();
        assert_eq!(request.path, "/a/b");
        assert_eq!(request.query.as_deref(), Some("x=1"));
        assert_eq!(request.host.name, "example.com");
    }

    #[test]
    fn rejects_duplicate_host_headers() {
        let p = parts(
            http::Request::builder()
                .uri("/")
                .header(http::header::HOST, "a.example")
                .header(http::header::HOST, "b.example"),
        );
        assert_eq!(
            normalize(&p, peer(), &limits()).unwrap_err(),
            RequestError::BadAuthority
        );
    }

    #[test]
    fn rejects_authority_disagreeing_with_host_header() {
        let p = parts(
            http::Request::builder()
                .uri("https://a.example/path")
                .header(http::header::HOST, "b.example"),
        );
        assert_eq!(
            normalize(&p, peer(), &limits()).unwrap_err(),
            RequestError::AuthorityMismatch
        );
    }

    #[test]
    fn accepts_authority_agreeing_with_host_header() {
        let p = parts(
            http::Request::builder()
                .uri("https://a.example/path")
                .header(http::header::HOST, "A.EXAMPLE."),
        );
        assert_eq!(
            normalize(&p, peer(), &limits()).unwrap().host.name,
            "a.example"
        );
    }

    #[test]
    fn rejects_bad_paths_and_missing_authority() {
        let bad = parts(
            http::Request::builder()
                .uri("/a//b")
                .header(http::header::HOST, "a.example"),
        );
        assert_eq!(
            normalize(&bad, peer(), &limits()).unwrap_err(),
            RequestError::BadPath
        );

        let no_host = parts(http::Request::builder().uri("/"));
        assert_eq!(
            normalize(&no_host, peer(), &limits()).unwrap_err(),
            RequestError::BadAuthority
        );
    }

    #[test]
    fn rejects_oversized_headers() {
        let p = parts(
            http::Request::builder()
                .uri("/")
                .header(http::header::HOST, "a.example")
                .header("x-big", "v".repeat(64)),
        );
        let tight = RequestLimits {
            max_header_bytes: 16,
            ..limits()
        };
        assert_eq!(
            normalize(&p, peer(), &tight).unwrap_err(),
            RequestError::HeadersTooLarge
        );
    }
}
