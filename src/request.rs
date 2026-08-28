//! The transport-independent request.
//!
//! Every listener — HTTP/1.1, HTTP/2, and later HTTP/3 — normalizes its wire
//! request into [`Request`] exactly once. Nothing downstream of this module
//! knows which protocol carried the request, which is what keeps adding a
//! transport from touching routing or proxying.

use crate::canonical::{
    CanonicalString, Host, PathError, canonicalize_host_header, canonicalize_path_cow_with_limit,
    canonicalize_uri_authority,
};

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
    pub query: Option<CanonicalString>,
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

    // More than one Host header is a request-smuggling primitive. Counted by
    // walking the iterator rather than collecting it: the answer is "is there a
    // second one", and a Vec to hold at most two references was an allocation
    // on every request.
    let mut host_values = parts.headers.get_all(http::header::HOST).iter();
    let first_host = host_values.next();
    if host_values.next().is_some() {
        return Err(RequestError::BadAuthority);
    }
    let host_header = first_host;
    let host_header_text = host_header
        .map(|value| value.to_str().map_err(|_| RequestError::BadAuthority))
        .transpose()?;
    let uri_authority = parts.uri.authority();

    // When both are present they must agree after canonicalization. Front and
    // back ends that disagree about the authority is the other half of the
    // smuggling primitive above.
    //
    // Canonicalized once, not three times: the old shape canonicalized the
    // authority, then the header, then the authority again to build the
    // result. Identical raw strings cannot canonicalize differently, so the
    // header is only put through it when it actually differs.
    let host = match (uri_authority, host_header.zip(host_header_text)) {
        (Some(a), Some(h)) => {
            let from_authority =
                canonicalize_uri_authority(a).map_err(|_| RequestError::BadAuthority)?;
            if a.as_str() != h.1 {
                let from_header =
                    canonicalize_host_header(h.0).map_err(|_| RequestError::BadAuthority)?;
                if from_authority != from_header {
                    return Err(RequestError::AuthorityMismatch);
                }
            }
            from_authority
        }
        (Some(one), None) => {
            canonicalize_uri_authority(one).map_err(|_| RequestError::BadAuthority)?
        }
        (None, Some((one, _))) => {
            canonicalize_host_header(one).map_err(|_| RequestError::BadAuthority)?
        }
        (None, None) => return Err(RequestError::BadAuthority),
    };

    let path_and_query = parts.uri.path_and_query();
    let target = path_and_query.map(|value| value.as_str()).unwrap_or("/");
    if target.len() as u64 > limits.max_target_bytes {
        return Err(RequestError::TooLong);
    }
    let (raw_path, query_range) = match target.split_once('?') {
        Some((path, query)) => (path, Some(path.len() + 1..path.len() + 1 + query.len())),
        None => (target, None),
    };
    // asterisk-form and authority-form are not valid origin-form targets.
    if raw_path == "*" || !raw_path.starts_with('/') {
        return Err(RequestError::BadPath);
    }
    let canonical_path = canonicalize_path_cow_with_limit(raw_path, limits.max_path_bytes)
        .map_err(|e| match e {
            PathError::TooLong => RequestError::TooLong,
            _ => RequestError::BadPath,
        })?;
    let path = canonical_path.into_owned();
    let query = query_range.map(|range| {
        CanonicalString::path_and_query(
            path_and_query
                .expect("a query is part of a path-and-query")
                .clone(),
            range,
        )
    });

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

    #[test]
    fn normalizes_target_and_authority() {
        let p = parts(
            http::Request::builder()
                .uri("/a/b?x=1")
                .header(http::header::HOST, "Example.COM"),
        );
        let request = normalize(&p, &limits()).unwrap();
        assert_eq!(request.path, "/a/b");
        assert_eq!(request.query.as_deref(), Some("x=1"));
        assert_eq!(request.host.name, "example.com");
    }

    #[test]
    fn borrowed_host_and_query_outlive_the_http_parts_that_owned_them() {
        let request = {
            let p = parts(
                http::Request::builder()
                    .uri("/already/canonical?quote=%22&slash=%2F")
                    .header(http::header::HOST, "borrowed.example"),
            );
            normalize(&p, &limits()).unwrap()
        };

        assert_eq!(request.host.name, "borrowed.example");
        assert_eq!(request.path, "/already/canonical");
        assert_eq!(request.query.as_deref(), Some("quote=%22&slash=%2F"));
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
            normalize(&p, &limits()).unwrap_err(),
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
            normalize(&p, &limits()).unwrap_err(),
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
        assert_eq!(normalize(&p, &limits()).unwrap().host.name, "a.example");
    }

    #[test]
    fn rejects_bad_paths_and_missing_authority() {
        let bad = parts(
            http::Request::builder()
                .uri("/a//b")
                .header(http::header::HOST, "a.example"),
        );
        assert_eq!(
            normalize(&bad, &limits()).unwrap_err(),
            RequestError::BadPath
        );

        let no_host = parts(http::Request::builder().uri("/"));
        assert_eq!(
            normalize(&no_host, &limits()).unwrap_err(),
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
            normalize(&p, &tight).unwrap_err(),
            RequestError::HeadersTooLarge
        );
    }
}
