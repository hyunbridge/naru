//! Bounded, SSRF-resistant upstream forwarding.

use crate::request::Request;
use crate::route::Upstream;
use futures_util::StreamExt;
use http::header::{self, HeaderMap, HeaderName};
use http_body_util::BodyExt;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How many idle connections to keep per upstream. Reverse proxying is the
/// whole workload here, so a pool sized for occasional use would mean a fresh
/// TCP and TLS handshake on most requests.
const POOL_MAX_IDLE_PER_HOST: usize = 64;
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a resolved address set is reused.
// ponytail: fixed TTL, not the record's own. `lookup_host` does not expose TTLs;
// swap in hickory-resolver if upstreams start relying on short-TTL failover.
const DNS_TTL: Duration = Duration::from_secs(30);

#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    #[error("upstream URL is not an absolute https URL")]
    BadUrl,
    #[error("upstream resolves only to prohibited addresses")]
    ProhibitedAddress,
    #[error("request body is too large")]
    BodyTooLarge,
    #[error("upstream response headers exceed configured limits")]
    ResponseHeadersTooLarge,
    #[error("upstream timed out")]
    Timeout,
    #[error("could not connect to upstream: {0}")]
    Connect(String),
    #[error("request body failed mid-stream: {0}")]
    RequestBody(String),
    #[error("upstream response was unreadable: {0}")]
    Response(String),
    #[error("upstream request failed: {0}")]
    Upstream(String),
}

impl ProxyError {
    pub fn status(&self) -> u16 {
        match self {
            ProxyError::BodyTooLarge => 413,
            ProxyError::Timeout => 504,
            _ => 502,
        }
    }

    /// A stable token for logs. Most of these are 502 to the client on purpose
    /// — an origin's problems are not the client's business — but an operator
    /// reading the log needs to tell a blocked address from a refused
    /// connection from an origin that answered with garbage, and the status
    /// alone cannot. Kept greppable: do not reword these to match the
    /// `Display` text, which is prose and may change.
    pub fn kind(&self) -> &'static str {
        match self {
            ProxyError::BadUrl => "bad_url",
            ProxyError::ProhibitedAddress => "prohibited_address",
            ProxyError::BodyTooLarge => "body_too_large",
            ProxyError::ResponseHeadersTooLarge => "response_headers_too_large",
            ProxyError::Timeout => "timeout",
            ProxyError::Connect(_) => "connect",
            ProxyError::RequestBody(_) => "request_body",
            ProxyError::Response(_) => "response",
            ProxyError::Upstream(_) => "upstream",
        }
    }
}

/// Sort one `reqwest` failure into the variant an operator can act on.
///
/// The resolver refuses a private address by returning `PermissionDenied`,
/// which reaches here wrapped as an ordinary connect failure. Recovering it is
/// worth the chain walk: "someone pointed an upstream at 169.254.169.254" and
/// "the origin is down" are the same 502 and want opposite responses.
fn classify(error: &reqwest::Error) -> ProxyError {
    if error.is_timeout() {
        ProxyError::Timeout
    } else if error.is_connect() {
        if refused_by_resolver(error) {
            ProxyError::ProhibitedAddress
        } else {
            ProxyError::Connect(error.to_string())
        }
    } else if error.is_body() {
        ProxyError::RequestBody(error.to_string())
    } else if error.is_decode() {
        ProxyError::Response(error.to_string())
    } else {
        ProxyError::Upstream(error.to_string())
    }
}

fn refused_by_resolver(error: &(dyn std::error::Error + 'static)) -> bool {
    std::iter::successors(Some(error), |error| error.source()).any(|error| {
        error
            .downcast_ref::<std::io::Error>()
            .is_some_and(|error| error.kind() == std::io::ErrorKind::PermissionDenied)
    })
}

/// A resolver that only ever hands the connector public addresses.
///
/// Filtering here rather than when an upstream is registered is the point:
/// validating a hostname up front is defeated by DNS rebinding, because the
/// operator of that name controls what it resolves to later. This runs at the
/// moment the connection is made, so there is no window between check and use.
type DnsCache = Arc<Mutex<HashMap<String, (Instant, Vec<SocketAddr>)>>>;

struct PublicDnsResolver {
    cache: DnsCache,
}

impl PublicDnsResolver {
    fn new() -> Self {
        PublicDnsResolver {
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

fn cached(cache: &DnsCache, host: &str) -> Option<Vec<SocketAddr>> {
    let mut cache = cache.lock().unwrap();
    match cache.get(host) {
        Some((at, addresses)) if at.elapsed() < DNS_TTL => Some(addresses.clone()),
        Some(_) => {
            cache.remove(host);
            None
        }
        None => None,
    }
}

fn store(cache: &DnsCache, host: String, addresses: Vec<SocketAddr>) {
    let mut cache = cache.lock().unwrap();
    // Bound the cache; the working set is the upstream count, which is small.
    if cache.len() > 4096 {
        cache.clear();
    }
    cache.insert(host, (Instant::now(), addresses));
}

impl reqwest::dns::Resolve for PublicDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        let cache = Arc::clone(&self.cache);
        Box::pin(async move {
            if let Some(addresses) = cached(&cache, &host) {
                return Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs);
            }
            let addresses = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|address| is_public_address(address.ip()))
                .collect::<Vec<SocketAddr>>();
            if addresses.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "upstream resolves only to prohibited addresses",
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            store(&cache, host, addresses.clone());
            Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

pub fn client() -> reqwest::Client {
    // reqwest takes rustls without a provider of its own, so it reads the
    // process default — and panics with "No provider set" if there is none.
    // `main` installs one, but depending on that is depending on call order:
    // under `cargo test` there is no `main`, and whether this worked came down
    // to which test happened to run first. Already installed is the common
    // case and the error for it is the one thing being discarded here.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    reqwest::Client::builder()
        .no_proxy()
        // A redirect to a private address would walk straight around the
        // resolver guard, so upstream redirects are returned to the client.
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .pool_idle_timeout(POOL_IDLE_TIMEOUT)
        .pool_max_idle_per_host(POOL_MAX_IDLE_PER_HOST)
        .dns_resolver(Arc::new(PublicDnsResolver::new()))
        .build()
        .expect("static reverse-proxy client settings are valid")
}

/// Bounds applied to one forwarded exchange.
#[derive(Debug, Clone, Copy)]
pub struct ProxyLimits {
    pub max_body_bytes: u64,
    pub max_response_header_bytes: u64,
    pub max_response_headers: u64,
}

/// Forward one request upstream. The caller holds the upstream's concurrency
/// permit for as long as the response body streams.
pub async fn forward<B>(
    client: &reqwest::Client,
    body: B,
    headers: &HeaderMap,
    request: &Request,
    route: &crate::route::Route,
    limits: ProxyLimits,
) -> Result<reqwest::Response, ProxyError>
where
    B: hyper::body::Body<Data = bytes::Bytes> + Send + 'static,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let upstream = route.upstream.as_ref();
    let max_body_bytes = limits.max_body_bytes;
    if headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .is_some_and(|size| size > max_body_bytes)
    {
        return Err(ProxyError::BodyTooLarge);
    }

    let url = upstream_url(
        upstream,
        route.matcher.prefix(),
        &request.path,
        request.query.as_deref(),
    )?;
    validate_upstream_host(&url)?;

    let nominated = connection_nominated_headers(headers);
    let mut headers = headers
        .iter()
        .filter(|(name, _)| {
            !is_hop_by_hop(name)
                && !nominated.contains(*name)
                && *name != header::HOST
                && !is_forwarding_header(name)
        })
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect::<HeaderMap>();
    crate::apply_header_mutations(&mut headers, &route.request_headers);
    let mut outbound = client
        .request(request.method.clone(), url)
        .timeout(upstream.timeout);
    for (name, value) in &headers {
        outbound = outbound.header(name, value);
    }

    let client_authority = request.host.authority();
    if upstream.preserve_host {
        outbound = outbound.header(header::HOST, &client_authority);
    }
    // Forwarding headers are rewritten, never appended to: the client's own
    // values are attacker-controlled and must not reach the origin.
    outbound = outbound
        .header("x-forwarded-for", request.peer.to_string())
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", client_authority)
        .header("via", "1.1 naru");

    let oversized = Arc::new(AtomicBool::new(false));
    let tripped = Arc::clone(&oversized);
    let mut received = 0u64;
    let bounded = body.into_data_stream().map(move |result| {
        let bytes = result.map_err(std::io::Error::other)?;
        received = received.saturating_add(bytes.len() as u64);
        if received > max_body_bytes {
            tripped.store(true, Ordering::SeqCst);
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "request body exceeds configured limit",
            ))
        } else {
            Ok(bytes)
        }
    });

    let response = outbound
        .body(reqwest::Body::wrap_stream(bounded))
        .send()
        .await
        .map_err(|error| {
            if oversized.load(Ordering::SeqCst) {
                ProxyError::BodyTooLarge
            } else {
                classify(&error)
            }
        })?;

    let header_bytes = response
        .headers()
        .iter()
        .try_fold(0u64, |total, (name, value)| {
            total
                .checked_add(name.as_str().len() as u64)
                .and_then(|size| size.checked_add(value.as_bytes().len() as u64))
        });
    if response.headers().len() as u64 > limits.max_response_headers
        || header_bytes.is_none_or(|size| size > limits.max_response_header_bytes)
    {
        return Err(ProxyError::ResponseHeadersTooLarge);
    }
    Ok(response)
}

fn validate_upstream_host(url: &url::Url) -> Result<(), ProxyError> {
    match url.host().ok_or(ProxyError::BadUrl)? {
        url::Host::Ipv4(address) if !is_public_v4(address) => Err(ProxyError::ProhibitedAddress),
        url::Host::Ipv6(address) if !is_public_v6(address) => Err(ProxyError::ProhibitedAddress),
        _ => Ok(()),
    }
}

/// Build the upstream URL: the upstream's base path, then the request path with
/// the matched prefix optionally removed.
pub fn upstream_url(
    upstream: &Upstream,
    matched_prefix: &str,
    request_path: &str,
    query: Option<&str>,
) -> Result<url::Url, ProxyError> {
    let mut url = upstream.url.clone();
    if url.scheme() != "https" || url.host_str().is_none() {
        return Err(ProxyError::BadUrl);
    }

    let forwarded = if upstream.strip_prefix && !matched_prefix.is_empty() {
        request_path
            .strip_prefix(matched_prefix)
            .filter(|rest| rest.is_empty() || rest.starts_with('/'))
            .unwrap_or(request_path)
    } else {
        request_path
    };
    let forwarded = if forwarded.is_empty() { "/" } else { forwarded };
    // The request path was decoded exactly once during canonicalization, and
    // `set_path` does not escape '%'. Without this, a canonical path holding a
    // literal percent is decoded a *second* time at the origin: naru's single
    // segment "%2F..%2F" arrives there as "//..//", which is precisely the
    // cross-layer disagreement canonicalization exists to prevent. The
    // upstream's own base path is configuration already in wire form, so it is
    // left alone.
    let forwarded = forwarded.replace('%', "%25");

    let base = url.path().trim_end_matches('/');
    let joined = if base.is_empty() {
        forwarded
    } else if forwarded == "/" {
        format!("{base}/")
    } else {
        format!("{base}{forwarded}")
    };
    url.set_path(&joined);
    url.set_query(query);
    Ok(url)
}

/// Response headers safe to relay: hop-by-hop, `Connection`-nominated, and
/// server-owned headers are dropped so the origin cannot dictate them.
pub fn filtered_response_headers(headers: &HeaderMap) -> Vec<(HeaderName, http::HeaderValue)> {
    let nominated = connection_nominated_headers(headers);
    headers
        .iter()
        .filter(|(name, _)| {
            !is_hop_by_hop(name)
                && !is_server_owned_response_header(name)
                && !nominated.contains(*name)
        })
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

fn connection_nominated_headers(headers: &HeaderMap) -> HashSet<HeaderName> {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect()
}

pub(crate) fn is_forwarding_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "forwarded" | "via" | "x-real-ip" | "true-client-ip" | "cf-connecting-ip"
    ) || name.as_str().starts_with("x-forwarded-")
}

pub(crate) fn is_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

/// Headers this edge owns. `alt-svc` is here because the origin advertising its
/// own HTTP/3 endpoint would send clients somewhere other than this edge.
fn is_server_owned_response_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "server" | "date" | "alt-svc" | "strict-transport-security"
    )
}

fn is_public_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => is_public_v6(ip),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        // 169.254.0.0/16 — cloud instance metadata lives here.
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || octets[0] == 0
        || octets[0] >= 240
        // 100.64.0.0/10 carrier-grade NAT
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        // 192.0.0.0/24 IETF protocol assignments
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        // 198.18.0.0/15 benchmarking
        || (octets[0] == 198 && (18..=19).contains(&octets[1])))
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_v4(v4);
    }
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || segments[0] == 0
        || (segments[0] == 0x0100 && segments[1..4].iter().all(|segment| *segment == 0))
        || segments[0] == 0x5f00
        // 64:ff9b::/96 and 64:ff9b:1::/48 NAT64 — these embed IPv4 addresses.
        || (segments[0] == 0x0064 && segments[1] == 0xff9b)
        || (segments[0] & 0xfe00) == 0xfc00
        || (segments[0] & 0xffc0) == 0xfe80
        || (segments[0] & 0xffc0) == 0xfec0
        || (segments[0] == 0x2001 && segments[1] < 0x0200)
        || (segments[0] == 0x2001 && segments[1] == 0x0db8)
        || segments[0] == 0x2002
        || (segments[0] == 0x3fff && segments[1] < 0x1000))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn upstream(url: &str, strip_prefix: bool) -> Upstream {
        Upstream::new(
            url::Url::parse(url).unwrap(),
            strip_prefix,
            false,
            Duration::from_secs(30),
            8,
        )
    }

    #[test]
    fn builds_path_and_whole_domain_targets() {
        assert_eq!(
            upstream_url(
                &upstream("https://origin.example/v1", true),
                "/api",
                "/api/users",
                Some("page=2")
            )
            .unwrap()
            .as_str(),
            "https://origin.example/v1/users?page=2"
        );
        assert_eq!(
            upstream_url(
                &upstream("https://origin.example", false),
                "",
                "/anything/here",
                None
            )
            .unwrap()
            .as_str(),
            "https://origin.example/anything/here"
        );
        // Stripping the whole path leaves a root request, not an empty one.
        assert_eq!(
            upstream_url(
                &upstream("https://origin.example", true),
                "/api",
                "/api",
                None
            )
            .unwrap()
            .as_str(),
            "https://origin.example/"
        );
    }

    /// naru matched "%2F..%2F" as one literal segment. Forwarding it raw would
    /// let the origin decode it again and read "//..//" — a traversal naru's
    /// own routing never saw.
    #[test]
    fn a_literal_percent_is_re_escaped_for_the_upstream() {
        assert_eq!(
            upstream_url(
                &upstream("https://origin.example", false),
                "",
                "/x/%2F..%2F",
                None
            )
            .unwrap()
            .as_str(),
            "https://origin.example/x/%252F..%252F"
        );
        // The upstream's configured base path is already in wire form.
        assert_eq!(
            upstream_url(
                &upstream("https://origin.example/v1%20x", false),
                "",
                "/a",
                None
            )
            .unwrap()
            .as_str(),
            "https://origin.example/v1%20x/a"
        );
    }

    #[test]
    fn blocks_non_public_networks() {
        for address in [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "192.168.1.1",
            "100.64.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::1",
            "100::",
            "5f00::1",
        ] {
            assert!(!is_public_address(address.parse().unwrap()), "{address}");
        }
        assert!(is_public_address("1.1.1.1".parse().unwrap()));
        assert!(is_public_address("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn blocks_private_ip_literals_after_url_canonicalization() {
        for target in [
            "https://127.0.0.1/",
            "https://2130706433/",
            "https://[::1]/",
            "https://[::ffff:127.0.0.1]/",
        ] {
            let url = url::Url::parse(target).unwrap();
            assert!(
                matches!(
                    validate_upstream_host(&url),
                    Err(ProxyError::ProhibitedAddress)
                ),
                "{target}"
            );
        }
    }

    #[test]
    fn recovers_the_resolver_refusal_from_a_wrapped_connect_error() {
        #[derive(Debug)]
        struct Wrapped(Box<dyn std::error::Error + Send + Sync>);
        impl std::fmt::Display for Wrapped {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "connect")
            }
        }
        impl std::error::Error for Wrapped {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(self.0.as_ref())
            }
        }

        let refused = Wrapped(Box::new(Wrapped(Box::new(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "upstream resolves only to prohibited addresses",
        )))));
        assert!(refused_by_resolver(&refused));

        let down = Wrapped(Box::new(std::io::Error::from(
            std::io::ErrorKind::ConnectionRefused,
        )));
        assert!(!refused_by_resolver(&down));
    }

    #[test]
    fn removes_hop_by_hop_nominated_and_server_owned_response_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONNECTION, "x-remove".parse().unwrap());
        headers.insert("x-remove", "secret".parse().unwrap());
        headers.insert(header::SERVER, "origin".parse().unwrap());
        headers.insert("alt-svc", "h3=\":443\"".parse().unwrap());
        headers.insert("x-keep", "yes".parse().unwrap());
        let filtered = filtered_response_headers(&headers);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].0, "x-keep");
    }
}
