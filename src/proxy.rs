//! Bounded, SSRF-resistant upstream forwarding.

use crate::request::Request;
use crate::route::Upstream;
use futures_util::StreamExt;
use http::header::HeaderName;
use http::header::{self, HeaderMap};
use http::uri::PathAndQuery;
use http_body_util::{BodyExt, Empty, combinators::UnsyncBoxBody};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::connect::dns::Name;
use hyper_util::client::legacy::{Client, Error as ClientError};
use hyper_util::rt::{TokioExecutor, TokioTimer};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use std::collections::HashMap;
use std::error::Error as StdError;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tower_service::Service;

/// How many idle connections to keep per upstream. Reverse proxying is the
/// whole workload here, so a pool sized for occasional use would mean a fresh
/// TCP and TLS handshake on most requests.
const POOL_MAX_IDLE_PER_HOST: usize = 64;
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

const VIA: HeaderName = HeaderName::from_static("via");
const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");

/// How long a resolved address set is reused.
// This is a fixed TTL, not the record's own. `lookup_host` does not expose TTLs;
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

/// Sort one client failure into the variant an operator can act on.
///
/// The resolver refuses a private address by returning `PermissionDenied`,
/// which reaches here wrapped as an ordinary connect failure. Recovering it is
/// worth the chain walk: "someone pointed an upstream at 169.254.169.254" and
/// "the origin is down" are the same 502 and want opposite responses.
fn classify(error: &ClientError) -> ProxyError {
    classify_error(error, error.is_connect())
}

fn classify_error(error: &(dyn StdError + 'static), connect: bool) -> ProxyError {
    if timed_out(error) {
        ProxyError::Timeout
    } else if connect {
        if refused_by_resolver(error) {
            ProxyError::ProhibitedAddress
        } else {
            ProxyError::Connect(error.to_string())
        }
    } else if caused_by::<RequestBodyFailure>(error).is_some() {
        ProxyError::RequestBody(error.to_string())
    } else if caused_by::<hyper::Error>(error)
        .is_some_and(|error| error.is_parse() || error.is_incomplete_message())
    {
        ProxyError::Response(error.to_string())
    } else {
        ProxyError::Upstream(error.to_string())
    }
}

fn caused_by<'a, E: StdError + 'static>(mut error: &'a (dyn StdError + 'static)) -> Option<&'a E> {
    loop {
        if let Some(error) = error.downcast_ref() {
            return Some(error);
        }
        error = error.source()?;
    }
}

fn timed_out(mut error: &(dyn StdError + 'static)) -> bool {
    loop {
        if error
            .downcast_ref::<std::io::Error>()
            .is_some_and(|error| error.kind() == std::io::ErrorKind::TimedOut)
            || error
                .downcast_ref::<hyper::Error>()
                .is_some_and(hyper::Error::is_timeout)
        {
            return true;
        }
        let Some(source) = error.source() else {
            return false;
        };
        error = source;
    }
}

fn refused_by_resolver(mut error: &(dyn std::error::Error + 'static)) -> bool {
    loop {
        if error
            .downcast_ref::<std::io::Error>()
            .is_some_and(|error| error.kind() == std::io::ErrorKind::PermissionDenied)
        {
            return true;
        }
        let Some(source) = error.source() else {
            return false;
        };
        error = source;
    }
}

/// A resolver that only ever hands the connector public addresses.
///
/// Filtering here rather than when an upstream is registered is the point:
/// validating a hostname up front is defeated by DNS rebinding, because the
/// operator of that name controls what it resolves to later. This runs at the
/// moment the connection is made, so there is no window between check and use.
type DnsCache = Arc<Mutex<HashMap<String, (Instant, Vec<SocketAddr>)>>>;

#[derive(Clone)]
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

impl PublicDnsResolver {
    async fn resolve(&self, host: String) -> std::io::Result<std::vec::IntoIter<SocketAddr>> {
        if let Some(addresses) = cached(&self.cache, &host) {
            return Ok(addresses.into_iter());
        }
        let addresses = tokio::net::lookup_host((host.as_str(), 0))
            .await?
            .filter(|address| is_public_address(address.ip()))
            .collect::<Vec<SocketAddr>>();
        if addresses.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "upstream resolves only to prohibited addresses",
            ));
        }
        store(&self.cache, host, addresses.clone());
        Ok(addresses.into_iter())
    }
}

#[derive(Clone)]
enum Resolver {
    Public(PublicDnsResolver),
    Plain,
}

impl Service<Name> for Resolver {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = std::io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: Name) -> Self::Future {
        let host = name.as_str().to_string();
        match self {
            Resolver::Public(resolver) => {
                let resolver = resolver.clone();
                Box::pin(async move { resolver.resolve(host).await })
            }
            Resolver::Plain => Box::pin(async move {
                tokio::net::lookup_host((host.as_str(), 0))
                    .await
                    .map(Iterator::collect::<Vec<_>>)
                    .map(Vec::into_iter)
            }),
        }
    }
}

/// The two clients an edge forwards with, and the rule for choosing one.
///
/// Separate clients rather than one client and a per-request bypass: the
/// address filter lives in the connector, so there is no way to disarm it for
/// one request without disarming it for the pool. Keeping the guarded client
/// unmodified means the default path is exactly what it was, and an upstream
/// reaches the unguarded one only by carrying an `internal` flag an
/// administrator wrote.
pub struct Clients {
    public: HyperClient,
    internal: HyperClient,
}

type BoxError = Box<dyn StdError + Send + Sync>;
type Connector = HttpsConnector<HttpConnector<Resolver>>;
type HyperClient = Client<Connector, ProxyBody>;

impl Clients {
    pub fn new() -> Clients {
        // Tests have no startup path, and connector construction must not depend
        // on which test happened to install the process provider first.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        Clients {
            public: build(Resolver::Public(PublicDnsResolver::new()), false),
            internal: build(Resolver::Plain, true),
        }
    }

    fn for_upstream(&self, upstream: &Upstream) -> &HyperClient {
        if upstream.internal {
            &self.internal
        } else {
            &self.public
        }
    }
}

impl Default for Clients {
    fn default() -> Clients {
        Clients::new()
    }
}

fn build(resolver: Resolver, internal: bool) -> HyperClient {
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut http = HttpConnector::new_with_resolver(resolver);
    http.enforce_http(false);
    http.set_connect_timeout(Some(CONNECT_TIMEOUT));
    let connector = HttpsConnectorBuilder::new().with_tls_config(tls);
    let connector = if internal {
        connector.https_or_http()
    } else {
        connector.https_only()
    }
    .enable_http1()
    .enable_http2()
    .wrap_connector(http);

    let mut builder = Client::builder(TokioExecutor::new());
    builder
        // naru always writes Host after discarding the client's value. Hyper's
        // fallback would only hash the map again to find it already present.
        .set_host(false)
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(POOL_IDLE_TIMEOUT)
        .pool_max_idle_per_host(POOL_MAX_IDLE_PER_HOST)
        // Hyper's client defaults are sized for a client that is not also a
        // server: 5 MiB of connection window, 2 MiB per stream, and 1 MiB of
        // send buffer per stream. An origin response lands on the same box
        // already holding the downstream connection that asked for it, so the
        // upstream side gets the same window the listener hands out.
        .http2_initial_connection_window_size(crate::listen::H2_FLOW_CONTROL_WINDOW)
        .http2_initial_stream_window_size(crate::listen::H2_FLOW_CONTROL_WINDOW)
        .http2_max_send_buf_size(H2_MAX_SEND_BUF);
    // Hyper returns redirects as ordinary responses and never follows them.
    builder.build(connector)
}

/// Outbound buffering per upstream HTTP/2 stream, against hyper's 1 MiB.
const H2_MAX_SEND_BUF: usize = 64 * 1024;

/// Bounds applied to one forwarded exchange.
#[derive(Debug, Clone, Copy)]
pub struct ProxyLimits {
    pub max_body_bytes: u64,
    pub max_response_header_bytes: u64,
    pub max_response_headers: u64,
}

#[derive(Default)]
struct ProxyBody {
    inner: Option<UnsyncBoxBody<bytes::Bytes, BoxError>>,
}

impl ProxyBody {
    fn streaming<B>(body: B) -> Self
    where
        B: Body<Data = bytes::Bytes> + Send + 'static,
        B::Error: StdError + Send + Sync + 'static,
    {
        let body = body
            .map_err(|error| Box::new(RequestBodyFailure(error.to_string())) as BoxError)
            .boxed_unsync();
        ProxyBody { inner: Some(body) }
    }
}

impl Body for ProxyBody {
    type Data = bytes::Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.inner
            .as_mut()
            .map_or(Poll::Ready(None), |body| Pin::new(body).poll_frame(cx))
    }

    fn is_end_stream(&self) -> bool {
        self.inner.as_ref().is_none_or(Body::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        self.inner
            .as_ref()
            .map_or_else(|| Empty::<bytes::Bytes>::new().size_hint(), Body::size_hint)
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct RequestBodyFailure(String);

#[derive(Debug, thiserror::Error)]
#[error("upstream timed out")]
struct ResponseTimedOut;

pub(crate) struct DeadlineBody<B> {
    inner: B,
    timeout: Pin<Box<tokio::time::Sleep>>,
    timed_out: bool,
    _permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl<B> DeadlineBody<B> {
    fn new(inner: B, deadline: tokio::time::Instant) -> Self {
        DeadlineBody {
            inner,
            timeout: Box::pin(tokio::time::sleep_until(deadline)),
            timed_out: false,
            _permit: None,
        }
    }

    pub(crate) fn with_permit(mut self, permit: tokio::sync::OwnedSemaphorePermit) -> Self {
        self._permit = Some(permit);
        self
    }
}

impl<B> Body for DeadlineBody<B>
where
    B: Body<Data = bytes::Bytes> + Unpin,
    B::Error: StdError + Send + Sync + 'static,
{
    type Data = bytes::Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.timed_out {
            return Poll::Ready(None);
        }
        // The deadline is absolute, so it is checked before the data and not
        // only when there is none. An upstream that keeps a frame ready at
        // every poll would otherwise stream past the timeout indefinitely,
        // holding this response and its concurrency permit for as long as it
        // cared to. Polling the timer first also registers its waker, so a
        // body that goes quiet still wakes on the deadline.
        if self.timeout.as_mut().poll(cx).is_ready() {
            self.timed_out = true;
            return Poll::Ready(Some(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                ResponseTimedOut,
            ))));
        }
        loop {
            match Pin::new(&mut self.inner).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) if frame.is_data() => {
                    return Poll::Ready(Some(Ok(frame)));
                }
                // The old DataStream relay intentionally discarded trailers.
                // Keep that behavior while removing the adapter.
                Poll::Ready(Some(Ok(_))) => continue,
                Poll::Ready(Some(Err(error))) => {
                    return Poll::Ready(Some(Err(std::io::Error::other(error))));
                }
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.timed_out || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

pub(crate) type UpstreamBody = DeadlineBody<Incoming>;
pub(crate) type UpstreamResponse = http::Response<UpstreamBody>;

/// Forward one request upstream. The caller holds the upstream's concurrency
/// permit for as long as the response body streams.
pub async fn forward<B>(
    clients: &Clients,
    body: B,
    mut headers: HeaderMap,
    forwarded_for: http::HeaderValue,
    request: &Request,
    route: &crate::route::Route,
    limits: ProxyLimits,
) -> Result<UpstreamResponse, ProxyError>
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

    let uri = upstream_uri(
        upstream,
        route.matcher.prefix(),
        &request.path,
        request.query.as_deref(),
    )?;

    let original_host = filter_request_headers(&mut headers);
    crate::apply_header_mutations(&mut headers, &route.request_headers);

    let client_authority = request.host.authority();
    let client_authority = match original_host {
        Some(value) if value.as_bytes() == client_authority.as_bytes() => value,
        _ => http::HeaderValue::from_str(client_authority.as_ref())
            .map_err(|_| ProxyError::BadUrl)?,
    };
    headers.insert(
        header::HOST,
        if upstream.preserve_host {
            client_authority.clone()
        } else {
            upstream.authority_header.clone()
        },
    );
    // Forwarding headers are rewritten, never appended to: the client's own
    // values are attacker-controlled and must not reach the origin.
    headers.insert(X_FORWARDED_FOR, forwarded_for);
    headers.insert(X_FORWARDED_PROTO, http::HeaderValue::from_static("https"));
    headers.insert(X_FORWARDED_HOST, client_authority);
    headers.insert(VIA, http::HeaderValue::from_static("1.1 naru"));

    let mut outbound = http::Request::new(ProxyBody::default());
    *outbound.method_mut() = request.method.clone();
    *outbound.uri_mut() = uri;
    *outbound.headers_mut() = headers;

    // A request with no body needs none of the machinery below. Most proxied
    // requests are GETs, and each one was allocating an `Arc<AtomicBool>` and
    // building a three-layer stream adapter to bound a body that has no bytes
    // to bound. Decided from the body's own state rather than the method, so a
    // bodyless POST takes the same path and a chunked GET does not.
    let oversized = if body.is_end_stream() || body.size_hint().exact() == Some(0) {
        None
    } else {
        let oversized = Arc::new(AtomicBool::new(false));
        *outbound.body_mut() = bounded_body(body, max_body_bytes, Arc::clone(&oversized));
        Some(oversized)
    };

    let deadline = tokio::time::Instant::now() + upstream.timeout;
    let response =
        match tokio::time::timeout_at(deadline, clients.for_upstream(upstream).request(outbound))
            .await
        {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => {
                if oversized
                    .as_deref()
                    .is_some_and(|flag| flag.load(Ordering::SeqCst))
                {
                    return Err(ProxyError::BodyTooLarge);
                }
                return Err(classify(&error));
            }
            Err(_) => {
                return Err(
                    if oversized
                        .as_deref()
                        .is_some_and(|flag| flag.load(Ordering::SeqCst))
                    {
                        ProxyError::BodyTooLarge
                    } else {
                        ProxyError::Timeout
                    },
                );
            }
        };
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
    Ok(response.map(|body| UpstreamBody::new(body, deadline)))
}

fn bounded_body<B>(body: B, max_body_bytes: u64, tripped: Arc<AtomicBool>) -> ProxyBody
where
    B: Body<Data = bytes::Bytes> + Send + 'static,
    B::Error: StdError + Send + Sync + 'static,
{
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
    ProxyBody::streaming(http_body_util::StreamBody::new(
        bounded.map(|result| result.map(Frame::data)),
    ))
}

pub(crate) fn validate_upstream_host(url: &url::Url) -> Result<(), ProxyError> {
    match url.host().ok_or(ProxyError::BadUrl)? {
        url::Host::Ipv4(address) if !is_public_v4(address) => Err(ProxyError::ProhibitedAddress),
        url::Host::Ipv6(address) if !is_public_v6(address) => Err(ProxyError::ProhibitedAddress),
        _ => Ok(()),
    }
}

/// Characters a canonical path or an upstream target must not carry literally
/// once it goes back on the wire.
const WIRE_PATH: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'<')
    .add(b'>')
    .add(b'`')
    .add(b'#')
    .add(b'?')
    .add(b'{')
    .add(b'}')
    .add(b'\\');
const WIRE_QUERY: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'<')
    .add(b'>')
    .add(b'\'');

/// Append a canonical path to `out` in wire form.
///
/// Canonicalization decoded the path exactly once, so every reader downstream —
/// an origin, or a client following a `Location` — must be handed something
/// that survives its own single decode pass unchanged. A literal percent is the
/// case that bites: naru's single segment "%2F..%2F" would otherwise arrive as
/// "//..//", which is precisely the cross-layer disagreement canonicalization
/// exists to prevent.
pub(crate) fn encode_path(path: &str, out: &mut String) {
    for piece in path.split_inclusive('%') {
        if let Some(before) = piece.strip_suffix('%') {
            out.extend(utf8_percent_encode(before, WIRE_PATH));
            out.push_str("%25");
        } else {
            out.extend(utf8_percent_encode(piece, WIRE_PATH));
        }
    }
}

pub fn upstream_uri(
    upstream: &Upstream,
    matched_prefix: &str,
    request_path: &str,
    query: Option<&str>,
) -> Result<http::Uri, ProxyError> {
    let forwarded = if upstream.strip_prefix && !matched_prefix.is_empty() {
        request_path
            .strip_prefix(matched_prefix)
            .filter(|rest| rest.is_empty() || rest.starts_with('/'))
            .unwrap_or(request_path)
    } else {
        request_path
    };
    let forwarded = if forwarded.is_empty() { "/" } else { forwarded };
    // The upstream's own base path is configuration already in wire form, so it
    // is left alone; only the request path is re-encoded.
    let mut path = String::with_capacity(
        upstream.base_path.len() + forwarded.len() + query.map_or(0, |query| query.len() + 1),
    );
    path.push_str(&upstream.base_path);
    encode_path(forwarded, &mut path);
    if let Some(query) = query {
        path.push('?');
        path.extend(utf8_percent_encode(query, WIRE_QUERY));
    }

    let mut parts = http::uri::Parts::default();
    parts.scheme = Some(upstream.scheme.clone());
    parts.authority = Some(upstream.authority.clone());
    parts.path_and_query = Some(PathAndQuery::try_from(path).map_err(|_| ProxyError::BadUrl)?);
    http::Uri::from_parts(parts).map_err(|_| ProxyError::BadUrl)
}

#[cfg(test)]
fn upstream_url(
    upstream: &Upstream,
    matched_prefix: &str,
    request_path: &str,
    query: Option<&str>,
) -> Result<url::Url, ProxyError> {
    let mut url = upstream.url.clone();
    let scheme_ok = url.scheme() == "https" || (upstream.internal && url.scheme() == "http");
    if !scheme_ok || url.host_str().is_none() {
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

/// Drop headers an origin is not allowed to relay, retaining the upstream
/// map's allocation and every surviving name and value. A normal map has far
/// more survivors than rejects, so scanning once and hashing only the rejected
/// names moves fewer entries than rebuilding the survivors.
pub(crate) fn filter_response_headers(headers: &mut HeaderMap) {
    remove_connection_nominated(headers);
    let removed = headers
        .keys()
        .filter(|name| is_hop_by_hop(name) || is_server_owned_response_header(name))
        .cloned()
        .collect::<Vec<_>>();
    for name in removed {
        headers.remove(name);
    }
}

/// Keep all values alive even if an earlier token removes `Connection` itself.
/// String-key removal is case-insensitive and allocates no header name, so
/// repeated absent tokens cannot each force a scan of the entire header map.
fn remove_connection_nominated(headers: &mut HeaderMap) {
    let mut values = headers.get_all(header::CONNECTION).iter();
    let Some(first) = values.next().cloned() else {
        return;
    };
    let rest = values.cloned().collect::<Vec<_>>();
    for value in std::iter::once(first).chain(rest) {
        if let Ok(value) = value.to_str() {
            for token in value
                .split(',')
                .map(str::trim)
                .filter(|token| !token.is_empty())
            {
                headers.remove(token);
            }
        }
    }
}

fn filter_request_headers(headers: &mut HeaderMap) -> Option<http::HeaderValue> {
    remove_connection_nominated(headers);
    // Host is normally the only rejected name. Selecting it in one scan avoids
    // hashing every forbidden name merely to learn that it was absent.
    let removed = headers
        .keys()
        .filter(|name| **name == header::HOST || is_hop_by_hop(name) || is_forwarding_header(name))
        .cloned()
        .collect::<Vec<_>>();
    let mut host = None;
    for name in removed {
        let value = headers.remove(&name);
        if name == header::HOST {
            host = value;
        }
    }
    host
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
    use crate::request::HttpVersion;
    use crate::route::{Matcher, Route};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn upstream(url: &str, strip_prefix: bool) -> Upstream {
        Upstream::new(
            url::Url::parse(url).unwrap(),
            false,
            strip_prefix,
            false,
            Duration::from_secs(30),
            8,
        )
    }

    fn internal_upstream(url: &str) -> Upstream {
        Upstream::new(
            url::Url::parse(url).unwrap(),
            true,
            false,
            false,
            Duration::from_secs(30),
            8,
        )
    }

    fn request() -> Request {
        Request {
            method: http::Method::POST,
            version: HttpVersion::Http11,
            host: crate::canonical::Host::new("client.example", None),
            path: crate::canonical::CanonicalString::owned("/upload".to_string()),
            query: None,
        }
    }

    fn route_for(url: &str, timeout: Duration) -> Route {
        Route {
            matcher: Matcher::parse("/*").unwrap(),
            upstream: Arc::new(Upstream::new(
                url::Url::parse(url).unwrap(),
                true,
                false,
                false,
                timeout,
                8,
            )),
            request_headers: Arc::new(Vec::new()),
        }
    }

    fn limits(max_body_bytes: u64) -> ProxyLimits {
        ProxyLimits {
            max_body_bytes,
            max_response_header_bytes: 16_384,
            max_response_headers: 100,
        }
    }

    fn proxy_error(result: Result<UpstreamResponse, ProxyError>) -> ProxyError {
        match result {
            Err(error) => error,
            Ok(_) => panic!("forwarding unexpectedly succeeded"),
        }
    }

    /// The flag is the only thing that admits a plaintext or private origin,
    /// and it must not leak into the upstream it was not set on.
    #[test]
    fn plaintext_and_private_origins_need_the_internal_flag() {
        assert!(matches!(
            upstream_url(&upstream("http://origin:8080", false), "", "/a", None),
            Err(ProxyError::BadUrl)
        ));
        assert_eq!(
            upstream_url(&internal_upstream("http://origin:8080"), "", "/a", None)
                .unwrap()
                .as_str(),
            "http://origin:8080/a"
        );
        // An internal upstream still may not be a public plaintext origin by
        // accident: nothing here rewrites the scheme, so an operator naming
        // `http://origin.example` gets exactly what they asked for. The check
        // that matters is the one below — the address guard is skipped only for
        // the flagged upstream.
        assert!(matches!(
            validate_upstream_host(&url::Url::parse("http://127.0.0.1/").unwrap()),
            Err(ProxyError::ProhibitedAddress)
        ));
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

    #[test]
    fn precomputed_uri_agrees_with_the_previous_url_builder() {
        let cases = [
            ("https://origin.example", false, "", "/", None),
            ("https://origin.example/", false, "", "", None),
            (
                "https://origin.example",
                false,
                "",
                "/empty-query",
                Some(""),
            ),
            (
                "https://origin.example/v1",
                false,
                "",
                "/users",
                Some("page=2&sort=asc"),
            ),
            ("https://origin.example/v1/", false, "", "/users", None),
            (
                "https://origin.example/base",
                false,
                "",
                "/x/%2F..%2F",
                None,
            ),
            (
                "https://origin.example/base/",
                false,
                "",
                "/a b/é",
                Some("name=o'hara"),
            ),
            (
                "https://origin.example/v1",
                true,
                "/api",
                "/api/users",
                Some("page=2"),
            ),
            ("https://origin.example/v1/", true, "/api", "/api", None),
            (
                "https://origin.example/v1",
                true,
                "/api",
                "/apix/users",
                None,
            ),
            ("https://origin.example/v1", true, "", "/users", None),
        ];

        for (url, strip_prefix, matched_prefix, request_path, query) in cases {
            let upstream = upstream(url, strip_prefix);
            let previous = upstream_url(&upstream, matched_prefix, request_path, query).unwrap();
            let precomputed = upstream_uri(&upstream, matched_prefix, request_path, query).unwrap();
            assert_eq!(
                precomputed.to_string(),
                previous.as_str(),
                "{url} {request_path}"
            );
        }
    }

    #[test]
    fn precomputed_host_header_agrees_with_the_upstream_uri_authority() {
        for url in [
            "https://origin.example",
            "https://origin.example:8443/base",
            "http://127.0.0.1:8080",
            "https://[2606:4700:4700::1111]:8443",
        ] {
            let upstream = if url.starts_with("http://") {
                internal_upstream(url)
            } else {
                upstream(url, false)
            };
            let uri = upstream_uri(&upstream, "", "/path", None).unwrap();
            let expected = http::HeaderValue::from_str(uri.authority().unwrap().as_str()).unwrap();
            assert_eq!(upstream.authority_header, expected, "{url}");
        }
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

    #[tokio::test]
    async fn resolver_refuses_a_hostname_that_resolves_only_to_private_addresses() {
        let error = PublicDnsResolver::new()
            .resolve("localhost".to_string())
            .await
            .expect_err("localhost must not reach the public connector");
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn deadline_body_reports_timeout_at_the_exchange_deadline() {
        let pending = http_body_util::StreamBody::new(futures_util::stream::pending::<
            Result<Frame<bytes::Bytes>, std::io::Error>,
        >());
        let mut body = DeadlineBody::new(
            pending,
            tokio::time::Instant::now() + Duration::from_millis(10),
        );
        let error = body.frame().await.unwrap().unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            error
                .get_ref()
                .and_then(|error| error.downcast_ref::<ResponseTimedOut>())
                .is_some()
        );
    }

    #[tokio::test]
    async fn exchange_deadline_still_expires_mid_response_body() {
        let frames = futures_util::stream::iter([Ok::<_, std::io::Error>(Frame::data(
            bytes::Bytes::from_static(b"first"),
        ))])
        .chain(futures_util::stream::pending());
        let mut body = DeadlineBody::new(
            http_body_util::StreamBody::new(frames),
            tokio::time::Instant::now() + Duration::from_millis(10),
        );

        assert_eq!(
            body.frame().await.unwrap().unwrap().into_data().unwrap(),
            "first"
        );
        assert_eq!(
            body.frame().await.unwrap().unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
    }

    /// The deadline is a deadline, not a stall detector. An upstream with a
    /// frame ready at every poll used to stream indefinitely, because the timer
    /// was only consulted when there was no data — and it held the response's
    /// upstream concurrency permit for exactly as long.
    #[tokio::test]
    async fn a_body_with_data_always_ready_still_stops_at_the_deadline() {
        let endless = futures_util::stream::repeat_with(|| {
            Ok::<_, std::io::Error>(Frame::data(bytes::Bytes::from_static(b"x")))
        });
        let mut body = DeadlineBody::new(
            http_body_util::StreamBody::new(endless),
            tokio::time::Instant::now() + Duration::from_millis(10),
        );
        assert_eq!(
            body.frame().await.unwrap().unwrap().into_data().unwrap(),
            "x"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            body.frame().await.unwrap().unwrap_err().kind(),
            std::io::ErrorKind::TimedOut,
            "a ready frame must not outrank an expired deadline"
        );
    }

    #[tokio::test]
    async fn deadline_body_matches_data_stream_and_holds_the_permit() {
        fn frames() -> impl futures_util::Stream<Item = Result<Frame<bytes::Bytes>, std::io::Error>>
        {
            let mut trailers = HeaderMap::new();
            trailers.append("x-trailer", http::HeaderValue::from_static("one"));
            trailers.append("x-trailer", http::HeaderValue::from_static("two"));
            futures_util::stream::iter([
                Ok(Frame::data(bytes::Bytes::new())),
                Ok(Frame::data(bytes::Bytes::from_static(b"payload"))),
                Ok(Frame::trailers(trailers)),
            ])
        }

        let reference = http_body_util::StreamBody::new(frames())
            .into_data_stream()
            .map(Result::unwrap)
            .collect::<Vec<_>>()
            .await;

        let upstream = internal_upstream("http://127.0.0.1:8080");
        let permit = upstream.try_acquire().unwrap();
        assert_eq!(upstream.available(), 7);
        let mut actual = DeadlineBody::new(
            http_body_util::StreamBody::new(frames()),
            tokio::time::Instant::now() + Duration::from_secs(1),
        )
        .with_permit(permit);
        let mut data = Vec::new();
        while let Some(frame) = actual.frame().await {
            data.push(frame.unwrap().into_data().unwrap());
        }
        assert_eq!(data, reference);
        assert_eq!(upstream.available(), 7);
        drop(actual);
        assert_eq!(upstream.available(), 8);
    }

    #[tokio::test]
    async fn streaming_body_limit_trips_before_the_oversized_frame_is_sent() {
        let body =
            http_body_util::StreamBody::new(futures_util::stream::iter([Ok::<_, std::io::Error>(
                Frame::data(bytes::Bytes::from_static(b"12345")),
            )]));
        let tripped = Arc::new(AtomicBool::new(false));
        let mut bounded = bounded_body(body, 4, Arc::clone(&tripped));
        assert!(bounded.frame().await.unwrap().is_err());
        assert!(tripped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn declared_body_limit_stays_a_413() {
        let route = route_for("http://127.0.0.1:1", Duration::from_secs(1));
        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_LENGTH, http::HeaderValue::from_static("5"));
        let error = proxy_error(
            forward(
                &Clients::new(),
                Empty::<bytes::Bytes>::new(),
                headers,
                http::HeaderValue::from_static("203.0.113.9"),
                &request(),
                &route,
                limits(4),
            )
            .await,
        );
        assert!(matches!(error, ProxyError::BodyTooLarge));
        assert_eq!(error.status(), 413);
    }

    #[test]
    fn error_classification_preserves_timeout_connect_body_and_other() {
        #[derive(Debug)]
        struct Wrapped(Box<dyn StdError + Send + Sync>);
        impl std::fmt::Display for Wrapped {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("wrapped")
            }
        }
        impl StdError for Wrapped {
            fn source(&self) -> Option<&(dyn StdError + 'static)> {
                Some(self.0.as_ref())
            }
        }

        let timeout = Wrapped(Box::new(std::io::Error::from(std::io::ErrorKind::TimedOut)));
        let timeout = classify_error(&timeout, true);
        assert!(matches!(timeout, ProxyError::Timeout));
        assert_eq!(timeout.status(), 504);

        let connect = Wrapped(Box::new(std::io::Error::from(
            std::io::ErrorKind::ConnectionRefused,
        )));
        assert!(matches!(
            classify_error(&connect, true),
            ProxyError::Connect(_)
        ));

        let body = Wrapped(Box::new(RequestBodyFailure("read failed".to_string())));
        assert!(matches!(
            classify_error(&body, false),
            ProxyError::RequestBody(_)
        ));

        let other = Wrapped(Box::new(std::fmt::Error));
        assert!(matches!(
            classify_error(&other, false),
            ProxyError::Upstream(_)
        ));
    }

    #[tokio::test]
    async fn malformed_response_is_classified_as_response() {
        let (client_io, mut origin_io) = tokio::io::duplex(1024);
        let (mut sender, connection) = hyper::client::conn::http1::handshake::<
            _,
            Empty<bytes::Bytes>,
        >(hyper_util::rt::TokioIo::new(client_io))
        .await
        .unwrap();
        tokio::spawn(async move {
            let _ = connection.await;
        });
        tokio::spawn(async move {
            let mut request = [0u8; 1024];
            let _ = origin_io.read(&mut request).await;
            origin_io.write_all(b"HTTP/1.1 nope\r\n\r\n").await.unwrap();
        });

        let error = sender
            .send_request(
                http::Request::builder()
                    .uri("/")
                    .body(Empty::<bytes::Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            classify_error(&error, false),
            ProxyError::Response(_)
        ));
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

    fn straightforward_filtered_response_headers(headers: &HeaderMap) -> HeaderMap {
        let mut filtered = HeaderMap::with_capacity(headers.len());
        for (name, value) in headers {
            let nominated = headers
                .get_all(header::CONNECTION)
                .iter()
                .filter_map(|value| value.to_str().ok())
                .flat_map(|value| value.split(','))
                .any(|token| token.trim().eq_ignore_ascii_case(name.as_str()));
            if !is_hop_by_hop(name) && !is_server_owned_response_header(name) && !nominated {
                filtered.append(name, value.clone());
            }
        }
        filtered
    }

    fn straightforward_filtered_request_headers(
        headers: &HeaderMap,
    ) -> (HeaderMap, Option<http::HeaderValue>) {
        let mut filtered = HeaderMap::with_capacity(headers.len());
        let host_nominated = headers
            .get_all(header::CONNECTION)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .any(|token| token.trim().eq_ignore_ascii_case(header::HOST.as_str()));
        for (name, value) in headers {
            let nominated = headers
                .get_all(header::CONNECTION)
                .iter()
                .filter_map(|value| value.to_str().ok())
                .flat_map(|value| value.split(','))
                .any(|token| token.trim().eq_ignore_ascii_case(name.as_str()));
            if !is_hop_by_hop(name)
                && !nominated
                && name != header::HOST
                && !is_forwarding_header(name)
            {
                filtered.append(name, value.clone());
            }
        }
        let host = (!host_nominated)
            .then(|| headers.get(header::HOST).cloned())
            .flatten();
        (filtered, host)
    }

    #[test]
    fn selective_filters_match_rebuilds_for_typical_ten_header_maps() {
        let mut request = HeaderMap::new();
        for (name, value) in [
            ("host", "client.example"),
            ("accept", "*/*"),
            ("accept-encoding", "gzip"),
            ("cache-control", "no-cache"),
            ("cookie", "session=one"),
            ("if-none-match", "abc"),
            ("referer", "https://client.example/"),
            ("sec-fetch-mode", "navigate"),
            ("user-agent", "benchmark"),
            ("x-request-id", "one"),
        ] {
            request.insert(name, http::HeaderValue::from_static(value));
        }
        let (expected, expected_host) = straightforward_filtered_request_headers(&request);
        let host = filter_request_headers(&mut request);
        assert_eq!(request, expected);
        assert_eq!(host, expected_host);

        let mut response = HeaderMap::new();
        for (name, value) in [
            ("server", "origin"),
            ("date", "Mon, 24 Aug 2026 00:00:00 GMT"),
            ("cache-control", "public"),
            ("content-encoding", "gzip"),
            ("content-language", "en"),
            ("content-length", "0"),
            ("content-type", "text/plain"),
            ("etag", "abc"),
            ("last-modified", "Mon, 24 Aug 2026 00:00:00 GMT"),
            ("vary", "accept-encoding"),
        ] {
            response.insert(name, http::HeaderValue::from_static(value));
        }
        let expected = straightforward_filtered_response_headers(&response);
        filter_response_headers(&mut response);
        assert_eq!(response, expected);
    }

    fn awkward_header_maps() -> Vec<HeaderMap> {
        let mut duplicates = HeaderMap::new();
        duplicates.append("x-keep", http::HeaderValue::from_static(""));
        duplicates.append("x-keep", http::HeaderValue::from_static("second"));

        let mut absent = HeaderMap::new();
        absent.insert(
            header::CONNECTION,
            http::HeaderValue::from_static("x-not-present"),
        );
        absent.insert("x-keep", http::HeaderValue::from_static("yes"));

        let mut malformed = HeaderMap::new();
        malformed.append(
            header::CONNECTION,
            http::HeaderValue::from_static("connection, bad token, x-remove"),
        );
        malformed.append(
            header::CONNECTION,
            http::HeaderValue::from_static("x-second-remove"),
        );
        malformed.insert("x-remove", http::HeaderValue::from_static("first"));
        malformed.insert("x-second-remove", http::HeaderValue::from_static("second"));
        malformed.insert("x-keep", http::HeaderValue::from_static("yes"));

        let mut empty = HeaderMap::new();
        empty.insert(header::CONNECTION, http::HeaderValue::from_static(""));
        empty.insert("x-empty", http::HeaderValue::from_static(""));

        let mut mixed_case = HeaderMap::new();
        mixed_case.insert(
            header::CONNECTION,
            http::HeaderValue::from_static("X-ReMoVe, X-NoT-PrEsEnT"),
        );
        mixed_case.insert("x-remove", http::HeaderValue::from_static("secret"));
        mixed_case.insert("x-keep", http::HeaderValue::from_static("yes"));

        let mut host_nominated = HeaderMap::new();
        host_nominated.insert(
            header::CONNECTION,
            http::HeaderValue::from_static("Host, x-remove"),
        );
        host_nominated.insert("x-remove", http::HeaderValue::from_static("secret"));

        let mut opaque_connection = HeaderMap::new();
        opaque_connection.insert(
            header::CONNECTION,
            http::HeaderValue::from_bytes(b"x-remove, \xff").unwrap(),
        );
        opaque_connection.insert("x-remove", http::HeaderValue::from_static("kept"));

        vec![
            HeaderMap::new(),
            duplicates,
            absent,
            malformed,
            empty,
            mixed_case,
            host_nominated,
            opaque_connection,
        ]
    }

    #[test]
    fn selective_response_filter_matches_straightforward_filter_on_awkward_inputs() {
        for original in awkward_header_maps() {
            let expected = straightforward_filtered_response_headers(&original);
            let mut actual = original;
            filter_response_headers(&mut actual);
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn selective_request_filter_matches_straightforward_filter_on_awkward_inputs() {
        for mut original in awkward_header_maps() {
            original.insert(
                header::HOST,
                http::HeaderValue::from_static("client.example"),
            );
            original.insert("forwarded", http::HeaderValue::from_static("for=attacker"));
            original.insert(
                "x-forwarded-custom",
                http::HeaderValue::from_static("attacker"),
            );
            let (expected, expected_host) = straightforward_filtered_request_headers(&original);
            let mut actual = original;
            let host = filter_request_headers(&mut actual);
            assert_eq!(host, expected_host);
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn repeated_connection_tokens_preserve_filtering_within_request_limits() {
        let mut original = HeaderMap::new();
        original.insert(
            header::HOST,
            http::HeaderValue::from_static("client.example"),
        );
        for index in 0..95 {
            original.insert(
                HeaderName::from_bytes(format!("x-{index}").as_bytes()).unwrap(),
                http::HeaderValue::from_static("keep"),
            );
        }
        original.append("x-remove", http::HeaderValue::from_static("first"));
        original.append("x-remove", http::HeaderValue::from_static("second"));
        original.append(
            header::CONNECTION,
            http::HeaderValue::from_str(&format!("connection,{}", "z,".repeat(6_000))).unwrap(),
        );
        original.append(
            header::CONNECTION,
            http::HeaderValue::from_static("X-REMOVE, hOSt, ,bad token,x-remove"),
        );
        assert_eq!(original.len(), 100);
        assert!(
            original
                .iter()
                .map(|(name, value)| name.as_str().len() + value.len())
                .sum::<usize>()
                < 16_384
        );

        let (expected, expected_host) = straightforward_filtered_request_headers(&original);
        let mut request = original.clone();
        assert_eq!(filter_request_headers(&mut request), expected_host);
        assert!(expected_host.is_none());
        assert_eq!(request, expected);

        let expected = straightforward_filtered_response_headers(&original);
        filter_response_headers(&mut original);
        assert_eq!(original, expected);
        assert!(!original.contains_key("x-remove"));
    }

    #[test]
    fn removes_hop_by_hop_nominated_and_server_owned_response_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONNECTION, "x-remove".parse().unwrap());
        headers.insert("x-remove", "secret".parse().unwrap());
        headers.insert(header::SERVER, "origin".parse().unwrap());
        headers.insert("alt-svc", "h3=\":443\"".parse().unwrap());
        headers.insert("x-keep", "yes".parse().unwrap());
        filter_response_headers(&mut headers);
        assert_eq!(headers.len(), 1);
        assert_eq!(headers.get("x-keep").unwrap(), "yes");
    }
}
