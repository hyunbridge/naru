//! Request dispatch: normalized request in, response out.
//!
//! This module is transport-independent. It takes `http` types and a body, and
//! returns a body — it never sees a connection. Adding HTTP/3 means adding a
//! listener, not a second copy of this logic.

use crate::request::{Request, RequestLimits, normalize};
use crate::route::RouteStore;
use bytes::Bytes;
use futures_util::StreamExt;
use http::header;
use http_body_util::{BodyExt, Full, StreamBody, combinators::BoxBody};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

pub type ResponseBody = BoxBody<Bytes, std::io::Error>;

pub const SERVER_TOKEN: &str = "naru";

/// Render an error with its full cause chain.
///
/// `Display` on an `anyhow::Error` shows only the outermost context, so a log
/// line reads "issuance failed: finalize" and drops the reason. Every operator-
/// facing error goes through this instead.
pub fn chain(error: &anyhow::Error) -> String {
    format!("{error:#}")
}

/// Counters exposed on the management listener.
#[derive(Default)]
pub struct Metrics {
    pub requests: AtomicU64,
    pub responses_2xx: AtomicU64,
    pub responses_3xx: AtomicU64,
    pub responses_4xx: AtomicU64,
    pub responses_5xx: AtomicU64,
    pub upstream_rejected: AtomicU64,
    pub acme_served: AtomicU64,
    /// Issuance attempts that ended in an error. Renewal failing quietly is
    /// this system's worst outcome: it is invisible for weeks and then every
    /// host stops answering within a day of each other.
    pub acme_issuance_failures: AtomicU64,
    /// When the routing table last loaded, in epoch seconds. Zero until it has.
    pub last_route_sync: AtomicU64,
    /// Tasks that panicked. Unwinding keeps a panic to the one connection it
    /// was serving, which is why `panic = "abort"` was refused — but that is an
    /// argument for containing them, not for not knowing.
    pub panics: AtomicU64,
    /// Rows the control plane sent that the current table could not use.
    pub routes_rejected: AtomicU64,
}

impl Metrics {
    /// Stamp a successful control-plane sync.
    ///
    /// A stale table is deliberately not an outage — the last one keeps serving
    /// — so readiness must not fail on it, or a control-plane blip would pull
    /// every edge out of rotation at once. But that also means a sync loop that
    /// died silently looks exactly like a healthy edge. This is what tells the
    /// two apart.
    pub fn record_route_sync(&self) {
        self.last_route_sync.store(now(), Ordering::Relaxed);
    }

    pub fn record(&self, status: u16) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        match status {
            200..=299 => &self.responses_2xx,
            300..=399 => &self.responses_3xx,
            400..=499 => &self.responses_4xx,
            _ => &self.responses_5xx,
        }
        .fetch_add(1, Ordering::Relaxed);
    }
}

/// The HTTP-01 well-known prefix. A request under it is answered from the
/// control plane, never from the routing table.
const ACME_CHALLENGE_PREFIX: &str = "/.well-known/acme-challenge/";

/// The challenge token in an HTTP-01 request path, if the path is one.
pub fn acme_challenge_token(path: &str) -> Option<&str> {
    let token = path.strip_prefix(ACME_CHALLENGE_PREFIX)?;
    // One path segment, non-empty, and within the protocol's token bounds.
    (!token.is_empty()
        && token.len() <= 512
        && !token.contains('/')
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
    .then_some(token)
}

/// Everything a listener needs to answer a request.
pub struct Engine {
    pub routes: Arc<RouteStore>,
    pub metrics: Arc<Metrics>,
    pub limits: RequestLimits,
    pub max_body_bytes: u64,
    /// Advertises HTTP/3 when it is being served. Absent otherwise: a client
    /// told about a transport it cannot reach spends a round trip finding out.
    alt_svc: Option<http::HeaderValue>,
    /// HTTP-01 answers, refreshed by the issuance loop. Empty when issuance is
    /// off, which answers 404 without a special case.
    challenges: Arc<crate::acme::ChallengeAnswers>,
    client: reqwest::Client,
}

impl Engine {
    pub fn new(
        routes: Arc<RouteStore>,
        limits: RequestLimits,
        max_body_bytes: u64,
        alt_svc: Option<http::HeaderValue>,
        challenges: Arc<crate::acme::ChallengeAnswers>,
    ) -> Arc<Engine> {
        Arc::new(Engine {
            routes,
            metrics: Arc::new(Metrics::default()),
            limits,
            max_body_bytes,
            alt_svc,
            challenges,
            client: crate::proxy::client(),
        })
    }

    /// Answer an HTTP-01 challenge from memory.
    ///
    /// The CA reaches whichever edge the load balancer picks, rarely the one
    /// that created the order, so answers are published to the control plane —
    /// but they are *read* from a set the issuance loop refreshes in bulk. This
    /// path is reachable by anyone, so it must not be able to ask the control
    /// plane for anything.
    fn acme_response(
        &self,
        request: &Request,
        token: &str,
        head: bool,
    ) -> http::Response<ResponseBody> {
        let key_authorization = request
            .is_safe()
            .then(|| self.challenges.http01(&request.host.name, token))
            .flatten();
        match key_authorization {
            Some(key_authorization) => {
                self.metrics.acme_served.fetch_add(1, Ordering::Relaxed);
                let body = key_authorization.into_bytes();
                http::Response::builder()
                    .status(200)
                    .header(header::CONTENT_TYPE, "text/plain")
                    .header(header::CACHE_CONTROL, "no-store")
                    .header(header::CONTENT_LENGTH, body.len().to_string())
                    .header(header::SERVER, SERVER_TOKEN)
                    .body(if head { empty() } else { full(body) })
                    .unwrap_or_else(|_| status_response(500))
            }
            None => status_response(404),
        }
    }

    /// Answer a request received on the TLS listener.
    pub async fn handle_secure<B>(
        &self,
        parts: http::request::Parts,
        body: B,
        peer: IpAddr,
        sni: Option<&str>,
    ) -> http::Response<ResponseBody>
    where
        B: hyper::body::Body<Data = Bytes> + Send + 'static,
        B::Error: std::error::Error + Send + Sync + 'static,
    {
        let request = match normalize(&parts, peer, &self.limits) {
            // No host was established, so there is no host policy to apply.
            Err(error) => return self.finish(status_response(error.status())),
            Ok(request) => request,
        };

        // The certificate was selected by the name in the handshake; the route
        // is selected by the name in the request. A client sending two
        // different names is asking for one tenant's route under another
        // tenant's certificate, and every log line about it would name the
        // wrong tenant.
        //
        // An HTTP/2 client reusing one connection across names is legitimate,
        // but only when a single certificate covers both — and naru orders one
        // host per certificate, so that cannot arise. A multi-SAN or wildcard
        // certificate would make this check consult the certificate rather than
        // compare the names.
        //
        // An absent name is refused rather than waved through. The resolver has
        // no catch-all, so a handshake without SNI never completes and this
        // cannot be reached — but "no name to check against" is not a reason to
        // skip the check, and writing it the other way would make a catch-all
        // reintroduced later silently permissive.
        if sni != Some(request.host.name.as_str()) {
            return self.finish(status_response(421));
        }

        let table = self.routes.current();
        let response_headers = table.headers(&request.host.name).cloned();

        // Issuance takes precedence over routing: a host whose upstream is
        // misconfigured must still be able to renew its certificate.
        if let Some(token) = acme_challenge_token(&request.path) {
            let response = self.acme_response(&request, token, is_head(&parts));
            return self.finish_secure(response, response_headers.as_deref());
        }

        let Some(route) = table.find(&request.host.name, &request.path) else {
            return self.finish_secure(
                status_response(404),
                response_headers.as_deref(),
            );
        };

        // The permit is per-upstream, so a slow origin exhausts only its own
        // budget. It is held until the response body finishes streaming.
        let Some(permit) = route.upstream.try_acquire() else {
            self.metrics
                .upstream_rejected
                .fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                host = %request.host.name,
                upstream = %route.upstream.url,
                "upstream at its concurrency limit"
            );
            return self.finish_secure(
                status_response(503),
                response_headers.as_deref(),
            );
        };

        let outcome = crate::proxy::forward(
            &self.client,
            body,
            &parts.headers,
            &request,
            route,
            crate::proxy::ProxyLimits {
                max_body_bytes: self.max_body_bytes,
                max_response_header_bytes: self.limits.max_header_bytes,
                max_response_headers: self.limits.max_headers,
            },
        )
        .await;

        let response = match outcome {
            Ok(upstream) => relay(upstream, permit),
            Err(error) => {
                tracing::warn!(
                    kind = error.kind(),
                    %error,
                    host = %request.host.name,
                    upstream = %route.upstream.url,
                    "upstream request failed"
                );
                status_response(error.status())
            }
        };
        log_request(&request, response.status().as_u16(), &route.upstream.url);
        self.finish_secure(response, response_headers.as_deref())
    }

    /// Apply the host's response headers regardless of where the response came
    /// from, plus metadata owned by the secure listener.
    fn finish_secure(
        &self,
        mut response: http::Response<ResponseBody>,
        overrides: Option<&crate::route::HeaderMutations>,
    ) -> http::Response<ResponseBody> {
        if let Some(overrides) = overrides {
            crate::apply_header_mutations(response.headers_mut(), overrides);
        }
        // naru strips the origin's `alt-svc` because an origin must not send
        // clients somewhere that is not this edge. The same reasoning is why
        // this edge sets its own: it is the only party that knows where it can
        // be reached.
        if let Some(value) = &self.alt_svc {
            response.headers_mut().insert("alt-svc", value.clone());
        }
        self.finish(response)
    }

    /// Answer a request received on the plaintext listener.
    ///
    /// Plaintext exists for two things: HTTP-01, which the CA performs over
    /// port 80 before any certificate exists, and sending everyone else to TLS.
    /// An unknown host is never reflected into a `Location`, so this cannot be
    /// used as an open redirect.
    pub async fn handle_plaintext(
        &self,
        parts: &http::request::Parts,
        peer: IpAddr,
    ) -> http::Response<ResponseBody> {
        let request = match normalize(parts, peer, &self.limits) {
            Ok(request) => request,
            Err(error) => return self.finish(status_response(error.status())),
        };
        if let Some(token) = acme_challenge_token(&request.path) {
            let response = self.acme_response(&request, token, is_head(parts));
            return self.finish(response);
        }
        let table = self.routes.current();
        let response = if let Some(entry) = table.host(&request.host.name) {
            let mut response = https_redirect(&request);
            crate::apply_header_mutations(response.headers_mut(), &entry.response_headers);
            response
                .headers_mut()
                .remove(header::STRICT_TRANSPORT_SECURITY);
            response
        } else {
            status_response(404)
        };
        self.finish(response)
    }

    fn finish(&self, response: http::Response<ResponseBody>) -> http::Response<ResponseBody> {
        self.metrics.record(response.status().as_u16());
        response
    }
}

fn is_head(parts: &http::request::Parts) -> bool {
    parts.method == http::Method::HEAD
}

/// Relay an upstream response, holding the concurrency permit until the body
/// is fully streamed.
fn relay(
    upstream: reqwest::Response,
    permit: tokio::sync::OwnedSemaphorePermit,
) -> http::Response<ResponseBody> {
    let status = upstream.status();
    let mut builder = http::Response::builder().status(status);
    for (name, value) in crate::proxy::filtered_response_headers(upstream.headers()) {
        builder = builder.header(name, value);
    }
    let stream = upstream.bytes_stream().map(move |result| {
        let _hold_permit_until_the_body_ends = &permit;
        result
            .map(hyper::body::Frame::data)
            .map_err(std::io::Error::other)
    });
    builder
        .header(header::SERVER, SERVER_TOKEN)
        .header("via", "1.1 naru")
        .body(BodyExt::boxed(StreamBody::new(stream)))
        .unwrap_or_else(|_| status_response(502))
}

fn https_redirect(request: &Request) -> http::Response<ResponseBody> {
    let mut location = format!("https://{}{}", request.host.name, request.path);
    if let Some(query) = &request.query {
        location.push('?');
        location.push_str(query);
    }
    http::Response::builder()
        .status(308)
        .header(header::LOCATION, location)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_LENGTH, "0")
        .header(header::SERVER, SERVER_TOKEN)
        .body(empty())
        .unwrap()
}

/// An edge-owned response with no upstream involvement.
///
/// The body is empty, deliberately. A status line already says what happened,
/// and anything more is this edge describing itself to a client that asked for
/// a tenant: it names the software behind an unrelated host, differs from what
/// the tenant's own origin would have said, and has to be styled or stripped by
/// anyone who cares how their errors look. An empty body is also the same body
/// for HEAD and GET, so there is nothing to get wrong there either.
pub fn status_response(status: u16) -> http::Response<ResponseBody> {
    http::Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_LENGTH, "0")
        .header(header::SERVER, SERVER_TOKEN)
        .body(empty())
        .unwrap_or_else(|_| {
            http::Response::builder()
                .status(500)
                .header(header::CONTENT_LENGTH, "0")
                .body(empty())
                .unwrap()
        })
}

fn log_request(request: &Request, status: u16, upstream: &url::Url) {
    tracing::info!(
        peer = %request.peer,
        host = %request.host.name,
        method = %request.method,
        version = request.version.as_str(),
        path = %request.path,
        status,
        %upstream,
        "request forwarded"
    );
}

fn empty() -> ResponseBody {
    Full::new(Bytes::new())
        .map_err(|never| match never {})
        .boxed()
}

fn full(bytes: Vec<u8>) -> ResponseBody {
    Full::new(Bytes::from(bytes))
        .map_err(|never| match never {})
        .boxed()
}

/// Unix seconds. The one copy: five modules had grown their own, three of them
/// panicking on a pre-epoch clock where this saturates.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// RFC 9110 IMF-fixdate, computed without a calendar dependency.
///
/// Only HTTP/3 calls this. hyper sets `Date` on every response it encodes, from
/// a thread-local it refreshes once a second — but only when the response does
/// not already carry one, so setting it here meant every h1 and h2 response
/// redid this calendar arithmetic and hyper's cache was never reached. `h3` has
/// no equivalent, which is the one place left that has to compute it.
pub fn http_date(secs: u64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (hour, minute, second) = (rem / 3600, (rem % 3600) / 60, rem % 60);

    // Civil-from-days, epoch shifted to 0000-03-01 so leap days land last.
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!(
        "{}, {:02} {} {} {:02}:{:02}:{:02} GMT",
        DAYS[(days % 7) as usize],
        d,
        MONTHS[(m - 1) as usize],
        year,
        hour,
        minute,
        second
    )
}

/// Bounds carried from configuration into the listeners.
#[derive(Debug, Clone, Copy)]
pub struct ConnectionLimits {
    pub max_connections: u64,
    /// Concurrent requests per connection: HTTP/2 streams, and the QUIC bidi
    /// stream ceiling that means the same thing for HTTP/3.
    pub max_streams: u32,
    pub header_read_timeout: Duration,
    pub tls_handshake_timeout: Duration,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route::{Matcher, Route, RouteTable, Upstream};
    use std::collections::HashMap;

    fn engine_with(host: &str) -> Arc<Engine> {
        engine(host, crate::acme::ChallengeAnswers::new())
    }

    fn engine(host: &str, challenges: Arc<crate::acme::ChallengeAnswers>) -> Arc<Engine> {
        let store = Arc::new(RouteStore::new());
        let mut hosts = HashMap::new();
        hosts.insert(
            host.to_string(),
            crate::route::HostEntry {
                routes: vec![Route {
                    matcher: Matcher::parse("/*").unwrap(),
                    upstream: Arc::new(Upstream::new(
                        url::Url::parse("https://origin.example").unwrap(),
                        false,
                        false,
                        Duration::from_secs(5),
                        4,
                    )),
                    request_headers: Arc::new(Vec::new()),
                }],
                response_headers: Arc::new(vec![
                    (header::CACHE_CONTROL, None),
                    (
                        header::STRICT_TRANSPORT_SECURITY,
                        Some(http::HeaderValue::from_static("max-age=31536000")),
                    ),
                    (
                        header::HeaderName::from_static("x-site-version"),
                        Some(http::HeaderValue::from_static("1")),
                    ),
                ]),
            },
        );
        store.swap(Arc::new(RouteTable::new(hosts)));
        Engine::new(
            store,
            RequestLimits {
                max_target_bytes: 8192,
                max_path_bytes: 4096,
                max_headers: 100,
                max_header_bytes: 16384,
            },
            1024,
            None,
            challenges,
        )
    }

    fn parts(host: &str, target: &str) -> http::request::Parts {
        http::Request::builder()
            .uri(target)
            .header(http::header::HOST, host)
            .body(())
            .unwrap()
            .into_parts()
            .0
    }

    #[tokio::test]
    async fn known_hosts_are_redirected_to_https_with_path_and_query() {
        let engine = engine_with("example.com");
        let response = engine
            .handle_plaintext(
                &parts("example.com", "/docs/a?x=1&y=2"),
                "127.0.0.1".parse().unwrap(),
            )
            .await;
        assert_eq!(response.status(), 308);
        assert_eq!(
            response.headers().get(header::LOCATION).unwrap(),
            "https://example.com/docs/a?x=1&y=2"
        );
    }

    #[tokio::test]
    async fn unknown_hosts_are_not_reflected_into_a_location() {
        let engine = engine_with("example.com");
        let response = engine
            .handle_plaintext(
                &parts("attacker.example", "/p"),
                "127.0.0.1".parse().unwrap(),
            )
            .await;
        assert_eq!(response.status(), 404);
        assert!(response.headers().get(header::LOCATION).is_none());
    }

    /// Serving one host's route under another host's certificate is a
    /// misdirection, not a route miss — the client has to open a new connection
    /// to be answered, which is what 421 tells it.
    #[tokio::test]
    async fn a_request_naming_a_host_the_handshake_did_not_is_misdirected() {
        let engine = engine_with("example.com");
        let peer = "127.0.0.1".parse().unwrap();
        let challenge = "/.well-known/acme-challenge/tok";

        let misdirected = engine
            .handle_secure(
                parts("other.example", challenge),
                http_body_util::Empty::<Bytes>::new(),
                peer,
                Some("example.com"),
            )
            .await;
        assert_eq!(misdirected.status(), 421);

        // A connection with no name to check against is refused too. The
        // resolver has no catch-all, so this cannot arrive in practice — the
        // point is that it stays refused if one is ever reintroduced.
        let nameless = engine
            .handle_secure(
                parts("example.com", challenge),
                http_body_util::Empty::<Bytes>::new(),
                peer,
                None,
            )
            .await;
        assert_eq!(nameless.status(), 421);

        // Agreeing names are answered on their merits.
        let answered = engine
            .handle_secure(
                parts("example.com", challenge),
                http_body_util::Empty::<Bytes>::new(),
                peer,
                Some("example.com"),
            )
            .await;
        assert_eq!(answered.status(), 404);
    }

    #[tokio::test]
    async fn site_headers_ride_on_secure_responses_and_plaintext_redirects() {
        let engine = engine_with("example.com");
        let peer = "127.0.0.1".parse().unwrap();

        // An edge-owned response with no upstream involved. HSTS describes the
        // host, not the response, so it belongs on this one too.
        let secure = engine
            .handle_secure(
                parts("example.com", "/.well-known/acme-challenge/tok"),
                http_body_util::Empty::<Bytes>::new(),
                peer,
                Some("example.com"),
            )
            .await;
        assert_eq!(secure.status(), 404);
        assert_eq!(
            secure
                .headers()
                .get(header::STRICT_TRANSPORT_SECURITY)
                .unwrap(),
            "max-age=31536000"
        );
        assert_eq!(secure.headers()["x-site-version"], "1");
        assert!(!secure.headers().contains_key(header::CACHE_CONTROL));

        // Every other site header belongs on the redirect too, but RFC 6797
        // requires user agents to ignore HSTS received over plaintext.
        let plain = engine
            .handle_plaintext(&parts("example.com", "/"), peer)
            .await;
        assert_eq!(plain.status(), 308);
        assert_eq!(plain.headers()["x-site-version"], "1");
        assert!(!plain.headers().contains_key(header::CACHE_CONTROL));
        assert!(plain
            .headers()
            .get(header::STRICT_TRANSPORT_SECURITY)
            .is_none());

        // HTTP-01 must stay an edge/CA exchange, free of tenant policy.
        let challenge = engine
            .handle_plaintext(
                &parts("example.com", "/.well-known/acme-challenge/token"),
                peer,
            )
            .await;
        assert!(!challenge.headers().contains_key("x-site-version"));
    }

    #[test]
    fn only_well_formed_challenge_paths_are_recognized() {
        assert_eq!(
            acme_challenge_token("/.well-known/acme-challenge/tok-1_A"),
            Some("tok-1_A")
        );
        for path in [
            "/",
            "/.well-known/acme-challenge/",
            "/.well-known/acme-challenge/a/b",
            "/.well-known/acme-challenge/a.b",
            "/other",
        ] {
            assert_eq!(acme_challenge_token(path), None, "{path}");
        }
    }

    /// The CA reaches whichever edge the balancer picks, so an edge that never
    /// saw the order must still answer — including on a host it does not route.
    #[tokio::test]
    async fn any_edge_answers_a_published_challenge() {
        let answers = crate::acme::ChallengeAnswers::new();
        answers.replace(&[crate::acme::store::AcmeChallenge {
            order_id: None,
            kind: "http-01".into(),
            host: "new.example".into(),
            token: "tok".into(),
            response: "tok.thumbprint".into(),
            status: "ACTIVE".into(),
            expires_at: 0,
        }]);

        let engine = engine("example.com", answers);
        let peer = "127.0.0.1".parse().unwrap();
        let response = engine
            .handle_plaintext(
                &parts("new.example", "/.well-known/acme-challenge/tok"),
                peer,
            )
            .await;
        assert_eq!(
            response.status(),
            200,
            "a host with no route must still validate"
        );

        let missing = engine
            .handle_plaintext(
                &parts("new.example", "/.well-known/acme-challenge/other"),
                peer,
            )
            .await;
        assert_eq!(missing.status(), 404);
    }

    #[tokio::test]
    async fn challenges_are_not_answered_when_issuance_is_off() {
        let engine = engine_with("example.com");
        let response = engine
            .handle_plaintext(
                &parts("example.com", "/.well-known/acme-challenge/tok"),
                "127.0.0.1".parse().unwrap(),
            )
            .await;
        assert_eq!(response.status(), 404);
    }

    #[test]
    fn http_date_matches_the_imf_fixdate_format() {
        assert_eq!(http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(http_date(1_700_000_000), "Tue, 14 Nov 2023 22:13:20 GMT");
    }
}
