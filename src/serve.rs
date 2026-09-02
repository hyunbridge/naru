//! Request dispatch: normalized request in, response out.
//!
//! This module is transport-independent. It takes `http` types and a body, and
//! returns a body — it never sees a connection. Adding HTTP/3 means adding a
//! listener, not a second copy of this logic.

use crate::metrics::Metrics;
use crate::request::{Request, RequestLimits, normalize};
use crate::route::RouteStore;
use bytes::Bytes;
use http::header;
use http::header::HeaderName;
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use std::sync::Arc;
use std::sync::atomic::Ordering;

pub type ResponseBody = BoxBody<Bytes, std::io::Error>;

pub const SERVER_TOKEN: &str = "naru";

const ALT_SVC: HeaderName = HeaderName::from_static("alt-svc");
const VIA: HeaderName = HeaderName::from_static("via");

/// The HTTP-01 well-known prefix. A request under it is answered from the
/// Supabase, never from the routing table.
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
    clients: crate::proxy::Clients,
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
            clients: crate::proxy::Clients::new(),
        })
    }

    /// Answer an HTTP-01 challenge from memory.
    ///
    /// The CA reaches whichever edge the load balancer picks, rarely the one
    /// that created the order, so answers are published to Supabase —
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
        forwarded_for: &crate::listen::ForwardedFor,
        sni: Option<&str>,
    ) -> http::Response<ResponseBody>
    where
        B: hyper::body::Body<Data = Bytes> + Send + 'static,
        B::Error: std::error::Error + Send + Sync + 'static,
    {
        let request = match normalize(&parts, &self.limits) {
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
        let entry = table.host(&request.host.name);
        let response_headers = entry.map(|entry| Arc::clone(&entry.response_headers));

        // Issuance takes precedence over routing: a host whose upstream is
        // misconfigured must still be able to renew its certificate.
        if let Some(token) = acme_challenge_token(&request.path) {
            let response = self.acme_response(&request, token, is_head(&parts));
            return self.finish_secure(response, response_headers.as_deref());
        }

        let Some(route) = entry.and_then(|entry| entry.route_for(&request.path)) else {
            return self.finish_secure(status_response(404), response_headers.as_deref());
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
            return self.finish_secure(status_response(503), response_headers.as_deref());
        };

        let outcome = crate::proxy::forward(
            &self.clients,
            body,
            parts.headers,
            // A `HeaderValue` clone is a refcount on shared bytes, and keeping
            // the original alive lets the access line reuse the same text.
            // A `HeaderValue` clone is a refcount on shared bytes, which is what
            // lets the connection keep the original for every later request.
            forwarded_for.as_ref().clone(),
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
        log_request(
            &request,
            forwarded_for.as_str(),
            response.status().as_u16(),
            &route.upstream.url,
        );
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
            response.headers_mut().insert(ALT_SVC, value.clone());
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
    ) -> http::Response<ResponseBody> {
        let request = match normalize(parts, &self.limits) {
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
    upstream: crate::proxy::UpstreamResponse,
    permit: tokio::sync::OwnedSemaphorePermit,
) -> http::Response<ResponseBody> {
    let (mut parts, body) = upstream.into_parts();
    crate::proxy::filter_response_headers(&mut parts.headers);
    parts
        .headers
        .insert(header::SERVER, http::HeaderValue::from_static(SERVER_TOKEN));
    parts
        .headers
        .append(VIA, http::HeaderValue::from_static("1.1 naru"));
    http::Response::from_parts(parts, body.with_permit(permit).boxed())
}

fn https_redirect(request: &Request) -> http::Response<ResponseBody> {
    // The path is canonical, which is to say decoded. Put back on the wire as
    // is, a decoded '?' or '#' would move part of the path into the query or
    // the fragment of the URL the client then requests over TLS; the query is
    // already in wire form and stays untouched.
    let mut location = format!("https://{}", request.host.authority());
    crate::proxy::encode_path(&request.path, &mut location);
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

/// The access line.
///
/// Every field is handed over as text rather than as something to format. A
/// `%value` reaches the subscriber as an opaque thing to render, which sends
/// even a `&str` through the general formatting machinery once per field per
/// request; a `&str` is recorded as itself. The rendered line is identical.
fn log_request(request: &Request, peer: &str, status: u16, upstream: &url::Url) {
    tracing::info!(
        peer,
        host = request.host.name.as_str(),
        method = request.method.as_str(),
        version = request.version.as_str(),
        path = request.path.as_str(),
        status,
        upstream = upstream.as_str(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route::{Matcher, Route, RouteTable, Upstream};
    use std::collections::HashMap;
    use std::time::Duration;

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

    /// A whole proxied exchange, against a socket rather than a mock.
    ///
    /// The forwarding path is where most of this crate's optimization went —
    /// header maps reused in place, bodies relayed without adapters, the peer
    /// rendered once per connection — and every one of those changes is the
    /// kind that a unit test on a helper still passes while the assembled hop
    /// forwards the wrong thing. So this one starts an origin, asks naru for a
    /// page through it, and inspects what actually arrived at each end.
    #[tokio::test]
    async fn a_proxied_exchange_reaches_a_real_origin_and_comes_back_intact() {
        use http_body_util::BodyExt;
        use hyper::service::service_fn;
        use std::sync::Mutex;

        // What the origin saw, so the assertions can be about the request naru
        // built rather than only the response it returned.
        let seen: Arc<Mutex<Option<http::HeaderMap>>> = Arc::new(Mutex::new(None));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = listener.local_addr().unwrap();
        let recorder = Arc::clone(&seen);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let recorder = Arc::clone(&recorder);
                tokio::spawn(async move {
                    let service =
                        service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                            *recorder.lock().unwrap() = Some(request.headers().clone());
                            async move {
                                http::Response::builder()
                                    .header("content-type", "text/plain")
                                    .header("connection", "keep-alive")
                                    .header("x-from-origin", "yes")
                                    .header("x-remove-from-origin", "yes")
                                    .body(http_body_util::Full::new(Bytes::from_static(
                                        b"origin body",
                                    )))
                            }
                        });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                        .await;
                });
            }
        });

        // `internal`, because the origin is plaintext on a loopback address and
        // the public resolver exists to refuse exactly that.
        let store = Arc::new(RouteStore::new());
        let mut hosts = HashMap::new();
        hosts.insert(
            "example.com".to_string(),
            crate::route::HostEntry {
                routes: vec![Route {
                    matcher: Matcher::parse("/app/*").unwrap(),
                    upstream: Arc::new(Upstream::new(
                        url::Url::parse(&format!("http://{origin}")).unwrap(),
                        true,
                        true,
                        false,
                        Duration::from_secs(5),
                        4,
                    )),
                    request_headers: Arc::new(vec![
                        (http::HeaderName::from_static("x-keep"), None),
                        (
                            http::HeaderName::from_static("x-set-on-request"),
                            Some(http::HeaderValue::from_static("route")),
                        ),
                    ]),
                }],
                response_headers: Arc::new(vec![
                    (http::HeaderName::from_static("x-remove-from-origin"), None),
                    (
                        http::HeaderName::from_static("x-set-by-site"),
                        Some(http::HeaderValue::from_static("1")),
                    ),
                ]),
            },
        );
        store.swap(Arc::new(RouteTable::new(hosts)));
        let engine = Engine::new(
            store,
            RequestLimits {
                max_target_bytes: 8192,
                max_path_bytes: 4096,
                max_headers: 100,
                max_header_bytes: 16384,
            },
            1024,
            None,
            crate::acme::ChallengeAnswers::new(),
        );

        let mut parts = parts("example.com", "/app/page?q=1");
        // Two headers the origin must never see: one hop-by-hop by name, and
        // one the client nominated through `Connection`.
        parts
            .headers
            .insert("connection", http::HeaderValue::from_static("x-nominated"));
        parts
            .headers
            .insert("x-nominated", http::HeaderValue::from_static("secret"));
        parts.headers.insert(
            "x-forwarded-for",
            http::HeaderValue::from_static("203.0.113.99"),
        );
        parts
            .headers
            .insert("x-keep", http::HeaderValue::from_static("kept"));
        parts
            .headers
            .insert("x-set-on-request", http::HeaderValue::from_static("client"));

        let forwarded_for = crate::listen::ForwardedFor::from_peer("198.51.100.7".parse().unwrap());
        let response = engine
            .handle_secure(
                parts,
                http_body_util::Empty::<Bytes>::new(),
                &forwarded_for,
                Some("example.com"),
            )
            .await;

        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["x-from-origin"], "yes");
        assert_eq!(response.headers()["x-set-by-site"], "1");
        assert!(!response.headers().contains_key("x-remove-from-origin"));
        // The origin's hop-by-hop header is the origin's business, not the
        // client's.
        assert!(!response.headers().contains_key("connection"));
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"origin body");

        let sent = seen
            .lock()
            .unwrap()
            .clone()
            .expect("the origin was reached");
        // `strip_prefix` means the origin is asked for what is left of the
        // path, and the query rides along.
        assert_eq!(sent["host"], origin.to_string());
        assert_eq!(sent["x-forwarded-proto"], "https");
        assert_eq!(sent["x-forwarded-host"], "example.com");
        // Rewritten, never appended to: the client's own value is attacker
        // controlled and must not reach the origin.
        assert_eq!(sent["x-forwarded-for"], "198.51.100.7");
        // One value, not two: rewritten rather than appended to.
        assert_eq!(sent.get_all("x-forwarded-for").iter().count(), 1);
        assert_eq!(sent["via"], "1.1 naru");
        assert!(!sent.contains_key("x-keep"));
        assert_eq!(sent["x-set-on-request"], "route");
        assert!(!sent.contains_key("x-nominated"));
    }

    #[tokio::test]
    async fn known_hosts_are_redirected_to_https_with_path_and_query() {
        let engine = engine_with("example.com");
        let response = engine
            .handle_plaintext(&parts("example.com", "/docs/a?x=1&y=2"))
            .await;
        assert_eq!(response.status(), 308);
        assert_eq!(
            response.headers().get(header::LOCATION).unwrap(),
            "https://example.com/docs/a?x=1&y=2"
        );

        let response = engine
            .handle_plaintext(&parts("example.com:8443", "/docs"))
            .await;
        assert_eq!(response.status(), 308);
        assert_eq!(
            response.headers().get(header::LOCATION).unwrap(),
            "https://example.com:8443/docs"
        );
    }

    /// The redirect target has to survive the client's own decode pass, exactly
    /// as a forwarded path has to survive the origin's. A canonical path is
    /// already decoded, so putting it into `Location` unescaped moved part of
    /// the path into the query: `/a%3Fb?x=1` was redirected to `/a?b?x=1`.
    #[tokio::test]
    async fn a_redirect_target_round_trips_through_the_client_that_follows_it() {
        let engine = engine_with("example.com");
        for (target, expected) in [
            ("/a%3Fb?x=1", "https://example.com/a%3Fb?x=1"),
            ("/a%23b", "https://example.com/a%23b"),
            ("/a%25b", "https://example.com/a%25b"),
            ("/a%20b", "https://example.com/a%20b"),
        ] {
            let response = engine.handle_plaintext(&parts("example.com", target)).await;
            assert_eq!(response.status(), 308);
            let location = response.headers().get(header::LOCATION).unwrap();
            assert_eq!(location, expected, "redirecting {target}");
        }
    }

    #[tokio::test]
    async fn unknown_hosts_are_not_reflected_into_a_location() {
        let engine = engine_with("example.com");
        let response = engine
            .handle_plaintext(&parts("attacker.example", "/p"))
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
        let forwarded_for = crate::listen::ForwardedFor::from_peer("127.0.0.1".parse().unwrap());
        let challenge = "/.well-known/acme-challenge/tok";

        let misdirected = engine
            .handle_secure(
                parts("other.example", challenge),
                http_body_util::Empty::<Bytes>::new(),
                &forwarded_for,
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
                &forwarded_for,
                None,
            )
            .await;
        assert_eq!(nameless.status(), 421);

        // Agreeing names are answered on their merits.
        let answered = engine
            .handle_secure(
                parts("example.com", challenge),
                http_body_util::Empty::<Bytes>::new(),
                &forwarded_for,
                Some("example.com"),
            )
            .await;
        assert_eq!(answered.status(), 404);
    }

    #[tokio::test]
    async fn site_headers_ride_on_secure_responses_and_plaintext_redirects() {
        let engine = engine_with("example.com");
        let forwarded_for = crate::listen::ForwardedFor::from_peer("127.0.0.1".parse().unwrap());

        // An edge-owned response with no upstream involved. HSTS describes the
        // host, not the response, so it belongs on this one too.
        let secure = engine
            .handle_secure(
                parts("example.com", "/.well-known/acme-challenge/tok"),
                http_body_util::Empty::<Bytes>::new(),
                &forwarded_for,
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
        let plain = engine.handle_plaintext(&parts("example.com", "/")).await;
        assert_eq!(plain.status(), 308);
        assert_eq!(plain.headers()["x-site-version"], "1");
        assert!(!plain.headers().contains_key(header::CACHE_CONTROL));
        assert!(
            plain
                .headers()
                .get(header::STRICT_TRANSPORT_SECURITY)
                .is_none()
        );

        // HTTP-01 must stay an edge/CA exchange, free of tenant policy.
        let challenge = engine
            .handle_plaintext(&parts("example.com", "/.well-known/acme-challenge/token"))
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
        let response = engine
            .handle_plaintext(&parts("new.example", "/.well-known/acme-challenge/tok"))
            .await;
        assert_eq!(
            response.status(),
            200,
            "a host with no route must still validate"
        );

        let missing = engine
            .handle_plaintext(&parts("new.example", "/.well-known/acme-challenge/other"))
            .await;
        assert_eq!(missing.status(), 404);
    }

    #[tokio::test]
    async fn challenges_are_not_answered_when_issuance_is_off() {
        let engine = engine_with("example.com");
        let response = engine
            .handle_plaintext(&parts("example.com", "/.well-known/acme-challenge/tok"))
            .await;
        assert_eq!(response.status(), 404);
    }
}
