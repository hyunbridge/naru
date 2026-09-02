//! Connection acceptance: HTTP/1.1 and HTTP/2 over TCP, HTTP/3 over QUIC.
//!
//! Listeners own framing and connection lifetime and nothing else. They hand
//! `http` parts and a body to [`crate::serve::Engine`], which is why a third
//! transport is a new listener rather than a second dispatch path.

use crate::serve::{Engine, ResponseBody};
#[cfg(feature = "h3")]
use bytes::{Buf, Bytes};
#[cfg(feature = "h3")]
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Incoming;
use hyper::server::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};

/// The already-validated value an origin should receive as `x-forwarded-for`.
///
/// TCP peer addresses cannot change during a connection, so formatting this
/// once avoids rebuilding the same string and reparsing it as a header on every
/// keep-alive request. It travels as a request extension instead of an inbound
/// header: synthetic metadata must not change the limits applied to the bytes
/// the client actually sent, and it must never be confused with an untrusted
/// client-supplied forwarding header.
#[derive(Clone, Debug)]
pub(crate) struct ForwardedFor {
    value: http::HeaderValue,
}

impl ForwardedFor {
    pub(crate) fn from_peer(peer: IpAddr) -> Self {
        Self {
            value: http::HeaderValue::from_str(&peer.to_string())
                .expect("an IP address is a valid HTTP header value"),
        }
    }
}

impl ForwardedFor {
    /// The rendered address, for the access line.
    ///
    /// An IP address is ASCII by construction, so this cannot fail; taking it
    /// as text keeps the log from formatting the same address a second time.
    pub(crate) fn as_str(&self) -> &str {
        self.value.to_str().unwrap_or_default()
    }
}

impl AsRef<http::HeaderValue> for ForwardedFor {
    fn as_ref(&self) -> &http::HeaderValue {
        &self.value
    }
}

impl From<ForwardedFor> for http::HeaderValue {
    fn from(forwarded_for: ForwardedFor) -> Self {
        forwarded_for.value
    }
}

/// Immutable state shared by every request on one TLS-over-TCP connection.
/// Keeping it behind one `Arc` replaces separate per-request refcount traffic
/// for the engine and SNI, and gives the request service a single capture.
struct SecureConnection {
    engine: Arc<Engine>,
    sni: Option<Box<str>>,
    forwarded_for: ForwardedFor,
}

async fn handle_secure_request(
    connection: Arc<SecureConnection>,
    request: hyper::Request<Incoming>,
) -> Result<http::Response<ResponseBody>, std::convert::Infallible> {
    let (parts, body) = request.into_parts();
    Ok(connection
        .engine
        .handle_secure(
            parts,
            body,
            &connection.forwarded_for,
            connection.sni.as_deref(),
        )
        .await)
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
    /// Ceiling on hyper's HTTP/1 read buffer, sized from the request limits so
    /// that raising them cannot leave the parser rejecting first.
    pub max_head_buffer: usize,
}
/// HTTP/2 keep-alive probing, so a peer that vanishes without a FIN releases
/// its connection slot instead of holding it until the process restarts.
const H2_KEEPALIVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);
/// The HTTP/2 flow-control window, held at the protocol default rather than
/// hyper's larger one. Applied to both the connection and each stream, in both
/// directions: the same number bounds what an origin can put in flight toward
/// this process. See [`http2_builder`] and `proxy::client`.
pub const H2_FLOW_CONTROL_WINDOW: u32 = 65_535;
const H2_KEEPALIVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// How long to wait before accepting again once the process is out of
/// descriptors. Long enough that in-flight connections get scheduled and
/// close, short enough to be invisible once they have.
const ACCEPT_BACKOFF: std::time::Duration = std::time::Duration::from_millis(50);

/// Whether an accept failed because there was nothing left to accept it with,
/// as opposed to because the connection itself went away.
fn out_of_descriptors(error: &std::io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EMFILE) | Some(libc::ENFILE) | Some(libc::ENOBUFS) | Some(libc::ENOMEM)
    )
}

pub async fn bind(addr: &str) -> std::io::Result<(TcpListener, SocketAddr)> {
    let listener = TcpListener::bind(addr).await?;
    let local = listener.local_addr()?;
    Ok((listener, local))
}

pub async fn serve_plaintext(
    engine: Arc<Engine>,
    listener: TcpListener,
    limits: ConnectionLimits,
    shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    // Plaintext answers a challenge or points at https; neither needs to know
    // who asked, so the peer is not carried past the accept.
    accept_loop(listener, limits, shutdown, move |stream, _peer, watcher| {
        let engine = Arc::clone(&engine);
        async move {
            let service = hyper::service::service_fn(move |request: hyper::Request<Incoming>| {
                let engine = Arc::clone(&engine);
                async move {
                    let (parts, _body) = request.into_parts();
                    Ok::<_, std::convert::Infallible>(engine.handle_plaintext(&parts).await)
                }
            });
            let conn = http1_builder(&limits).serve_connection(TokioIo::new(stream), service);
            let _ = watcher.watch(conn).await;
        }
    })
    .await
}

pub async fn serve_tls(
    engine: Arc<Engine>,
    listener: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    limits: ConnectionLimits,
    shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    accept_loop(listener, limits, shutdown, move |stream, peer, watcher| {
        let engine = Arc::clone(&engine);
        let acceptor = acceptor.clone();
        async move {
            // A plaintext request on the TLS port is a mistake worth naming.
            // Left to rustls it fails as a TLS alert, which a client reads as
            // bytes with no status line — curl calls it "Received HTTP/0.9 when
            // not allowed", which reads as this server being broken rather than
            // as `http://` on an `https://` port. nginx and Go both answer in
            // plaintext instead, and so does this.
            match tokio::time::timeout(limits.tls_handshake_timeout, plaintext_probe(&stream)).await
            {
                Ok(Ok(true)) => return refuse_plaintext(stream).await,
                Ok(Ok(false)) => {}
                // Nothing arrived, or the peer left. Either way there is no
                // handshake to attempt.
                _ => return,
            }

            let Ok(Ok(tls)) =
                tokio::time::timeout(limits.tls_handshake_timeout, acceptor.accept(stream)).await
            else {
                return;
            };
            let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
            // The name this connection's certificate was chosen for. Every
            // request on it is checked against it, so a client cannot be served
            // one host's route under another host's certificate.
            let sni: Option<Box<str>> = tls
                .get_ref()
                .1
                .server_name()
                .map(|name| name.to_ascii_lowercase().into_boxed_str());
            let io = TokioIo::new(tls);
            let connection = Arc::new(SecureConnection {
                engine,
                sni,
                forwarded_for: ForwardedFor::from_peer(peer),
            });
            // Whether this connection has produced a request yet, which for
            // HTTP/2 is the only visible evidence that the preface arrived.
            let started = Arc::new(AtomicBool::new(false));
            let service = {
                let started = Arc::clone(&started);
                hyper::service::service_fn(move |request: hyper::Request<Incoming>| {
                    started.store(true, Ordering::Relaxed);
                    handle_secure_request(Arc::clone(&connection), request)
                })
            };
            if h2 {
                // A peer that completes the TLS handshake and then sends
                // nothing holds its connection slot indefinitely: the
                // header-read timeout below is HTTP/1 only, and hyper's HTTP/2
                // keep-alive pings cannot start before the connection is
                // established, which is exactly what the missing preface
                // prevents. So the first request gets the same budget an
                // HTTP/1 request head gets, and once one has arrived the
                // connection is left alone — nginx bounds a new HTTP/2
                // connection with `client_header_timeout` the same way, and a
                // legitimate long-lived connection must not acquire a deadline.
                let conn = watcher.watch(http2_builder(&limits).serve_connection(io, service));
                tokio::pin!(conn);
                match tokio::time::timeout(limits.header_read_timeout, &mut conn).await {
                    Ok(_) => {}
                    Err(_) if started.load(Ordering::Relaxed) => {
                        let _ = conn.await;
                    }
                    Err(_) => {}
                }
            } else {
                let conn = http1_builder(&limits).serve_connection(io, service);
                let _ = watcher.watch(conn).await;
            }
        }
    })
    .await
}

/// Accept QUIC connections and answer HTTP/3 on them.
///
/// The claim `serve.rs` has been making — that a third transport is a listener
/// and a body adapter, not a second dispatch path — is discharged here. Nothing
/// below `Engine` knows this exists: the request arrives as the same `http`
/// parts, the response leaves as the same body.
#[cfg(feature = "h3")]
pub async fn serve_h3(
    engine: Arc<Engine>,
    endpoint: quinn::Endpoint,
    limits: ConnectionLimits,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let slots = Arc::new(Semaphore::new(limits.max_connections as usize));
    // Held rather than detached: `endpoint.close` severs every connection at
    // once, so shutdown has to be able to wait for them the way the TCP path
    // waits on its graceful watcher.
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = endpoint.accept() => {
                let Some(incoming) = accepted else { break };
                let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else { continue };
                let engine = Arc::clone(&engine);
                let shutdown = shutdown.clone();
                connections.spawn(async move {
                    let _slot = permit;
                    if let Err(error) = serve_quic_connection(engine, incoming, shutdown).await {
                        tracing::debug!(%error, "http/3 connection ended");
                    }
                });
            }
            // Reaping as they finish, so a long-lived listener does not
            // accumulate a handle per connection it ever served.
            Some(_) = connections.join_next() => {}
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
            }
        }
    }
    // Each connection has its own copy of the signal and is sending GOAWAY;
    // give them the drain window before the endpoint stops answering at all.
    let drain = async { while connections.join_next().await.is_some() {} };
    let _ = tokio::time::timeout(DRAIN_TIMEOUT, drain).await;
    endpoint.close(0u32.into(), b"shutting down");
    // `close` has already sent CONNECTION_CLOSE; this only lets it be
    // retransmitted, and must not spend the drain budget a second time — the
    // whole shutdown is bounded by NARU_SHUTDOWN_TIMEOUT_SECS above it.
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), endpoint.wait_idle()).await;
    Ok(())
}

#[cfg(feature = "h3")]
async fn serve_quic_connection(
    engine: Arc<Engine>,
    incoming: quinn::Incoming,
    mut shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let connection = incoming.await?;
    // The name the certificate was chosen for, exactly as on TCP, so the same
    // host check applies to a transport that never sees a TLS record.
    let sni: Option<Arc<str>> = connection
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|data| data.server_name.clone())
        .map(|name| name.to_ascii_lowercase().into());

    // A QUIC connection survives its peer changing address, so the peer is read
    // per request rather than once: a migrated client would otherwise be
    // forwarded — and rate-limited, and logged — under an address it left.
    let quic = connection.clone();
    let mut h3 = h3::server::builder()
        // h3 buffers a whole field section before anything can inspect it, and
        // its own ceiling is unbounded. The engine's header limit rejects the
        // request afterwards, which is too late to matter for the memory.
        .max_field_section_size(engine.limits.max_header_bytes)
        .build(h3_quinn::Connection::new(connection))
        .await?;

    let mut requests = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = h3.accept() => {
                let Some(resolver) = accepted? else { break };
                let engine = Arc::clone(&engine);
                let sni = sni.clone();
                let peer = quic.remote_address().ip();
                requests.spawn(async move {
                    if let Err(error) = serve_h3_request(engine, resolver, peer, sni).await {
                        tracing::debug!(%error, "http/3 request failed");
                    }
                });
            }
            Some(_) = requests.join_next() => {}
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
            }
        }
    }
    // GOAWAY names the last request this connection will answer, so a client
    // knows which of its own requests to retry elsewhere rather than inferring
    // it from a connection that simply stopped. Sending it a second time when
    // `accept` already did is a no-op.
    let _ = h3.shutdown(0).await;
    // In-flight streams are independent of the accept loop, but they belong to
    // this connection: it stays open until they have sent their last frame.
    while requests.join_next().await.is_some() {}
    Ok(())
}

#[cfg(feature = "h3")]
async fn serve_h3_request(
    engine: Arc<Engine>,
    resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
    peer: IpAddr,
    sni: Option<Arc<str>>,
) -> anyhow::Result<()> {
    let (request, stream) = resolver.resolve_request().await?;
    let (mut send, recv) = stream.split();
    let (parts, _) = request.into_parts();

    // Unlike TCP, QUIC permits address migration. Cache only for this request,
    // after `remote_address` was read in the accept loop, so a migrated client
    // is never forwarded under the address used by an earlier stream.
    let forwarded_for = ForwardedFor::from_peer(peer);

    // The body adapter. h3 hands over buffers; `Engine` wants an `http_body`.
    // The `Option` in the state is what ends the stream after an error, rather
    // than polling a broken stream forever.
    let body = StreamBody::new(futures_util::stream::unfold(
        Some(recv),
        |state| async move {
            let mut recv = state?;
            match recv.recv_data().await {
                Ok(Some(mut buf)) => {
                    let chunk = buf.copy_to_bytes(buf.remaining());
                    Some((Ok(hyper::body::Frame::data(chunk)), Some(recv)))
                }
                Ok(None) => None,
                Err(error) => Some((Err(std::io::Error::other(error)), None)),
            }
        },
    ));

    let response = engine
        .handle_secure(parts, body, &forwarded_for, sni.as_deref())
        .await;
    let (mut parts, mut body) = response.into_parts();
    // hyper stamps `Date` on everything it encodes; h3 does not, so this is the
    // one transport that still has to say it.
    parts.headers.insert(
        http::header::DATE,
        http::HeaderValue::from_str(&httpdate::fmt_http_date(std::time::SystemTime::now()))
            .expect("an IMF-fixdate is a valid header value"),
    );
    send.send_response(http::Response::from_parts(parts, ()))
        .await?;
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame?.into_data() {
            send.send_data(data).await?;
        }
    }
    send.finish().await?;
    Ok(())
}

/// Whether the first byte on the wire begins an HTTP request rather than TLS.
///
/// `peek` does not consume, so a real handshake reaches rustls untouched. A TLS
/// record starts with its content type — 0x16 for a handshake — and every HTTP
/// method starts with an uppercase letter, so one byte separates them without
/// guessing.
async fn plaintext_probe(stream: &tokio::net::TcpStream) -> std::io::Result<bool> {
    let mut first = [0u8; 1];
    match stream.peek(&mut first).await? {
        0 => Ok(false),
        _ => Ok(first[0].is_ascii_uppercase()),
    }
}

/// Say what went wrong, in the protocol the client actually spoke.
async fn refuse_plaintext(mut stream: tokio::net::TcpStream) {
    use tokio::io::AsyncWriteExt;

    // Take the request off the socket before answering. The probe only peeked,
    // and closing a connection with unread data still in the receive buffer
    // makes the kernel send RST rather than FIN — which can discard the very
    // response being written, putting the client back to seeing nothing useful.
    // Whatever is already buffered is enough; there is no reason to wait for a
    // request that will not be served.
    let mut scratch = [0u8; 4096];
    while let Ok(read) = stream.try_read(&mut scratch) {
        if read == 0 {
            break;
        }
    }
    const BODY: &str = "This is an HTTPS port. Send TLS.";
    let response = format!(
        "HTTP/1.1 400 Bad Request\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         Server: {}\r\n\r\n{BODY}",
        BODY.len(),
        crate::serve::SERVER_TOKEN,
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

fn http1_builder(limits: &ConnectionLimits) -> http1::Builder {
    let mut builder = http1::Builder::new();
    // hyper needs a timer installed before any of its timeouts can arm.
    builder.timer(TokioTimer::new());
    // Bounds how long a connection may hold a slot without sending a request
    // head. Applies per request, so keep-alive is unaffected.
    builder.header_read_timeout(limits.header_read_timeout);
    // Preserving or rewriting header-name case adds work and private request
    // metadata that no edge decision consumes. rustls accepts vectored writes
    // but builds a temporary slice vector for them; flattening the small head
    // and body used by the common path avoids that allocation and lets them
    // enter one TLS record together.
    builder.preserve_header_case(false);
    builder.title_case_headers(false);
    builder.writev(false);
    // Pipelining is accepted, but delaying a completed response in hope of a
    // following one raises latency for the overwhelmingly sequential case.
    builder.pipeline_flush(false);
    // hyper grows this buffer to 8 KiB + 4 KiB per header it will accept —
    // about 408 KiB — before the engine's own header limit ever runs. On a
    // 1 GB edge that is most of a megabyte per connection spent parsing a head
    // that will be rejected at 16 KiB anyway.
    builder.max_buf_size(limits.max_head_buffer);
    builder
}

fn http2_builder(limits: &ConnectionLimits) -> http2::Builder<TokioExecutor> {
    let mut builder = http2::Builder::new(TokioExecutor::new());
    builder.timer(TokioTimer::new());
    // Flow-control windows are pinned to the protocol default of 65,535 bytes.
    // A larger connection window would let an attacker put nearly its full
    // increase in flight while bodies wait to be consumed, and it does not help
    // the small-response workload measured here. Hyper does not leave them
    // there on its own — it raises both to 1 MiB unless told otherwise, which
    // is sixteen times the intended ceiling on every connection.
    builder.initial_connection_window_size(H2_FLOW_CONTROL_WINDOW);
    builder.initial_stream_window_size(H2_FLOW_CONTROL_WINDOW);
    builder.max_concurrent_streams(limits.max_streams);
    builder.keep_alive_interval(H2_KEEPALIVE_INTERVAL);
    builder.keep_alive_timeout(H2_KEEPALIVE_TIMEOUT);
    builder
}

/// Accept until shutdown, bounding concurrency and handing each socket to
/// `serve_conn` under the graceful-shutdown watcher.
///
/// Connections deliberately have no overall deadline: a slow link and an idle
/// keep-alive connection are both legitimate. Liveness is bounded by the
/// header-read timeout and HTTP/2 keep-alive probes instead.
async fn accept_loop<F, Fut>(
    listener: TcpListener,
    limits: ConnectionLimits,
    mut shutdown: watch::Receiver<bool>,
    serve_conn: F,
) -> std::io::Result<()>
where
    F: Fn(tokio::net::TcpStream, IpAddr, hyper_util::server::graceful::Watcher) -> Fut
        + Send
        + Sync
        + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let graceful = GracefulShutdown::new();
    let slots = Arc::new(Semaphore::new(limits.max_connections as usize));
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                // Accept failures are per-connection or recoverable resource
                // errors; keep the listener alive and apply backoff as needed.
                let (stream, peer) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        tracing::warn!(%error, "accept failed");
                        if out_of_descriptors(&error) {
                            // This one does not clear inside the loop. Retrying
                            // at full speed spends the CPU that the connections
                            // already accepted need in order to finish and hand
                            // a descriptor back.
                            tokio::time::sleep(ACCEPT_BACKOFF).await;
                        }
                        continue;
                    }
                };
                // At the limit, refuse immediately rather than queueing work
                // that would make every other connection slower.
                let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let future = serve_conn(stream, peer.ip(), graceful.watcher());
                tokio::spawn(async move {
                    let _slot = permit;
                    future.await;
                });
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
            }
        }
    }
    // Signal GOAWAY/close to watched connections and wait, bounded.
    let _ = tokio::time::timeout(DRAIN_TIMEOUT, graceful.shutdown()).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::RequestLimits;
    use crate::route::RouteStore;
    use rustls_pki_types::pem::PemObject;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn only_descriptor_exhaustion_earns_the_accept_backoff() {
        // The two that mean "no descriptor left" back off; the ones that mean
        // "that one connection is gone" retry immediately, because waiting on
        // them would stall every other client behind a departed one.
        for code in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            assert!(out_of_descriptors(&std::io::Error::from_raw_os_error(code)));
        }
        for code in [libc::ECONNABORTED, libc::EAGAIN, libc::EINTR, libc::EPROTO] {
            assert!(!out_of_descriptors(&std::io::Error::from_raw_os_error(
                code
            )));
        }
        assert!(!out_of_descriptors(&std::io::Error::other("no errno")));
    }

    fn limits() -> ConnectionLimits {
        ConnectionLimits {
            max_connections: 64,
            max_streams: 100,
            header_read_timeout: std::time::Duration::from_secs(15),
            tls_handshake_timeout: std::time::Duration::from_secs(10),
            max_head_buffer: 32 * 1024,
        }
    }

    #[test]
    fn forwarded_for_cache_is_distinct_for_each_peer() {
        let first = ForwardedFor::from_peer("192.0.2.10".parse().unwrap());
        let second = ForwardedFor::from_peer("2001:db8::20".parse().unwrap());

        assert_eq!(first.as_ref(), "192.0.2.10");
        assert_eq!(second.as_ref(), "2001:db8::20");
        assert_ne!(first.as_ref(), second.as_ref());
    }

    /// `http://` on the TLS port is a common mistake, and what a client is told
    /// about it is the whole value here. Left to rustls it gets alert bytes and
    /// reports something that sounds like a server defect.
    #[tokio::test]
    async fn a_plaintext_request_on_the_tls_port_is_answered_in_plaintext() {
        let engine = Engine::new(
            Arc::new(RouteStore::new()),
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
        let resolver = crate::certs::DynamicCertResolver::new(crate::acme::ChallengeAnswers::new());
        let rcgen::CertifiedKey {
            cert,
            signing_key: key_pair,
        } = rcgen::generate_simple_self_signed(vec!["example.test".to_owned()]).unwrap();
        let cert_pem = cert.pem();
        resolver
            .install_for_host("example.test", &cert_pem, &key_pair.serialize_pem())
            .unwrap();
        let acceptor =
            tokio_rustls::TlsAcceptor::from(Arc::new(crate::certs::server_config(resolver)));
        let (listener, addr) = bind("127.0.0.1:0").await.unwrap();
        let (tx, rx) = watch::channel(false);
        let server = tokio::spawn(serve_tls(engine, listener, acceptor, limits(), rx));

        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        tokio::io::AsyncReadExt::read_to_string(&mut stream, &mut response)
            .await
            .unwrap();
        assert!(
            response.starts_with("HTTP/1.1 400"),
            "a client that spoke HTTP must be answered in HTTP: {response}"
        );
        assert!(response.contains("HTTPS port"), "and told why: {response}");

        // And the probe must leave a real handshake alone. Reading the first
        // byte instead of peeking at it consumed the start of the ClientHello
        // and broke TLS on this port entirely, which the plaintext half of this
        // test could not see. Asserting failure would not have caught it
        // either — the handshake has to succeed.
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(
                rustls_pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                    .next()
                    .unwrap()
                    .unwrap(),
            )
            .unwrap();
        let connected = tokio_rustls::TlsConnector::from(Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ))
        .connect(
            rustls::pki_types::ServerName::try_from("example.test").unwrap(),
            tokio::net::TcpStream::connect(addr).await.unwrap(),
        )
        .await;
        assert!(
            connected.is_ok(),
            "the probe must hand an untouched ClientHello to rustls: {:?}",
            connected.err()
        );

        let _ = tx.send(true);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), server).await;
    }

    /// HTTP/2 has no header-read timeout and its keep-alive pings cannot start
    /// before the connection is established, so a peer that finished the TLS
    /// handshake and then sent no preface held its slot for good. A handful of
    /// those is a denial of service against `max_connections`.
    #[tokio::test]
    async fn an_http2_peer_that_never_sends_a_preface_loses_its_connection() {
        let rcgen::CertifiedKey {
            cert,
            signing_key: key_pair,
        } = rcgen::generate_simple_self_signed(vec!["example.test".to_owned()]).unwrap();
        let cert_pem = cert.pem();
        let resolver = crate::certs::DynamicCertResolver::new(crate::acme::ChallengeAnswers::new());
        resolver
            .install_for_host("example.test", &cert_pem, &key_pair.serialize_pem())
            .unwrap();
        let engine = Engine::new(
            Arc::new(RouteStore::new()),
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
        let acceptor =
            tokio_rustls::TlsAcceptor::from(Arc::new(crate::certs::server_config(resolver)));
        let mut limits = limits();
        limits.header_read_timeout = std::time::Duration::from_millis(200);
        let (listener, addr) = bind("127.0.0.1:0").await.unwrap();
        let (tx, rx) = watch::channel(false);
        let server = tokio::spawn(serve_tls(engine, listener, acceptor, limits, rx));

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(
                rustls_pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                    .next()
                    .unwrap()
                    .unwrap(),
            )
            .unwrap();
        let mut client = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"h2".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let connect = || {
            let connector = connector.clone();
            async move {
                connector
                    .connect(
                        rustls::pki_types::ServerName::try_from("example.test").unwrap(),
                        tokio::net::TcpStream::connect(addr).await.unwrap(),
                    )
                    .await
                    .unwrap()
            }
        };

        let mut silent = connect().await;
        // Read to the end rather than for a byte: hyper announces its SETTINGS
        // the moment the connection is up, so a single read succeeds whether or
        // not the connection is ever closed.
        let mut drained = Vec::new();
        let closed = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            silent.read_to_end(&mut drained),
        )
        .await;
        assert!(
            closed.is_ok(),
            "a connection that never sent a preface must not keep its slot"
        );

        // The other half of the claim, and the one a bad fix breaks: the
        // deadline covers the wait for a first request, not the connection. An
        // HTTP/2 connection that speaks is allowed to stay past it.
        let (mut sender, connection) = hyper::client::conn::http2::handshake(
            TokioExecutor::new(),
            TokioIo::new(connect().await),
        )
        .await
        .unwrap();
        tokio::spawn(connection);
        type EmptyBody = http_body_util::Empty<hyper::body::Bytes>;
        let request = |sender: &mut hyper::client::conn::http2::SendRequest<EmptyBody>| {
            sender.send_request(
                hyper::Request::builder()
                    .uri("https://example.test/")
                    .header("host", "example.test")
                    .body(EmptyBody::new())
                    .unwrap(),
            )
        };
        assert_eq!(request(&mut sender).await.unwrap().status(), 404);
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        assert_eq!(
            request(&mut sender).await.unwrap().status(),
            404,
            "an established connection must outlive the first-request deadline"
        );

        let _ = tx.send(true);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), server).await;
    }

    /// A keep-alive connection must survive more than one request. Wrapping a
    /// whole connection in a timeout silently severs long-lived HTTP/1.1
    /// connections and any download slower than the bound.
    #[tokio::test]
    async fn one_connection_serves_several_sequential_requests() {
        let engine = Engine::new(
            Arc::new(RouteStore::new()),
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
        let (listener, addr) = bind("127.0.0.1:0").await.unwrap();
        let (tx, rx) = watch::channel(false);
        let server = tokio::spawn(serve_plaintext(engine, listener, limits(), rx));

        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        for _ in 0..3 {
            stream
                .write_all(b"GET / HTTP/1.1\r\nHost: unknown.example\r\n\r\n")
                .await
                .unwrap();
            let mut buffer = [0u8; 256];
            let read = stream.read(&mut buffer).await.unwrap();
            assert!(read > 0, "the connection was closed between requests");
            let response = String::from_utf8_lossy(&buffer[..read]);
            assert!(
                response.starts_with("HTTP/1.1 404"),
                "unexpected: {response}"
            );
            assert!(
                !response.contains("Connection: close"),
                "unexpected: {response}"
            );
            // Pin hyper's automatic Date header, required by RFC 9110.
            assert!(
                response.to_ascii_lowercase().contains("\r\ndate: "),
                "hyper must supply the date header: {response}"
            );
        }

        let _ = tx.send(true);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), server).await;
    }

    /// The third transport, end to end: a real QUIC handshake, a real h3
    /// request, and the same answers the TLS listener gives. It covers what
    /// only exists on this path — the SNI carried out of a handshake with no
    /// TLS records, the field-section ceiling h3 leaves unbounded by default,
    /// and a listener that has to stop without hanging.
    ///
    /// Only compiled with the transport it tests, which means `cargo test`
    /// alone no longer covers it — CI has to run `--features h3` as well.
    #[cfg(feature = "h3")]
    #[tokio::test]
    async fn http3_answers_from_the_same_engine() {
        let engine = Engine::new(
            Arc::new(RouteStore::new()),
            RequestLimits {
                max_target_bytes: 8192,
                max_path_bytes: 4096,
                max_headers: 100,
                max_header_bytes: 16384,
            },
            1024,
            Some(http::HeaderValue::from_static("h3=\":443\"")),
            crate::acme::ChallengeAnswers::new(),
        );
        let resolver = crate::certs::DynamicCertResolver::new(crate::acme::ChallengeAnswers::new());
        let rcgen::CertifiedKey {
            cert,
            signing_key: key_pair,
        } = rcgen::generate_simple_self_signed(vec!["example.test".to_owned()]).unwrap();
        let cert_pem = cert.pem();
        resolver
            .install_for_host("example.test", &cert_pem, &key_pair.serialize_pem())
            .unwrap();

        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(
            crate::certs::quic_server_config(resolver),
        )
        .unwrap();
        let endpoint = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(crypto)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let addr = endpoint.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let server = tokio::spawn(serve_h3(engine, endpoint, limits(), rx));

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(
                rustls_pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                    .next()
                    .unwrap()
                    .unwrap(),
            )
            .unwrap();
        let mut tls =
            rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_root_certificates(roots)
                .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
        )));
        let connection = client
            .connect(addr, "example.test")
            .unwrap()
            .await
            .expect("the quic handshake must complete against the shared resolver");
        let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(connection))
            .await
            .unwrap();
        let driving =
            tokio::spawn(
                async move { futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await },
            );

        let status = |uri: &str, sender: &mut h3::client::SendRequest<_, Bytes>| {
            let request = http::Request::builder().uri(uri).body(()).unwrap();
            let mut sender = sender.clone();
            async move {
                let mut stream = sender.send_request(request).await?;
                stream.finish().await?;
                Ok::<_, h3::error::StreamError>(stream.recv_response().await?.status())
            }
        };

        assert_eq!(
            status("https://example.test/", &mut sender).await.unwrap(),
            404,
            "an unrouted host is a 404 here, exactly as it is over TCP"
        );

        // The 421 check compares the handshake name to the request host. Over
        // QUIC that name comes out of `handshake_data`, not a TLS record, so
        // this is the only place the check is proven for HTTP/3.
        assert_eq!(
            status("https://other.test/", &mut sender).await.unwrap(),
            421,
            "a host that is not the one the certificate was chosen for"
        );

        // h3 accepts an unbounded field section unless told otherwise, and the
        // engine's own header limit only applies once the bytes are already
        // buffered. Asserting the response status would not prove anything —
        // the engine answers 431 either way. What the ceiling changes is that
        // it reaches the client in SETTINGS, so the request is never sent.
        let oversized = http::Request::builder()
            .uri("https://example.test/")
            .header("x-big", "a".repeat(32 * 1024))
            .body(())
            .unwrap();
        assert!(
            matches!(
                sender.clone().send_request(oversized).await,
                Err(h3::error::StreamError::HeaderTooBig { .. })
            ),
            "the field-section ceiling must be advertised, not left to the engine"
        );

        // Shutdown must end the listener within the test deadline.
        let _ = tx.send(true);
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(5), server)
                .await
                .is_ok(),
            "the listener must stop when told to"
        );
        let _ = driving.await;
    }
}
