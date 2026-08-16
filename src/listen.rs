//! Connection acceptance for HTTP/1.1 and HTTP/2, plaintext and over TLS.
//!
//! Listeners own framing and connection lifetime and nothing else. They hand
//! `http` parts and a body to [`crate::serve::Engine`], which is why a third
//! transport is a new listener rather than a second dispatch path.

use crate::serve::{ConnectionLimits, Engine, ResponseBody};
use bytes::{Buf, Bytes};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Incoming;
use hyper::server::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::{watch, Semaphore};

/// HTTP/2 keep-alive probing, so a peer that vanishes without a FIN releases
/// its connection slot instead of holding it until the process restarts.
const H2_KEEPALIVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);
const H2_KEEPALIVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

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
    accept_loop(listener, limits, shutdown, move |stream, peer, watcher| {
        let engine = Arc::clone(&engine);
        async move {
            let service = hyper::service::service_fn(move |request: hyper::Request<Incoming>| {
                let engine = Arc::clone(&engine);
                async move {
                    let (parts, _body) = request.into_parts();
                    Ok::<_, std::convert::Infallible>(engine.handle_plaintext(&parts, peer).await)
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
            let Ok(Ok(tls)) =
                tokio::time::timeout(limits.tls_handshake_timeout, acceptor.accept(stream)).await
            else {
                return;
            };
            let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
            // The name this connection's certificate was chosen for. Every
            // request on it is checked against it, so a client cannot be served
            // one host's route under another host's certificate.
            let sni: Option<Arc<str>> = tls
                .get_ref()
                .1
                .server_name()
                .map(|name| name.to_ascii_lowercase().into());
            let io = TokioIo::new(tls);
            let service = hyper::service::service_fn(move |request: hyper::Request<Incoming>| {
                let engine = Arc::clone(&engine);
                let sni = sni.clone();
                async move {
                    let (parts, body) = request.into_parts();
                    Ok::<http::Response<ResponseBody>, std::convert::Infallible>(
                        engine
                            .handle_secure(parts, body, peer, sni.as_deref())
                            .await,
                    )
                }
            });
            if h2 {
                let conn = http2_builder(&limits).serve_connection(io, service);
                let _ = watcher.watch(conn).await;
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
pub async fn serve_h3(
    engine: Arc<Engine>,
    endpoint: quinn::Endpoint,
    limits: ConnectionLimits,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let slots = Arc::new(Semaphore::new(limits.max_connections as usize));
    loop {
        tokio::select! {
            accepted = endpoint.accept() => {
                let Some(incoming) = accepted else { break };
                let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else { continue };
                let engine = Arc::clone(&engine);
                tokio::spawn(async move {
                    let _slot = permit;
                    if let Err(error) = serve_quic_connection(engine, incoming).await {
                        tracing::debug!(%error, "http/3 connection ended");
                    }
                });
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
            }
        }
    }
    // Tell peers to stop using this endpoint, then let in-flight streams drain.
    endpoint.close(0u32.into(), b"shutting down");
    let _ = tokio::time::timeout(DRAIN_TIMEOUT, endpoint.wait_idle()).await;
    Ok(())
}

async fn serve_quic_connection(
    engine: Arc<Engine>,
    incoming: quinn::Incoming,
) -> anyhow::Result<()> {
    let connection = incoming.await?;
    let peer = connection.remote_address().ip();
    // The name the certificate was chosen for, exactly as on TCP, so the same
    // host check applies to a transport that never sees a TLS record.
    let sni: Option<Arc<str>> = connection
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|data| data.server_name.clone())
        .map(|name| name.to_ascii_lowercase().into());

    let mut h3 = h3::server::Connection::new(h3_quinn::Connection::new(connection)).await?;
    while let Some(resolver) = h3.accept().await? {
        let engine = Arc::clone(&engine);
        let sni = sni.clone();
        tokio::spawn(async move {
            if let Err(error) = serve_h3_request(engine, resolver, peer, sni).await {
                tracing::debug!(%error, "http/3 request failed");
            }
        });
    }
    Ok(())
}

async fn serve_h3_request(
    engine: Arc<Engine>,
    resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
    peer: IpAddr,
    sni: Option<Arc<str>>,
) -> anyhow::Result<()> {
    let (request, stream) = resolver.resolve_request().await?;
    let (mut send, recv) = stream.split();
    let (parts, _) = request.into_parts();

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
        .handle_secure(parts, body, peer, sni.as_deref())
        .await;
    let (parts, mut body) = response.into_parts();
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

fn http1_builder(limits: &ConnectionLimits) -> http1::Builder {
    let mut builder = http1::Builder::new();
    // hyper needs a timer installed before any of its timeouts can arm.
    builder.timer(TokioTimer::new());
    // Bounds how long a connection may hold a slot without sending a request
    // head. Applies per request, so keep-alive is unaffected.
    builder.header_read_timeout(limits.header_read_timeout);
    builder
}

fn http2_builder(limits: &ConnectionLimits) -> http2::Builder<TokioExecutor> {
    let mut builder = http2::Builder::new(TokioExecutor::new());
    builder.timer(TokioTimer::new());
    builder.max_concurrent_streams(limits.max_h2_streams);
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
                let (stream, peer) = accepted?;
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn limits() -> ConnectionLimits {
        ConnectionLimits {
            max_connections: 64,
            max_h2_streams: 100,
            header_read_timeout: std::time::Duration::from_secs(15),
            tls_handshake_timeout: std::time::Duration::from_secs(10),
        }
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
        }

        let _ = tx.send(true);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), server).await;
    }
}
