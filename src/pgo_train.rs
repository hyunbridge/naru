//! Loopback-only PGO workload entry point used by the manual refresh workflow.

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

pub async fn run() -> anyhow::Result<()> {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("crypto provider already installed"))?;
    match std::env::var("NARU_PGO_ROLE")?.as_str() {
        "origin" => return origin().await,
        "proxy" => {}
        role => anyhow::bail!("unknown NARU_PGO_ROLE {role:?}"),
    }

    let stdout = crate::CoalescingWriter::new(std::io::stdout(), Duration::from_millis(10));
    let (writer, guard) = tracing_appender::non_blocking(stdout);
    let dropped = writer.error_counter();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new("info"))
        .fmt_fields(tracing_subscriber::fmt::format::JsonFields::new())
        .event_format(crate::StreamingJson(crate::DirectSystemTime))
        .with_writer(writer)
        .init();

    let upstream = Arc::new(crate::route::Upstream::new(
        url::Url::parse("http://127.0.0.1:19081")?,
        true,
        false,
        false,
        Duration::from_secs(30),
        10_000,
    ));
    let mut hosts = HashMap::new();
    hosts.insert(
        "localhost".to_owned(),
        crate::route::HostEntry {
            routes: ["/api/*", "/64k", "/post"]
                .into_iter()
                .map(|pattern| crate::route::Route {
                    matcher: crate::route::Matcher::parse(pattern).unwrap(),
                    upstream: Arc::clone(&upstream),
                    request_headers: Arc::new(Vec::new()),
                })
                .collect(),
            response_headers: Arc::new(Vec::new()),
        },
    );
    let routes = Arc::new(crate::route::RouteStore::new());
    routes.swap(Arc::new(crate::route::RouteTable::new(hosts)));
    let challenges = crate::acme::ChallengeAnswers::new();
    let engine = crate::serve::Engine::new(
        routes,
        crate::request::RequestLimits {
            max_target_bytes: 8192,
            max_path_bytes: 4096,
            max_headers: 100,
            max_header_bytes: 16_384,
        },
        16 * 1024 * 1024,
        None,
        Arc::clone(&challenges),
    );
    let resolver = crate::certs::DynamicCertResolver::new(challenges);
    let key = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
    resolver.install_for_host(
        "localhost",
        &key.cert.pem(),
        &key.signing_key.serialize_pem(),
    )?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(crate::certs::server_config(resolver)));
    let limits = crate::listen::ConnectionLimits {
        max_connections: 10_000,
        max_streams: 100,
        header_read_timeout: Duration::from_secs(15),
        tls_handshake_timeout: Duration::from_secs(10),
        max_head_buffer: 32_768,
    };
    let (tls_listener, tls_addr) = crate::listen::bind("127.0.0.1:19443").await?;
    let (plain_listener, plain_addr) = crate::listen::bind("127.0.0.1:19080").await?;
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let tls = tokio::spawn(crate::listen::serve_tls(
        Arc::clone(&engine),
        tls_listener,
        acceptor,
        limits,
        shutdown_rx.clone(),
    ));
    let plain = tokio::spawn(crate::listen::serve_plaintext(
        Arc::clone(&engine),
        plain_listener,
        limits,
        shutdown_rx,
    ));
    eprintln!("PGO_READY tls={tls_addr} plain={plain_addr}");
    crate::shutdown_signal().await;
    shutdown_tx.send(true)?;
    tls.await??;
    plain.await??;

    use std::sync::atomic::Ordering::Relaxed;
    eprintln!(
        "PGO_END requests={} status2xx={} status3xx={} status4xx={} status5xx={} dropped_logs={}",
        engine.metrics.requests.load(Relaxed),
        engine.metrics.responses_2xx.load(Relaxed),
        engine.metrics.responses_3xx.load(Relaxed),
        engine.metrics.responses_4xx.load(Relaxed),
        engine.metrics.responses_5xx.load(Relaxed),
        dropped.dropped_lines(),
    );
    drop(guard);
    Ok(())
}

async fn origin() -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:19081").await?;
    let small = Bytes::from(vec![b'x'; 256]);
    let large = Bytes::from(vec![b'x'; 65_536]);
    eprintln!("PGO_READY origin=127.0.0.1:19081");
    loop {
        tokio::select! {
            _ = crate::shutdown_signal() => return Ok(()),
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let small = small.clone();
                let large = large.clone();
                tokio::spawn(async move {
                    let service = hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                        let payload = if request.uri().path() == "/64k" { large.clone() } else { small.clone() };
                        async move {
                            request.into_body().collect().await?;
                            Ok::<_, hyper::Error>(http::Response::builder()
                                .header("content-type", "application/octet-stream")
                                .header("content-length", payload.len())
                                .body(Full::new(payload))
                                .unwrap())
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        }
    }
}
