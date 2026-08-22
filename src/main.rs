//! Naru — a multi-tenant TLS-terminating edge.
//!
//! It terminates TLS, resolves a host and path to an upstream, and forwards.
//! It stores nothing and decides nothing: the routing table comes from the
//! control plane, and the last table loaded keeps serving through an outage.
//!
//! Edges are active-active. Every edge terminates every host, so every edge
//! needs every certificate — which is why issuance is coordinated rather than
//! per-node. See [`acme`].

mod acme;
mod canonical;
mod certs;
mod config;
mod control;
mod listen;
mod mgmt;
mod proxy;
mod request;
mod route;
mod serve;
mod supabase;

use acme::activate::Activator;
use acme::ca::Directory;
use acme::store::{AcmeStore, SupabaseStore};
use config::Config;
use control::Control;
use route::RouteStore;
use serve::Engine;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::watch;
use tracing::{info, warn};

pub(crate) fn apply_header_mutations(
    headers: &mut http::HeaderMap,
    mutations: &route::HeaderMutations,
) {
    for (name, value) in mutations {
        match value {
            Some(value) => {
                headers.insert(name.clone(), value.clone());
            }
            None => {
                headers.remove(name);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn header_mutations_set_and_remove() {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-remove", "old".parse().unwrap());
        super::apply_header_mutations(
            &mut headers,
            &vec![
                ("x-remove".parse().unwrap(), None),
                ("x-set".parse().unwrap(), Some("new".parse().unwrap())),
            ],
        );
        assert!(!headers.contains_key("x-remove"));
        assert_eq!(headers["x-set"], "new");
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .json()
        .init();

    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("could not install the rustls crypto provider"))?;

    let cfg = Config::from_env()?;
    cfg.validate()?;
    info!(edge_id = %cfg.edge_id, "starting Naru");

    let routes = Arc::new(RouteStore::new());
    let ready = Arc::new(AtomicBool::new(false));

    let client = match cfg.supabase_url.clone() {
        Some(url) => Some(
            supabase::Client::connect(supabase::Config {
                url,
                publishable_key: cfg.supabase_publishable_key.clone().unwrap_or_default(),
                email: cfg.auth_email.clone(),
                password: cfg.auth_password.clone(),
                session_path: Some(cfg.auth_session_path.clone()),
            })
            .await?,
        ),
        None => {
            warn!(
                "NARU_SUPABASE_URL is not set; serving an empty routing table (development only)"
            );
            ready.store(true, Ordering::SeqCst);
            None
        }
    };

    // Issuance needs both a directory and a control plane to coordinate through.
    let acme_store: Option<Arc<dyn AcmeStore>> = match (&client, &cfg.acme_directory_url) {
        (Some(client), Some(_)) => Some(Arc::new(SupabaseStore::new(client.clone()))),
        _ => None,
    };

    // Only advertised when HTTP/3 is actually being answered, on the port the
    // TLS listener uses — a client that acts on this and finds nothing has paid
    // a round trip for the privilege.
    let alt_svc = cfg
        .h3
        .then(|| cfg.https_addr.rsplit(':').next().unwrap_or("443"))
        .and_then(|port| http::HeaderValue::from_str(&format!("h3=\":{port}\"; ma=86400")).ok());

    // One set of challenge answers, shared by everything that has to serve one:
    // the request path for HTTP-01, the resolver for TLS-ALPN-01, and the
    // issuance loop that refreshes both.
    let challenges = acme::ChallengeAnswers::new();

    let engine = Engine::new(
        Arc::clone(&routes),
        cfg.request_limits,
        cfg.max_body_bytes,
        alt_svc,
        Arc::clone(&challenges),
    );

    // Route synchronization. Readiness means "there is a routing table", so an
    // edge with nothing to serve stays out of the balancer's rotation.
    if let Some(client) = &client {
        let control = Arc::new(Control::new(
            client.clone(),
            Arc::clone(&routes),
            Arc::clone(&engine.metrics),
        ));
        match control.sync().await {
            Ok(count) => {
                ready.store(true, Ordering::SeqCst);
                engine.metrics.record_route_sync();
                info!(routes = count, "initial routing table loaded");
            }
            Err(error) => warn!(%error, "initial route sync failed; starting unready"),
        }
        let ready = Arc::clone(&ready);
        let metrics = Arc::clone(&engine.metrics);
        let interval = cfg.sync_interval;
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                match control.sync().await {
                    Ok(count) => {
                        ready.store(true, Ordering::SeqCst);
                        metrics.record_route_sync();
                        tracing::debug!(routes = count, "routing table refreshed");
                    }
                    Err(error) => warn!(%error, "route sync failed; serving the last known table"),
                }
            }
        });
    }

    install_panic_hook(Arc::clone(&engine.metrics));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut listeners = Vec::new();

    // Built before the management listener so certificate expiry is reportable
    // from the first scrape, whether or not issuance ever populates it.
    let resolver = certs::DynamicCertResolver::new(Arc::clone(&challenges));

    let (mgmt_listener, mgmt_addr) = listen::bind(&cfg.mgmt_addr).await?;
    info!(addr = %mgmt_addr, "management listener");
    listeners.push(tokio::spawn(mgmt::serve(
        Arc::new(mgmt::Health {
            ready: Arc::clone(&ready),
            routes: Arc::clone(&routes),
            metrics: Arc::clone(&engine.metrics),
            resolver: Arc::clone(&resolver),
        }),
        mgmt_listener,
        shutdown_rx.clone(),
    )));

    if !cfg.http_addr.is_empty() {
        let (listener, addr) = listen::bind(&cfg.http_addr).await?;
        info!(addr = %addr, "plaintext listener (http-01 and redirects)");
        listeners.push(tokio::spawn(listen::serve_plaintext(
            Arc::clone(&engine),
            listener,
            cfg.connection_limits,
            shutdown_rx.clone(),
        )));
    }

    // The listener opens with no certificates at all. Every handshake is
    // refused until issuance activates one, and starts succeeding the moment it
    // does, with no restart — the socket is not what waits on the CA.
    if !cfg.https_addr.is_empty() {
        if acme_store.is_none() {
            warn!(
                "NARU_HTTPS_ADDR is set but issuance is not configured; every handshake will be refused"
            );
        }
        let acceptor =
            tokio_rustls::TlsAcceptor::from(Arc::new(certs::server_config(Arc::clone(&resolver))));
        let (listener, addr) = listen::bind(&cfg.https_addr).await?;
        info!(addr = %addr, "tls listener (h2 + http/1.1)");
        listeners.push(tokio::spawn(listen::serve_tls(
            Arc::clone(&engine),
            listener,
            acceptor,
            cfg.connection_limits,
            shutdown_rx.clone(),
        )));

        // Nested, and on the address the TCP listener resolved to rather than
        // the configured string: `NARU_HTTPS_ADDR` may name a host, which binds
        // over TCP and does not parse as a `SocketAddr`. HTTP/3 announced on a
        // port nothing answers on is worse than no HTTP/3.
        if cfg.h3 {
            let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(
                certs::quic_server_config(Arc::clone(&resolver)),
            )
            .map_err(|error| anyhow::anyhow!("quic tls configuration: {error}"))?;
            // Concurrent requests per connection is an operator's setting, not
            // quinn's default: without this the TLS listener honours it and the
            // QUIC one quietly does not.
            let mut transport = quinn::TransportConfig::default();
            transport.max_concurrent_bidi_streams(cfg.connection_limits.max_streams.into());
            let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
            server.transport_config(Arc::new(transport));
            let endpoint = quinn::Endpoint::server(server, addr)?;
            info!(addr = %addr, "quic listener (h3, udp)");
            listeners.push(tokio::spawn(listen::serve_h3(
                Arc::clone(&engine),
                endpoint,
                cfg.connection_limits,
                shutdown_rx.clone(),
            )));
        }
    }

    if let (Some(store), Some(directory)) = (acme_store, cfg.acme_directory_url.clone()) {
        let identity = Arc::new(acme::identity::load_or_create(
            &cfg.edge_id,
            &cfg.identity_key_path,
        )?);
        info!(public_key = %hex::encode(&identity.public_key), "edge identity ready");

        info!(%directory, "issuance enabled");
        tokio::spawn(acme::control::run(
            store,
            identity,
            Arc::new(Activator::new(Arc::clone(&resolver))),
            Arc::clone(&challenges),
            Arc::clone(&engine.metrics),
            acme::control::Settings {
                directory: Directory {
                    url: directory,
                    ca_bundle_path: cfg.acme_ca_bundle_path.clone(),
                },
                edge_id: cfg.edge_id.clone(),
                lease_ttl_secs: cfg.lease_ttl_secs,
                contact: cfg.acme_contact.clone(),
                eab: cfg.acme_eab_kid.clone().zip(cfg.acme_eab_hmac_key.clone()),
                agree_tos: cfg.acme_agree_tos,
            },
        ));
    }

    shutdown_signal().await;
    info!("shutdown signal received; draining");
    // Fail readiness first so the balancer stops sending new connections, then
    // drain. The delay is its health-check interval.
    ready.store(false, Ordering::SeqCst);
    tokio::time::sleep(cfg.drain_delay).await;
    let _ = shutdown_tx.send(true);
    if tokio::time::timeout(
        cfg.shutdown_timeout,
        futures_util::future::join_all(listeners),
    )
    .await
    .is_err()
    {
        warn!("listener drain timed out");
    }
    info!("shutdown complete");
    Ok(())
}

/// Send panics to the same place as every other log line, and count them.
///
/// A panicking task takes its connection down and nothing else — that
/// containment is why `panic = "abort"` was refused. But the default hook
/// writes unstructured text to stderr while everything else here is JSON on the
/// tracing subscriber, so a panic was the one failure that did not appear in
/// the log an operator actually reads, and no counter noticed it either.
///
/// The previous hook still runs, because it is what honours `RUST_BACKTRACE`.
fn install_panic_hook(metrics: Arc<serve::Metrics>) {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        metrics.panics.fetch_add(1, Ordering::Relaxed);
        tracing::error!(
            panic = %info,
            thread = std::thread::current().name().unwrap_or("unnamed"),
            "a task panicked; whatever it was serving is lost"
        );
        previous(info);
    }));
}

/// Wait for the signal an orchestrator actually sends.
///
/// Docker, Kubernetes, and systemd all stop a process with SIGTERM. Waiting
/// only on SIGINT means the drain above never runs where it matters: every
/// deployment would cut in-flight requests when the grace period ends in
/// SIGKILL.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminate.recv() => {}
            }
            return;
        }
        warn!("could not install a SIGTERM handler; falling back to SIGINT only");
    }
    let _ = tokio::signal::ctrl_c().await;
}
