//! Private management listener: `/livez`, `/readyz`, and `/metrics`.
//!
//! Bound to a private interface. It never serves tenant traffic and never
//! exposes route targets or credentials — only liveness, readiness, and counts.

use crate::metrics::Metrics;
use crate::route::RouteStore;
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::net::TcpListener;
use tokio::sync::watch;

pub struct Health {
    /// Set once the routing table has been loaded at least once. Readiness is
    /// about having something to serve, not about the process being up.
    pub ready: Arc<AtomicBool>,
    pub routes: Arc<RouteStore>,
    pub metrics: Arc<Metrics>,
    /// Read for certificate expiry, and for readiness when this edge is
    /// expected to terminate TLS. A host that has never activated a
    /// certificate is simply absent, which is the signal an alert wants.
    pub resolver: Arc<crate::certs::DynamicCertResolver>,
    /// Whether readiness requires a certificate. False where issuance is not
    /// configured at all, which is the development case: there is nothing to
    /// wait for and never will be.
    pub certs_required: bool,
    pub shutdown: watch::Receiver<bool>,
}

impl Health {
    /// Ready means this edge can actually answer: a routing table has loaded,
    /// and if it is supposed to terminate TLS, it holds a certificate to do it
    /// with. The resolver starts empty, so route sync alone had a load balancer
    /// sending traffic into refused handshakes for as long as the first
    /// issuance pass took.
    fn ready(&self) -> bool {
        self.ready.load(Ordering::SeqCst)
            // A floor under the drain, not a second mechanism for it: shutdown
            // fails readiness itself and then waits a health-check interval
            // before draining. This only stops the route sync loop, which knows
            // nothing about shutdown, from answering yes again in between.
            && !*self.shutdown.borrow()
            && (!self.certs_required || self.resolver.has_any())
    }
}

/// Concurrent management connections. Scrapers and probes are a handful of
/// clients on a schedule, so this is generous for the real workload and still a
/// bound. Without one, the serving listeners' own connection cap is beside the
/// point: whatever can reach this port can spend the process's descriptors
/// here instead. The default bind is loopback, but `NARU_MGMT_ADDR` is the
/// operator's to set, and a limit that depends on nobody having widened it is
/// not a limit.
const MGMT_MAX_CONNECTIONS: usize = 64;
/// A management client that opens a connection and sends no request head is
/// bounded the same way an HTTP/1 client on the serving port is.
const MGMT_HEADER_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

pub async fn serve(
    health: Arc<Health>,
    listener: TcpListener,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let slots = Arc::new(tokio::sync::Semaphore::new(MGMT_MAX_CONNECTIONS));
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _peer) = accepted?;
                // Dropped immediately when the cap is reached, rather than
                // queued: a scrape that has to wait its turn is a scrape that
                // has already timed out, and queueing is how the descriptors
                // get spent anyway.
                let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else { continue };
                let health = Arc::clone(&health);
                tokio::spawn(async move {
                    let _slot = permit;
                    let service = hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
                        let health = Arc::clone(&health);
                        async move {
                            Ok::<_, std::convert::Infallible>(handle(&health, req.uri().path()))
                        }
                    });
                    let mut builder = hyper::server::conn::http1::Builder::new();
                    builder.timer(hyper_util::rt::TokioTimer::new());
                    builder.header_read_timeout(MGMT_HEADER_READ_TIMEOUT);
                    let _ = builder.serve_connection(TokioIo::new(stream), service).await;
                });
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
            }
        }
    }
    Ok(())
}

fn handle(health: &Health, path: &str) -> hyper::Response<Full<Bytes>> {
    match path {
        "/livez" => text(200, "ok\n"),
        "/readyz" => {
            if health.ready() {
                text(200, "ready\n")
            } else {
                text(503, "not ready\n")
            }
        }
        "/metrics" => {
            let body = render(health);
            hyper::Response::builder()
                .status(200)
                .header("content-type", "text/plain; version=0.0.4")
                .header("content-length", body.len().to_string())
                .body(Full::new(Bytes::from(body)))
                .unwrap()
        }
        _ => text(404, "not found\n"),
    }
}

/// Escape a Prometheus label value.
///
/// Hosts are canonicalized before they are served, but these come back from the
/// Supabase, whose own constraint permits a quote. One unescaped quote
/// would corrupt the whole exposition, so this is not left to that constraint.
fn label(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn render(health: &Health) -> String {
    let m = &health.metrics;
    let table = health.routes.current();
    let certificates = health.resolver.certificate_expiries();
    let mut expiry = String::from(
        "# HELP naru_certificate_expiry_seconds Unix time at which a served certificate expires.\n\
         # TYPE naru_certificate_expiry_seconds gauge\n",
    );
    for (host, not_after) in &certificates {
        expiry.push_str(&format!(
            "naru_certificate_expiry_seconds{{host=\"{}\"}} {not_after}\n",
            label(host)
        ));
    }
    format!(
        "# HELP naru_requests_total Requests answered by this edge.\n\
         # TYPE naru_requests_total counter\n\
         naru_requests_total {}\n\
         # HELP naru_responses_total Responses by status class.\n\
         # TYPE naru_responses_total counter\n\
         naru_responses_total{{class=\"2xx\"}} {}\n\
         naru_responses_total{{class=\"3xx\"}} {}\n\
         naru_responses_total{{class=\"4xx\"}} {}\n\
         naru_responses_total{{class=\"5xx\"}} {}\n\
         # HELP naru_upstream_rejected_total Requests refused because an upstream was at its concurrency limit.\n\
         # TYPE naru_upstream_rejected_total counter\n\
         naru_upstream_rejected_total {}\n\
         # HELP naru_panics_total Tasks that panicked. Each cost one connection, not the process.\n\
         # TYPE naru_panics_total counter\n\
         naru_panics_total {}\n\
         # HELP naru_routes_rejected Rows in the last sync the routing table could not use.\n\
         # TYPE naru_routes_rejected gauge\n\
         naru_routes_rejected {}\n\
         # HELP naru_acme_issuance_failures_total Issuance attempts that ended in an error.\n\
         # TYPE naru_acme_issuance_failures_total counter\n\
         naru_acme_issuance_failures_total {}\n\
         # HELP naru_hosts Hosts in the current routing table.\n\
         # TYPE naru_hosts gauge\n\
         naru_hosts {}\n\
         # HELP naru_routes Routes in the current routing table.\n\
         # TYPE naru_routes gauge\n\
         naru_routes {}\n\
         # HELP naru_ready Whether this edge can serve: a routing table, and a certificate if it terminates TLS.\n\
         # TYPE naru_ready gauge\n\
         naru_ready {}\n\
         # HELP naru_last_route_sync_seconds When the routing table last loaded. Zero until it has.\n\
         # TYPE naru_last_route_sync_seconds gauge\n\
         naru_last_route_sync_seconds {}\n\
         # HELP naru_certificates Hosts this edge has activated a certificate for.\n\
         # TYPE naru_certificates gauge\n\
         naru_certificates {}\n\
         {}",
        m.requests.load(Ordering::Relaxed),
        m.responses_2xx.load(Ordering::Relaxed),
        m.responses_3xx.load(Ordering::Relaxed),
        m.responses_4xx.load(Ordering::Relaxed),
        m.responses_5xx.load(Ordering::Relaxed),
        m.upstream_rejected.load(Ordering::Relaxed),
        m.panics.load(Ordering::Relaxed),
        m.routes_rejected.load(Ordering::Relaxed),
        m.acme_issuance_failures.load(Ordering::Relaxed),
        table.host_count(),
        table.route_count(),
        if health.ready() { 1 } else { 0 },
        m.last_route_sync.load(Ordering::Relaxed),
        certificates.len(),
        expiry,
    )
}

fn text(status: u16, body: &str) -> hyper::Response<Full<Bytes>> {
    hyper::Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .header("content-length", body.len().to_string())
        .header("cache-control", "no-store")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn health(certs_required: bool) -> (Health, watch::Sender<bool>) {
        let (shutdown, receiver) = watch::channel(false);
        (
            Health {
                ready: Arc::new(AtomicBool::new(false)),
                routes: Arc::new(RouteStore::new()),
                metrics: Arc::new(Metrics::default()),
                resolver: crate::certs::DynamicCertResolver::new(
                    crate::acme::ChallengeAnswers::new(),
                ),
                certs_required,
                shutdown: receiver,
            },
            shutdown,
        )
    }

    fn install_certificate(health: &Health, host: &str) {
        let rcgen::CertifiedKey {
            cert,
            signing_key: key_pair,
        } = rcgen::generate_simple_self_signed(vec![host.to_owned()]).unwrap();
        health
            .resolver
            .install_for_host(host, &cert.pem(), &key_pair.serialize_pem())
            .unwrap();
    }

    #[test]
    fn readiness_reflects_whether_routes_have_loaded() {
        let (health, _shutdown) = health(false);
        assert_eq!(handle(&health, "/readyz").status(), 503);
        assert_eq!(handle(&health, "/livez").status(), 200);
        health.ready.store(true, Ordering::SeqCst);
        assert_eq!(handle(&health, "/readyz").status(), 200);

        health.metrics.record(200);
        health.metrics.record(502);
        let body = render(&health);
        assert!(body.contains("naru_requests_total 2"));
        assert!(body.contains("{class=\"5xx\"} 1"));
        assert!(body.contains("naru_ready 1"));
    }

    #[test]
    fn expiry_is_reported_for_each_served_certificate() {
        let (health, _shutdown) = health(false);
        health.ready.store(true, Ordering::SeqCst);
        assert!(render(&health).contains("naru_certificates 0"));

        install_certificate(&health, "a.example");

        let body = render(&health);
        assert!(body.contains("naru_certificates 1"));
        let line = body
            .lines()
            .find(|line| line.starts_with("naru_certificate_expiry_seconds{host=\"a.example\"}"))
            .expect("the served certificate must be reported");
        let not_after: u64 = line.rsplit(' ').next().unwrap().parse().unwrap();
        assert!(
            not_after
                > std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
            "the expiry must come from the certificate, not a placeholder"
        );
    }

    /// An edge that terminates TLS but holds no certificate cannot serve, and
    /// must not be handed traffic just because its routes arrived.
    #[test]
    fn readiness_waits_for_a_certificate_where_tls_is_served() {
        let (health, _shutdown) = health(true);
        health.ready.store(true, Ordering::SeqCst);
        assert_eq!(handle(&health, "/readyz").status(), 503);
        assert!(render(&health).contains("naru_ready 0"));

        install_certificate(&health, "a.example");
        assert_eq!(handle(&health, "/readyz").status(), 200);
    }

    /// Readiness must not come back once the drain has started, whatever else
    /// writes to it — the route sync loop stores `true` on every success.
    #[test]
    fn a_draining_edge_reports_unready_while_it_finishes() {
        let (health, shutdown) = health(false);
        health.ready.store(true, Ordering::SeqCst);
        assert_eq!(handle(&health, "/readyz").status(), 200);

        shutdown.send(true).unwrap();
        assert_eq!(handle(&health, "/readyz").status(), 503);
        // Still alive: the process is draining, not dead, and a liveness probe
        // that fails here gets it killed mid-drain.
        assert_eq!(handle(&health, "/livez").status(), 200);
    }

    /// The serving listeners cap their connections; this one did not, so
    /// whatever could reach the management port could hold every descriptor the
    /// process had by opening sockets and never speaking.
    #[tokio::test]
    async fn the_management_listener_caps_its_connections() {
        use tokio::io::AsyncReadExt;

        let (health, _shutdown) = health(false);
        health.ready.store(true, Ordering::SeqCst);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let server = tokio::spawn(serve(Arc::new(health), listener, rx));

        // Silent connections, each holding a slot the way a stalled scraper
        // would. Held in scope: dropping one would return its slot.
        let mut held = Vec::new();
        for _ in 0..MGMT_MAX_CONNECTIONS {
            held.push(tokio::net::TcpStream::connect(addr).await.unwrap());
        }
        let mut refused = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut byte = [0u8; 1];
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(5), refused.read(&mut byte))
                .await
                .expect("a connection over the cap must be closed, not parked")
                .unwrap(),
            0
        );

        // And the cap releases: a slot freed is a slot reusable, or the first
        // burst of scrapes would take the endpoint out for good.
        held.clear();
        let mut recovered = false;
        for _ in 0..50 {
            let mut probe = tokio::net::TcpStream::connect(addr).await.unwrap();
            // `Connection: close`, or the reply is followed by a keep-alive
            // wait and the read below sees no end of stream.
            tokio::io::AsyncWriteExt::write_all(
                &mut probe,
                b"GET /livez HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let mut response = String::new();
            let read = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                probe.read_to_string(&mut response),
            )
            .await;
            if matches!(read, Ok(Ok(_))) && response.starts_with("HTTP/1.1 200") {
                recovered = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(recovered, "freed slots must be reusable");

        let _ = tx.send(true);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), server).await;
    }

    #[test]
    fn a_quote_in_a_host_cannot_corrupt_the_exposition() {
        assert_eq!(label(r#"a"b\c"#), r#"a\"b\\c"#);
    }

    /// Prometheus samples must declare their type.
    #[test]
    fn every_exposed_metric_declares_its_type() {
        let (health, _shutdown) = health(false);
        health.ready.store(true, Ordering::SeqCst);
        install_certificate(&health, "a.example");

        let body = render(&health);
        let typed: Vec<&str> = body
            .lines()
            .filter_map(|line| line.strip_prefix("# TYPE "))
            .filter_map(|rest| rest.split_whitespace().next())
            .collect();
        for line in body.lines() {
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            let name = line
                .split(['{', ' '])
                .next()
                .expect("a sample line names a metric");
            assert!(
                typed.contains(&name),
                "{name} is exposed with no `# TYPE`; every sample needs one"
            );
        }
    }
}
