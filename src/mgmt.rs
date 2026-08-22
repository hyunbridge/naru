//! Private management listener: `/livez`, `/readyz`, and `/metrics`.
//!
//! Bound to a private interface. It never serves tenant traffic and never
//! exposes route targets or credentials — only liveness, readiness, and counts.

use crate::route::RouteStore;
use crate::serve::Metrics;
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
    /// Read for certificate expiry only. A host that has never activated one
    /// is simply absent, which is the signal an alert wants.
    pub resolver: Arc<crate::certs::DynamicCertResolver>,
}

pub async fn serve(
    health: Arc<Health>,
    listener: TcpListener,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _peer) = accepted?;
                let health = Arc::clone(&health);
                tokio::spawn(async move {
                    let service = hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
                        let health = Arc::clone(&health);
                        async move {
                            Ok::<_, std::convert::Infallible>(handle(&health, req.uri().path()))
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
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
            if health.ready.load(Ordering::SeqCst) {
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
/// control plane, whose own constraint permits a quote. One unescaped quote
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
         # HELP naru_ready Whether this edge has a routing table to serve.\n\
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
        if health.ready.load(Ordering::SeqCst) {
            1
        } else {
            0
        },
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

    #[test]
    fn readiness_reflects_whether_routes_have_loaded() {
        let health = Health {
            ready: Arc::new(AtomicBool::new(false)),
            routes: Arc::new(RouteStore::new()),
            metrics: Arc::new(Metrics::default()),
            resolver: crate::certs::DynamicCertResolver::new(crate::acme::ChallengeAnswers::new()),
        };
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
        let health = Health {
            ready: Arc::new(AtomicBool::new(true)),
            routes: Arc::new(RouteStore::new()),
            metrics: Arc::new(Metrics::default()),
            resolver: crate::certs::DynamicCertResolver::new(crate::acme::ChallengeAnswers::new()),
        };
        assert!(render(&health).contains("naru_certificates 0"));

        let rcgen::CertifiedKey {
            cert,
            signing_key: key_pair,
        } = rcgen::generate_simple_self_signed(vec!["a.example".to_owned()]).unwrap();
        health
            .resolver
            .install_for_host("a.example", &cert.pem(), &key_pair.serialize_pem())
            .unwrap();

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

    #[test]
    fn a_quote_in_a_host_cannot_corrupt_the_exposition() {
        assert_eq!(label(r#"a"b\c"#), r#"a\"b\\c"#);
    }

    /// Prometheus samples must declare their type.
    #[test]
    fn every_exposed_metric_declares_its_type() {
        let health = Health {
            ready: Arc::new(AtomicBool::new(true)),
            routes: Arc::new(RouteStore::new()),
            metrics: Arc::new(Metrics::default()),
            resolver: crate::certs::DynamicCertResolver::new(crate::acme::ChallengeAnswers::new()),
        };
        let rcgen::CertifiedKey {
            cert,
            signing_key: key_pair,
        } = rcgen::generate_simple_self_signed(vec!["a.example".to_owned()]).unwrap();
        health
            .resolver
            .install_for_host("a.example", &cert.pem(), &key_pair.serialize_pem())
            .unwrap();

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
