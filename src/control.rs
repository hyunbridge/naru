//! Routing configuration synchronization.
//!
//! Routes are fetched from Supabase, validated, and atomically installed so a
//! malformed update never disturbs in-flight requests.

use crate::route::{
    HeaderMutations, HostEntry, Matcher, Route, RouteStore, RouteTable, Upstream, UpstreamKey,
};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tracing::warn;

/// One route in match order. Ordering is significant because first match wins.
#[derive(Debug, serde::Deserialize)]
pub struct RouteRow {
    pub host: String,
    /// `/api/*`, `/*`, or an exact canonical path.
    pub pattern: String,
    /// Absolute origin, optionally with a base path. `https://`, or `http://`
    /// for an origin this edge's own configuration lists as internal.
    pub upstream: String,
    #[serde(default)]
    pub strip_prefix: bool,
    #[serde(default)]
    pub preserve_host: bool,
    pub timeout_ms: u64,
    pub max_concurrent: u32,
    /// Header name to value, sent to the upstream. A null value removes the
    /// client's header.
    #[serde(default)]
    pub request_headers: HashMap<String, Option<String>>,
    /// Header name to value for this site's responses.
    #[serde(default)]
    pub response_headers: HashMap<String, Option<String>>,
}

/// Response headers site configuration must not change because naru owns their
/// behavior or cannot safely honor them.
const PROTECTED_RESPONSE_HEADERS: &[&str] = &[
    "accept-ranges",
    "age",
    "allow",
    "alt-svc",
    "content-encoding",
    "content-length",
    "content-range",
    "connection",
    "date",
    "keep-alive",
    "location",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "server",
    "set-cookie",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "via",
];

#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    #[error("Supabase: {0}")]
    Supabase(#[from] crate::supabase::Error),
}

pub struct Control {
    client: crate::supabase::Client,
    routes: Arc<RouteStore>,
    metrics: Arc<crate::metrics::Metrics>,
    /// Origins this edge may reach over its operator's own network. From the
    /// environment, never from the rows being compiled.
    internal_upstreams: HashSet<String>,
}

impl Control {
    pub fn new(
        client: crate::supabase::Client,
        routes: Arc<RouteStore>,
        metrics: Arc<crate::metrics::Metrics>,
        internal_upstreams: HashSet<String>,
    ) -> Control {
        Control {
            client,
            routes,
            metrics,
            internal_upstreams,
        }
    }

    /// Fetch, compile, and install the routing table. Returns the number of
    /// routes installed.
    pub async fn sync(&self) -> Result<usize, SyncError> {
        let rows: Vec<serde_json::Value> = self
            .client
            .rpc("naru_edge_routes", &serde_json::json!({}))
            .await?;
        let (rows, malformed) = parse_rows(rows);
        let (table, rejected) = compile(rows, &self.routes.current(), &self.internal_upstreams);
        let rejected = malformed + rejected;
        let count = table.route_count();
        // A skipped row is a route a tenant believes is live. The per-row
        // warnings above say which and why; this is the number to alert on,
        // because nobody reads a log to discover a problem they do not know
        // they have.
        self.metrics
            .routes_rejected
            .store(rejected as u64, std::sync::atomic::Ordering::Relaxed);
        if rejected > 0 {
            warn!(
                rejected,
                installed = count,
                "rows skipped from the routing table"
            );
        }
        self.routes.swap(Arc::new(table));
        Ok(count)
    }
}

/// Decode rows independently so one site's malformed configuration cannot
/// freeze route updates for its neighbors.
fn parse_rows(rows: Vec<serde_json::Value>) -> (Vec<RouteRow>, usize) {
    let mut parsed = Vec::with_capacity(rows.len());
    let mut rejected = 0;
    for row in rows {
        match serde_json::from_value(row) {
            Ok(row) => parsed.push(row),
            Err(error) => {
                warn!(%error, "routing configuration contains an invalid row; skipping route");
                rejected += 1;
            }
        }
    }
    (parsed, rejected)
}

/// Compile rows into a table, carrying forward any upstream whose definition is
/// unchanged.
///
/// Carrying the `Arc<Upstream>` forward keeps its semaphore — and therefore its
/// in-flight accounting — intact across a reload. Rebuilding it would hand out
/// a fresh full budget while the old requests are still running, which is
/// exactly when the limit matters most.
fn compile(
    rows: Vec<RouteRow>,
    previous: &RouteTable,
    internal_upstreams: &HashSet<String>,
) -> (RouteTable, usize) {
    let existing = previous.upstreams();
    let mut interned: HashMap<UpstreamKey, Arc<Upstream>> = HashMap::new();
    let mut by_host: HashMap<String, HostEntry> = HashMap::new();
    let mut rejected = 0usize;

    for row in rows {
        let host = match crate::canonical::canonicalize_host_name(&row.host) {
            Ok(host) => host,
            Err(_) => {
                warn!(
                    host = %row.host,
                    "routing configuration contains an invalid host; skipping route"
                );
                rejected += 1;
                continue;
            }
        };
        let matcher = match Matcher::parse(&row.pattern) {
            Ok(matcher) => matcher,
            Err(_) => {
                warn!(pattern = %row.pattern, %host, "invalid route pattern; skipping route");
                rejected += 1;
                continue;
            }
        };
        let (url, internal) = match parse_upstream(&row.upstream, internal_upstreams) {
            Some(parsed) => parsed,
            None => {
                warn!(upstream = %row.upstream, %host, "invalid upstream; skipping route");
                rejected += 1;
                continue;
            }
        };
        if !internal && crate::proxy::validate_upstream_host(&url).is_err() {
            warn!(upstream = %row.upstream, %host, "prohibited upstream address; skipping route");
            rejected += 1;
            continue;
        }

        let key = UpstreamKey::new(
            &url,
            internal,
            row.strip_prefix,
            row.preserve_host,
            Duration::from_millis(row.timeout_ms),
            row.max_concurrent as usize,
        );
        let upstream = interned
            .entry(key.clone())
            .or_insert_with(|| {
                existing.get(&key).map(Arc::clone).unwrap_or_else(|| {
                    Arc::new(Upstream::new(
                        url.clone(),
                        internal,
                        row.strip_prefix,
                        row.preserve_host,
                        Duration::from_millis(row.timeout_ms),
                        row.max_concurrent as usize,
                    ))
                })
            })
            .clone();

        let request_headers = request_headers(&row, &host);
        let response_headers = response_headers(&row, &host);
        let entry = by_host.entry(host).or_default();
        // Every row for a host comes from the one site that owns it, so they
        // agree by construction; the first is as good as any.
        if entry.routes.is_empty() {
            entry.response_headers = response_headers;
        }
        entry.routes.push(Route {
            matcher,
            upstream,
            request_headers,
        });
    }

    (RouteTable::new(by_host), rejected)
}

/// Validate a site's response headers, dropping any the edge will not set.
///
/// A rejected header is skipped with a warning, like a rejected row: one bad
/// header must not cost a tenant its whole route. `HeaderValue::from_str` is
/// what refuses a value carrying CR or LF, so the Supabase backend cannot inject a
/// second header — or a response — through this.
fn header_mutations(
    configured: &HashMap<String, Option<String>>,
    host: &str,
    direction: &str,
    protected: fn(&http::HeaderName) -> bool,
) -> Arc<HeaderMutations> {
    let mut headers = Vec::new();
    for (name, value) in configured {
        let lower = name.to_ascii_lowercase();
        let name = match http::HeaderName::from_bytes(lower.as_bytes()) {
            Ok(name) => name,
            Err(_) => {
                warn!(header = %name, %host, direction, "invalid header mutation; skipping");
                continue;
            }
        };
        if protected(&name) {
            warn!(header = %name, %host, direction, "header is not mutable at the edge; skipping");
            continue;
        }
        match value {
            Some(value) => match http::HeaderValue::from_str(value) {
                Ok(value) => headers.push((name, Some(value))),
                Err(_) => {
                    warn!(header = %name, %host, direction, "invalid header mutation; skipping")
                }
            },
            None => headers.push((name, None)),
        }
    }
    headers.sort_by(|(a, _), (b, _)| a.as_str().cmp(b.as_str()));
    Arc::new(headers)
}

fn request_headers(row: &RouteRow, host: &str) -> Arc<HeaderMutations> {
    header_mutations(
        &row.request_headers,
        host,
        "request",
        is_protected_request_header,
    )
}

fn response_headers(row: &RouteRow, host: &str) -> Arc<HeaderMutations> {
    header_mutations(
        &row.response_headers,
        host,
        "response",
        is_protected_response_header,
    )
}

fn is_protected_request_header(name: &http::HeaderName) -> bool {
    crate::proxy::is_hop_by_hop(name)
        || crate::proxy::is_forwarding_header(name)
        || matches!(
            name.as_str(),
            "host" | "content-encoding" | "content-length"
        )
}

fn is_protected_response_header(name: &http::HeaderName) -> bool {
    PROTECTED_RESPONSE_HEADERS.contains(&name.as_str())
}
/// Upstreams must be origins without credentials, query, or fragment, and
/// HTTPS unless this edge's own configuration lists the origin as internal.
///
/// Returns the URL and whether it matched that list, which is the same
/// question as "may this be reached over a network the operator controls" —
/// so an `https://` upstream on a private address needs listing too, and
/// answering it once here keeps the two relaxations from drifting apart.
///
/// Plaintext to a public origin would silently downgrade a connection the
/// client believes is protected end to end. Plaintext over a segment the
/// operator already owns — a colocated worker, a cache on the same private
/// network — buys a certificate to manage rather than a threat removed. The
/// list says which is which, and it comes from the edge's environment because
/// a compromised Supabase backend must not be able to answer it.
fn parse_upstream(raw: &str, internal_upstreams: &HashSet<String>) -> Option<(url::Url, bool)> {
    let url = crate::canonical::parse_origin(raw)?;
    // A base path is allowed here and nowhere else: an upstream may point at a
    // prefix of the origin.
    let internal = internal_upstreams.contains(&url.origin().ascii_serialization());
    (url.scheme() == "https" || (internal && url.scheme() == "http")).then_some((url, internal))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(host: &str, pattern: &str, upstream: &str) -> RouteRow {
        RouteRow {
            host: host.into(),
            pattern: pattern.into(),
            upstream: upstream.into(),
            strip_prefix: false,
            preserve_host: false,
            timeout_ms: 30_000,
            max_concurrent: 64,
            request_headers: HashMap::new(),
            response_headers: HashMap::new(),
        }
    }

    #[test]
    fn compiles_and_preserves_order() {
        let table = table_of(
            vec![
                row("Example.COM", "/api/*", "https://api.example"),
                row("example.com", "/*", "https://origin.example"),
            ],
            &RouteTable::default(),
        );
        assert_eq!(table.route_count(), 2);
        assert_eq!(
            table
                .find("example.com", "/api/x")
                .unwrap()
                .upstream
                .url
                .as_str(),
            "https://api.example/"
        );
        assert_eq!(
            table
                .find("example.com", "/x")
                .unwrap()
                .upstream
                .url
                .as_str(),
            "https://origin.example/"
        );
    }

    /// The count is what an operator alerts on: a skipped row is a route a
    /// tenant believes is live, and the per-row warning is only useful to
    /// someone already looking.
    #[test]
    fn skips_bad_rows_without_dropping_good_ones() {
        let (table, rejected) = compile(
            vec![
                row("bad host", "/*", "https://a.example"),
                row("b.example", "/a//b", "https://a.example"),
                row("c.example", "/*", "http://plaintext.example"),
                row("d.example", "/*", "https://user:pw@a.example"),
                row("ok.example", "/*", "https://a.example"),
            ],
            &RouteTable::default(),
            &HashSet::new(),
        );
        assert_eq!(table.host_count(), 1);
        assert!(table.knows_host("ok.example"));
        assert_eq!(rejected, 4, "every skipped row is counted, not just logged");
    }

    #[test]
    fn a_malformed_row_does_not_block_other_sites() {
        let good = serde_json::json!({
            "host": "good.example",
            "pattern": "/*",
            "upstream": "https://origin.example",
            "strip_prefix": false,
            "preserve_host": false,
            "timeout_ms": 30_000,
            "max_concurrent": 64,
            "request_headers": {},
            "response_headers": {}
        });
        let mut bad = good.clone();
        bad["host"] = serde_json::json!("bad.example");
        bad["request_headers"] = serde_json::json!({"x-bad": 1});

        let (rows, rejected) = parse_rows(vec![bad, good]);
        assert_eq!(rejected, 1);
        let table = table_of(rows, &RouteTable::default());
        assert!(table.knows_host("good.example"));
        assert!(!table.knows_host("bad.example"));
    }

    #[test]
    fn unchanged_upstreams_keep_their_concurrency_accounting() {
        let first = table_of(
            vec![row("a.example", "/*", "https://origin.example")],
            &RouteTable::default(),
        );
        let upstream = Arc::clone(&first.find("a.example", "/").unwrap().upstream);
        let permit = upstream.try_acquire().expect("a permit is available");
        let taken = upstream.available();

        let second = table_of(
            vec![row("a.example", "/*", "https://origin.example")],
            &first,
        );
        let after = &second.find("a.example", "/").unwrap().upstream;
        assert!(
            Arc::ptr_eq(&upstream, after),
            "an unchanged upstream must be carried forward, not rebuilt"
        );
        assert_eq!(
            after.available(),
            taken,
            "the in-flight permit still counts"
        );
        drop(permit);
        assert_eq!(after.available(), taken + 1);
    }

    fn table_of(rows: Vec<RouteRow>, previous: &RouteTable) -> RouteTable {
        compile(rows, previous, &HashSet::new()).0
    }

    /// The whole point of the list living in the edge's environment: the rows
    /// are identical, and only the edge's own configuration decides whether a
    /// plaintext private origin is reachable.
    #[test]
    fn only_the_edges_own_list_admits_a_plaintext_upstream() {
        let rows = || vec![row("a.example", "/*", "http://origin:8080")];

        let (bare, rejected) = compile(rows(), &RouteTable::default(), &HashSet::new());
        assert_eq!(
            bare.host_count(),
            0,
            "unlisted plaintext upstream is skipped"
        );
        assert_eq!(rejected, 1);

        let listed = HashSet::from(["http://origin:8080".to_string()]);
        let (table, rejected) = compile(rows(), &RouteTable::default(), &listed);
        assert_eq!(rejected, 0);
        let route = table.find("a.example", "/").unwrap();
        assert!(route.upstream.internal);

        // Listing the plaintext origin must not admit the TLS one, a different
        // port, or a look-alike host.
        for other in [
            "https://origin:8080",
            "http://origin:9090",
            "http://origin.evil:8080",
        ] {
            let (table, _) = compile(
                vec![row("a.example", "/*", other)],
                &RouteTable::default(),
                &listed,
            );
            let internal = table
                .find("a.example", "/")
                .is_some_and(|route| route.upstream.internal);
            assert!(!internal, "{other} must not inherit the listed origin");
        }
    }

    #[test]
    fn public_ip_literals_are_rejected_before_the_route_is_installed() {
        let target = "https://127.0.0.1:8443";
        let rows = || vec![row("a.example", "/*", target)];

        let (public, rejected) = compile(rows(), &RouteTable::default(), &HashSet::new());
        assert_eq!(public.host_count(), 0);
        assert_eq!(rejected, 1);

        let internal = HashSet::from([target.to_string()]);
        let (private, rejected) = compile(rows(), &RouteTable::default(), &internal);
        assert_eq!(private.host_count(), 1);
        assert_eq!(rejected, 0);
        assert!(private.find("a.example", "/").unwrap().upstream.internal);
    }

    fn with_headers(pairs: &[(&str, &str)]) -> RouteRow {
        let mut carrying = row("a.example", "/*", "https://a.example");
        carrying.response_headers = pairs
            .iter()
            .map(|(name, value)| (name.to_string(), Some(value.to_string())))
            .collect();
        carrying
    }

    fn compiled_header_names(row: RouteRow) -> Vec<String> {
        table_of(vec![row], &RouteTable::default())
            .headers("a.example")
            .unwrap()
            .iter()
            .map(|(name, _)| name.as_str().to_string())
            .collect()
    }

    fn compiled_request_header_names(row: RouteRow) -> Vec<String> {
        table_of(vec![row], &RouteTable::default())
            .find("a.example", "/")
            .unwrap()
            .request_headers
            .iter()
            .map(|(name, _)| name.as_str().to_string())
            .collect()
    }

    #[test]
    fn only_mutable_response_headers_survive_compilation() {
        let names = compiled_header_names(with_headers(&[
            ("cache-control", "public, max-age=300"),
            ("content-security-policy", "default-src 'self'"),
            // Matching is case-insensitive, as header names are.
            ("X-Frame-Options", "DENY"),
            // Would send clients to an endpoint that is not this edge.
            ("alt-svc", "h3=\":443\""),
            // Frames the response.
            ("content-length", "0"),
            // naru answers for these.
            ("server", "not-naru"),
            ("strict-transport-security", "max-age=31536000"),
            ("x-site-version", "1"),
        ]));
        assert_eq!(
            names,
            [
                "cache-control",
                "content-security-policy",
                "strict-transport-security",
                "x-frame-options",
                "x-site-version"
            ]
        );
    }

    /// Supabase is trusted to route, not to write raw response bytes.
    #[test]
    fn a_value_that_would_inject_a_second_header_is_refused() {
        assert!(
            compiled_header_names(with_headers(&[(
                "referrer-policy",
                "no-referrer\r\nalt-svc: h3=\":443\""
            )]))
            .is_empty(),
            "CR/LF in a value must not become a header of its own"
        );
    }

    /// One rejected header must not cost a tenant the rest of its policy.
    #[test]
    fn a_rejected_header_does_not_take_the_settable_ones_with_it() {
        let names = compiled_header_names(with_headers(&[
            ("alt-svc", "h3=\":443\""),
            ("referrer-policy", "no-referrer"),
        ]));
        assert_eq!(names, ["referrer-policy"]);
    }

    #[test]
    fn null_compiles_to_a_response_header_removal() {
        let mut carrying = row("a.example", "/*", "https://a.example");
        carrying
            .response_headers
            .insert("x-powered-by".to_string(), None);
        let table = table_of(vec![carrying], &RouteTable::default());
        let mutations = table.headers("a.example").unwrap();
        assert_eq!(mutations.len(), 1);
        assert_eq!(mutations[0].0, "x-powered-by");
        assert!(mutations[0].1.is_none());
    }

    #[test]
    fn request_mutations_cannot_spoof_transport_metadata() {
        let mut carrying = row("a.example", "/*", "https://a.example");
        carrying.request_headers = [
            ("authorization", Some("Bearer route")),
            ("x-remove-client", None),
            ("host", Some("attacker.example")),
            ("content-length", Some("0")),
            ("connection", Some("close")),
            ("x-forwarded-for", Some("203.0.113.9")),
        ]
        .into_iter()
        .map(|(name, value)| (name.to_string(), value.map(str::to_string)))
        .collect();
        assert_eq!(
            compiled_request_header_names(carrying),
            ["authorization", "x-remove-client"]
        );
    }

    #[test]
    fn upstream_identity_includes_behavior_and_concurrency() {
        let first = table_of(
            vec![row("a.example", "/*", "https://origin.example")],
            &RouteTable::default(),
        );
        let before = Arc::clone(&first.find("a.example", "/").unwrap().upstream);

        let mut changed = row("a.example", "/*", "https://origin.example");
        changed.timeout_ms = 5_000;
        let second = table_of(vec![changed], &first);
        let after = &second.find("a.example", "/").unwrap().upstream;
        assert!(!Arc::ptr_eq(&before, after));
        assert_eq!(after.timeout, Duration::from_millis(5_000));

        let mut low = row("a.example", "/*", "https://origin.example");
        low.max_concurrent = 2;
        let mut high = row("b.example", "/*", "https://origin.example");
        high.max_concurrent = 3;
        let limits = table_of(vec![low, high], &RouteTable::default());
        let low = &limits.find("a.example", "/").unwrap().upstream;
        let high = &limits.find("b.example", "/").unwrap().upstream;
        assert!(
            !Arc::ptr_eq(low, high),
            "different limits must not share one semaphore"
        );
        assert_eq!(low.available(), 2);
        assert_eq!(high.available(), 3);

        let low_before = Arc::clone(low);
        let high_before = Arc::clone(high);
        let mut low = row("a.example", "/*", "https://origin.example");
        low.max_concurrent = 2;
        let mut high = row("b.example", "/*", "https://origin.example");
        high.max_concurrent = 3;
        let reloaded = table_of(vec![low, high], &limits);
        assert!(Arc::ptr_eq(
            &low_before,
            &reloaded.find("a.example", "/").unwrap().upstream
        ));
        assert!(Arc::ptr_eq(
            &high_before,
            &reloaded.find("b.example", "/").unwrap().upstream
        ));
    }
}
