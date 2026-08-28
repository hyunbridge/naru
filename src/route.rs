//! The routing table: host and path to upstream.
//!
//! The table is rebuilt wholesale from its configured source and swapped in
//! atomically. A request acquires the current table once and keeps that exact
//! table for its whole lifetime, so a reload can never disturb an in-flight
//! request.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::Semaphore;

/// Where a matched request is sent, and the budget it may consume there.
///
/// One `Upstream` owns one semaphore. This is per-upstream on purpose: a single
/// slow origin must not be able to consume the whole edge's proxy capacity and
/// starve every other tenant.
#[derive(Debug)]
pub struct Upstream {
    /// Absolute origin, optionally with a base path. `https://` unless
    /// `internal`.
    pub url: url::Url,
    pub(crate) scheme: http::uri::Scheme,
    pub(crate) authority: http::uri::Authority,
    pub(crate) authority_header: http::HeaderValue,
    /// Configuration is already serialized, so decoding this would change the
    /// origin's own path when the request path is appended.
    pub(crate) base_path: Box<str>,
    /// Reached over a private network naru operates, so `http://` and a
    /// private address are permitted and the public-address resolver is not
    /// used. Set by an administrator per upstream; never inferred.
    pub internal: bool,
    /// Strip the route's matched prefix before appending to the upstream path.
    pub strip_prefix: bool,
    /// Forward the client's `Host` rather than the upstream's own.
    pub preserve_host: bool,
    pub timeout: Duration,
    max_concurrent: usize,
    permits: Arc<Semaphore>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct UpstreamKey {
    url: url::Url,
    internal: bool,
    strip_prefix: bool,
    preserve_host: bool,
    timeout: Duration,
    max_concurrent: usize,
}

impl UpstreamKey {
    pub(crate) fn new(
        url: &url::Url,
        internal: bool,
        strip_prefix: bool,
        preserve_host: bool,
        timeout: Duration,
        max_concurrent: usize,
    ) -> Self {
        UpstreamKey {
            url: url.clone(),
            internal,
            strip_prefix,
            preserve_host,
            timeout,
            max_concurrent: max_concurrent.max(1),
        }
    }
}

impl Upstream {
    pub fn new(
        url: url::Url,
        internal: bool,
        strip_prefix: bool,
        preserve_host: bool,
        timeout: Duration,
        max_concurrent: usize,
    ) -> Self {
        let max_concurrent = max_concurrent.max(1);
        let scheme = url
            .scheme()
            .parse()
            .expect("a parsed URL has a valid HTTP scheme");
        let authority: http::uri::Authority = url
            [url::Position::BeforeHost..url::Position::AfterPort]
            .parse()
            .expect("a parsed URL has a valid HTTP authority");
        let authority_header = http::HeaderValue::from_str(authority.as_str())
            .expect("a parsed URL authority is a valid Host value");
        let base_path = url.path().trim_end_matches('/').into();
        Upstream {
            url,
            scheme,
            authority,
            authority_header,
            base_path,
            internal,
            strip_prefix,
            preserve_host,
            timeout,
            max_concurrent,
            permits: Arc::new(Semaphore::new(max_concurrent)),
        }
    }

    pub(crate) fn key(&self) -> UpstreamKey {
        UpstreamKey::new(
            &self.url,
            self.internal,
            self.strip_prefix,
            self.preserve_host,
            self.timeout,
            self.max_concurrent,
        )
    }

    /// Take a slot, or `None` if this upstream is already at its limit. The
    /// permit is owned so it can be held for as long as the response body
    /// streams, not just until the headers arrive.
    pub fn try_acquire(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.permits.clone().try_acquire_owned().ok()
    }

    #[cfg(test)]
    pub fn available(&self) -> usize {
        self.permits.available_permits()
    }
}

/// How a request path is matched. Two shapes cover an edge proxy; anything
/// richer belongs in the backend that actually understands the application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Matcher {
    /// An exact canonical path.
    Exact(String),
    /// A terminal prefix splat. An empty base matches every path.
    Prefix(String),
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid route pattern")]
pub struct MatcherError;

impl Matcher {
    pub fn parse(pattern: &str) -> Result<Matcher, MatcherError> {
        if pattern == "*" || pattern == "/*" {
            return Ok(Matcher::Prefix(String::new()));
        }
        if let Some(base) = pattern.strip_suffix("/*") {
            if base.is_empty() {
                return Ok(Matcher::Prefix(String::new()));
            }
            let canon = crate::canonical::canonicalize_path(base).map_err(|_| MatcherError)?;
            if canon != base {
                return Err(MatcherError);
            }
            return Ok(Matcher::Prefix(base.to_string()));
        }
        let canon = crate::canonical::canonicalize_path(pattern).map_err(|_| MatcherError)?;
        if canon != pattern {
            return Err(MatcherError);
        }
        Ok(Matcher::Exact(pattern.to_string()))
    }

    pub fn matches(&self, path: &str) -> bool {
        match self {
            Matcher::Exact(p) => path == p,
            Matcher::Prefix(base) => {
                base.is_empty()
                    || path == base
                    || path
                        .strip_prefix(base.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
            }
        }
    }

    /// The prefix to strip when `strip_prefix` is set.
    pub fn prefix(&self) -> &str {
        match self {
            Matcher::Exact(p) => p,
            Matcher::Prefix(base) => base,
        }
    }
}

/// Prevalidated header mutations. `Some` sets or replaces a value; `None`
/// removes the header.
pub type HeaderMutations = Vec<(http::HeaderName, Option<http::HeaderValue>)>;

#[derive(Debug, Clone)]
pub struct Route {
    pub matcher: Matcher,
    pub upstream: Arc<Upstream>,
    pub request_headers: Arc<HeaderMutations>,
}

/// Everything the table holds for one host.
#[derive(Debug, Default)]
pub struct HostEntry {
    pub routes: Vec<Route>,
    pub response_headers: Arc<HeaderMutations>,
}

impl HostEntry {
    /// First matching route in declaration order, or `None`.
    pub fn route_for(&self, path: &str) -> Option<&Route> {
        self.routes.iter().find(|route| route.matcher.matches(path))
    }
}

/// An immutable point-in-time view of all routing.
#[derive(Debug, Default)]
pub struct RouteTable {
    // A request can only look up an attacker-controlled host, never insert it;
    // every key came from bounded configuration and the table is bounded. Forced
    // collisions can therefore scan at most that bounded set, so SipHash's
    // protection against attacker-chosen inserted keys buys no stronger bound.
    by_host: HashMap<String, HostEntry, BuildHasherDefault<HostHasher>>,
}

struct HostHasher(u64);

impl Default for HostHasher {
    fn default() -> Self {
        HostHasher(0xcbf29ce484222325)
    }
}

impl Hasher for HostHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 ^= u64::from(*byte);
            self.0 = self.0.wrapping_mul(0x100000001b3);
        }
    }
}

impl RouteTable {
    pub fn new(hosts: HashMap<String, HostEntry>) -> RouteTable {
        RouteTable {
            by_host: hosts.into_iter().collect(),
        }
    }

    /// Everything the table knows about one host, found once.
    ///
    /// The caller needs the host headers and the route, and looking each up
    /// separately hashed an attacker-controlled host string twice per request.
    pub fn host(&self, host: &str) -> Option<&HostEntry> {
        self.by_host.get(host)
    }

    /// First matching route in declaration order, or `None`. Serving goes
    /// through [`RouteTable::host`] so it hashes once; this is the direct form
    /// the tests are written against.
    #[cfg(test)]
    pub fn find(&self, host: &str, path: &str) -> Option<&Route> {
        self.by_host.get(host)?.route_for(path)
    }

    /// The host's prevalidated response headers.
    #[cfg(test)]
    pub fn headers(&self, host: &str) -> Option<&Arc<HeaderMutations>> {
        Some(&self.by_host.get(host)?.response_headers)
    }

    /// Whether this host is served at all, regardless of path.
    #[cfg(test)]
    pub fn knows_host(&self, host: &str) -> bool {
        self.by_host.contains_key(host)
    }

    pub fn host_count(&self) -> usize {
        self.by_host.len()
    }

    pub fn route_count(&self) -> usize {
        self.by_host.values().map(|entry| entry.routes.len()).sum()
    }

    /// Every distinct upstream in the table, keyed by all behavior that makes
    /// its connection pool or concurrency accounting different. Used to carry
    /// unchanged upstreams across a reload instead of resetting them.
    pub(crate) fn upstreams(&self) -> HashMap<UpstreamKey, Arc<Upstream>> {
        self.by_host
            .values()
            .flat_map(|entry| &entry.routes)
            .map(|route| (route.upstream.key(), Arc::clone(&route.upstream)))
            .collect()
    }
}

/// Thread-safe holder of the current table. Reads clone an `Arc` and release
/// the lock immediately.
#[derive(Default)]
pub struct RouteStore {
    inner: RwLock<Arc<RouteTable>>,
}

impl RouteStore {
    pub fn new() -> RouteStore {
        RouteStore {
            inner: RwLock::new(Arc::new(RouteTable::default())),
        }
    }

    /// Acquire the current table for the calling request's lifetime.
    pub fn current(&self) -> Arc<RouteTable> {
        self.inner.read().unwrap().clone()
    }

    /// Atomically install a new table. The previous one stays alive as long as
    /// any in-flight request still holds an `Arc` to it.
    pub fn swap(&self, table: Arc<RouteTable>) {
        *self.inner.write().unwrap() = table;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn upstream(url: &str) -> Arc<Upstream> {
        Arc::new(Upstream::new(
            url::Url::parse(url).unwrap(),
            false,
            false,
            false,
            Duration::from_secs(30),
            8,
        ))
    }

    fn route(pattern: &str, url: &str) -> Route {
        Route {
            matcher: Matcher::parse(pattern).unwrap(),
            upstream: upstream(url),
            request_headers: Arc::new(Vec::new()),
        }
    }

    fn table() -> RouteTable {
        let mut hosts = HashMap::new();
        hosts.insert(
            "example.com".to_string(),
            HostEntry {
                routes: vec![
                    route("/api/*", "https://api.example"),
                    route("/*", "https://origin.example"),
                ],
                response_headers: Arc::new(Vec::new()),
            },
        );
        RouteTable::new(hosts)
    }

    #[test]
    fn matchers() {
        let exact = Matcher::parse("/about").unwrap();
        assert!(exact.matches("/about"));
        assert!(!exact.matches("/about/"));

        let prefix = Matcher::parse("/docs/*").unwrap();
        assert!(prefix.matches("/docs"));
        assert!(prefix.matches("/docs/a/b"));
        assert!(!prefix.matches("/docsx"));

        let all = Matcher::parse("/*").unwrap();
        assert!(all.matches("/"));
        assert!(all.matches("/anything"));

        for bad in ["about", "/a//b", "/a/../b"] {
            assert!(Matcher::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn fast_host_lookup_matches_the_standard_map_on_awkward_inputs() {
        let keys = [
            "",
            "example.com",
            "a.example.com",
            "xn--bcher-kva.example",
            "one-hundred-and-twenty-seven-characters-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example",
        ];
        let standard = keys
            .iter()
            .enumerate()
            .map(|(index, key)| ((*key).to_string(), index))
            .collect::<HashMap<_, _>>();
        let fast = standard
            .iter()
            .map(|(key, value)| (key.clone(), *value))
            .collect::<HashMap<_, _, BuildHasherDefault<HostHasher>>>();

        for candidate in [
            "",
            "example.com",
            "Example.COM",
            "a.example.com",
            "missing.example",
            "xn--bcher-kva.example",
            "one-hundred-and-twenty-seven-characters-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example",
        ] {
            assert_eq!(fast.get(candidate), standard.get(candidate), "{candidate}");
        }
    }

    #[test]
    fn first_match_wins_and_unknown_hosts_are_absent() {
        let table = table();
        assert_eq!(
            table
                .find("example.com", "/api/users")
                .unwrap()
                .upstream
                .url
                .as_str(),
            "https://api.example/"
        );
        assert_eq!(
            table
                .find("example.com", "/about")
                .unwrap()
                .upstream
                .url
                .as_str(),
            "https://origin.example/"
        );
        assert!(table.find("other.com", "/").is_none());
        assert!(!table.knows_host("other.com"));
        assert!(table.knows_host("example.com"));
        assert_eq!(table.host_count(), 1);
        assert_eq!(table.route_count(), 2);
    }

    #[test]
    fn swap_is_atomic_and_the_old_table_lives_on() {
        let store = RouteStore::new();
        let before = store.current();
        assert_eq!(before.host_count(), 0);

        store.swap(Arc::new(table()));
        assert_eq!(store.current().host_count(), 1);
        // A request that acquired the empty table still sees it.
        assert_eq!(before.host_count(), 0);
    }
}
