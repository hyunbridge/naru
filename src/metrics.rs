//! Counters the management listener exposes.
//!
//! Every module that can fail in a way an operator has to see writes here; only
//! `mgmt.rs` reads, and it owns the exposition format.

use std::sync::atomic::{AtomicU64, Ordering};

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
    /// Issuance attempts that ended in an error.
    pub acme_issuance_failures: AtomicU64,
    /// When the routing table last loaded, in epoch seconds. Zero until it has.
    pub last_route_sync: AtomicU64,
    /// Tasks that panicked while unwinding contained the failure.
    pub panics: AtomicU64,
    /// Route rows the current table could not use.
    pub routes_rejected: AtomicU64,
}

impl Metrics {
    /// Stamp a successful route sync.
    ///
    /// A stale table is deliberately not an outage — the last one keeps serving
    /// — so readiness must not fail on it, or a source blip would pull
    /// every edge out of rotation at once. But that also means a sync loop that
    /// died silently looks exactly like a healthy edge. This is what tells the
    /// two apart.
    pub fn record_route_sync(&self) {
        self.last_route_sync.store(crate::now(), Ordering::Relaxed);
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
