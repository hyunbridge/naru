//! The fenced lease that elects a single issuer.
//!
//! Every edge runs the ACME loop, but only the lease holder performs external
//! ACME operations. Without this, each edge would order its own certificate for
//! the same host and burn the CA's duplicate-certificate budget N times over.
//!
//! The lease carries a fencing generation, so an edge that was paused long
//! enough to lose its lease cannot resume and act as though it still leads.

use crate::acme::store::{AcmeStore, Lease, Result};

pub struct LeaseHolder<'a, S: AcmeStore + ?Sized> {
    store: &'a S,
    resource: String,
    holder: String,
    ttl_secs: u64,
    current: Option<Lease>,
}

impl<'a, S: AcmeStore + ?Sized> LeaseHolder<'a, S> {
    pub fn new(store: &'a S, resource: &str, holder: &str, ttl_secs: u64) -> Self {
        LeaseHolder {
            store,
            resource: resource.to_string(),
            holder: holder.to_string(),
            ttl_secs,
            current: None,
        }
    }

    #[cfg(test)]
    pub fn is_holder(&self) -> bool {
        self.current.is_some()
    }

    #[cfg(test)]
    pub fn generation(&self) -> Option<u64> {
        self.current.as_ref().map(|lease| lease.generation)
    }

    /// Renew if we hold the lease, otherwise try to take it. Returns whether
    /// this edge holds it after the step.
    pub async fn step(&mut self, now: u64) -> Result<bool> {
        if let Some(current) = &self.current {
            if current.expires_at > now {
                match self
                    .store
                    .renew_lease(
                        &self.resource,
                        &self.holder,
                        current.generation,
                        self.ttl_secs,
                        now,
                    )
                    .await?
                {
                    Some(renewed) => {
                        self.current = Some(renewed);
                        return Ok(true);
                    }
                    // Fenced out: someone else took it while we were away.
                    None => self.current = None,
                }
            } else {
                self.current = None;
            }
        }
        match self
            .store
            .acquire_lease(&self.resource, &self.holder, self.ttl_secs, now)
            .await?
        {
            Some(lease) => {
                self.current = Some(lease);
                Ok(true)
            }
            None => Ok(false),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acme::store::InMemoryStore;

    #[tokio::test]
    async fn one_holder_wins_and_keeps_renewing() {
        let store = InMemoryStore::new();
        let mut a = LeaseHolder::new(&store, "acme", "edge-a", 60);
        let mut b = LeaseHolder::new(&store, "acme", "edge-b", 60);

        assert!(a.step(1000).await.unwrap());
        assert!(a.is_holder());
        assert!(
            !b.step(1010).await.unwrap(),
            "a live lease cannot be stolen"
        );
        assert!(a.step(1020).await.unwrap());
        assert_eq!(a.generation(), Some(1));
    }

    #[tokio::test]
    async fn another_edge_takes_over_once_the_lease_lapses() {
        let store = InMemoryStore::new();
        let mut a = LeaseHolder::new(&store, "acme", "edge-a", 60);
        let mut b = LeaseHolder::new(&store, "acme", "edge-b", 60);

        assert!(a.step(1000).await.unwrap());
        assert!(b.step(2000).await.unwrap());
        assert_eq!(b.generation(), Some(2), "taking over bumps the fence");
    }

    /// The slow-but-alone case, which the mid-pass re-check in the issuance
    /// loop depends on: the leader overran its lease during a long CA call and
    /// nobody took it. It must carry on rather than lock itself out of issuing.
    #[tokio::test]
    async fn a_lapsed_holder_with_no_contender_takes_its_lease_back() {
        let store = InMemoryStore::new();
        let mut a = LeaseHolder::new(&store, "acme", "edge-a", 60);

        assert!(a.step(1000).await.unwrap());
        assert!(a.step(5000).await.unwrap(), "no contender, so it resumes");
        assert_eq!(a.generation(), Some(2), "but on a fresh generation");
    }

    /// The case the fencing generation exists for: an edge stalls past its
    /// lease, another takes over, and the first wakes up believing it leads.
    #[tokio::test]
    async fn a_stalled_holder_cannot_renew_after_being_replaced() {
        let store = InMemoryStore::new();
        let mut a = LeaseHolder::new(&store, "acme", "edge-a", 60);
        let mut b = LeaseHolder::new(&store, "acme", "edge-b", 60);

        assert!(a.step(1000).await.unwrap());
        assert!(b.step(2000).await.unwrap());

        // `a` still thinks it holds generation 1. Its renewal is refused, and it
        // must fall back to acquiring — which fails while b's lease is live.
        assert!(!a.step(2010).await.unwrap());
        assert!(!a.is_holder());
    }
}
