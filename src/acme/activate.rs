//! Installing an issued certificate on this edge.
//!
//! Each edge decrypts its own sealed copy of the private key, re-validates the
//! chain, and installs it. It does not wait for its peers.

use crate::acme::identity::Identity;
use crate::acme::store::{AcmeOrder, AcmeStore};
use crate::acme::{cert, secrets};
use crate::certs::DynamicCertResolver;
use anyhow::{Context, Result, anyhow};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

/// Owns the resolver and remembers which order is live per host, so repeating
/// the pass every tick costs nothing.
pub struct Activator {
    resolver: Arc<DynamicCertResolver>,
    active: Mutex<HashMap<String, String>>,
}

impl Activator {
    pub fn new(resolver: Arc<DynamicCertResolver>) -> Activator {
        Activator {
            resolver,
            active: Mutex::new(HashMap::new()),
        }
    }

    pub fn active_order_for(&self, host: &str) -> Option<String> {
        self.active.lock().unwrap().get(host).cloned()
    }

    /// For every host, install the newest valid certificate this edge can open.
    pub async fn activate_ready<S: AcmeStore + ?Sized>(
        &self,
        store: &S,
        identity: &Identity,
        directory: &str,
        hosts: &[String],
        now: u64,
    ) -> Result<()> {
        for host in hosts {
            // The newest *valid* order, not the newest order: a renewal that
            // is still pending, or that failed, sits in front of the
            // certificate this host is being served with. Taking the newest row
            // meant a restart mid-renewal installed nothing at all.
            let Some(order) = store
                .load_order_for_host(directory, host, Some("VALID"))
                .await?
            else {
                continue;
            };
            if order.certificate.is_none() {
                continue;
            }
            if self.active_order_for(host).as_deref() == Some(order.order_id.as_str()) {
                continue;
            }
            match self.try_activate(identity, &order, now).await {
                Ok(true) => {
                    self.active
                        .lock()
                        .unwrap()
                        .insert(host.clone(), order.order_id.clone());
                }
                Ok(false) => {}
                // One host failing to activate must not stop the others: a bad
                // certificate for one tenant is not an outage for the rest.
                Err(error) => tracing::warn!(
                    error = crate::chain(&error),
                    %host,
                    "certificate activation failed"
                ),
            }
        }
        Ok(())
    }

    /// Decrypt, validate, install.
    async fn try_activate(&self, identity: &Identity, order: &AcmeOrder, now: u64) -> Result<bool> {
        // The leader's host list covers the whole fleet, while a certificate
        // key is sealed only to the edges that serve its host. An order with no
        // copy addressed to this edge is another tenant's, not a failure.
        if !order
            .encrypted_keys
            .iter()
            .any(|cipher| cipher.edge_id == identity.edge_id)
        {
            return Ok(false);
        }
        // Addressed to this edge and still unopenable means the key it enrolled
        // has changed since. The leader re-issues for that; nothing here can.
        let key = secrets::open_for_self(identity, secrets::KIND_CERT, &order.encrypted_keys)
            .ok_or_else(|| anyhow!("no decryptable certificate key for {}", order.host))?;
        let key_pem = Zeroizing::new(String::from_utf8(key).context("certificate key not utf8")?);
        let cert_pem = order
            .certificate
            .as_ref()
            .ok_or_else(|| anyhow!("order has no certificate"))?;

        // A CA response is remote input, and this edge is about to serve it to
        // every client that asks for the host. Re-validated here rather than
        // trusted from whichever edge issued it.
        cert::validate_certificate(cert_pem, &order.host, now)?;

        self.resolver
            .install_for_host(&order.host, cert_pem, &key_pem)?;
        tracing::info!(
            host = %order.host,
            order = %order.order_id,
            certificate_generation = order.certificate_generation,
            "certificate installed"
        );
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acme::hpke;
    use crate::acme::store::{InMemoryStore, RecipientCipher};
    use crate::now;
    use rcgen::{CertificateParams, KeyPair};

    fn identity(edge_id: &str) -> Identity {
        let (private_key, public_key) = hpke::gen_keypair();
        Identity {
            edge_id: edge_id.to_string(),
            private_key,
            public_key,
        }
    }

    /// A self-signed certificate for `host`, with its key sealed to each edge.
    fn valid_order(host: &str, edges: &[&Identity]) -> AcmeOrder {
        order_for(host, edges, false)
    }

    /// The same, but the certificate's own validity window is already past.
    fn expired_order(host: &str, edges: &[&Identity]) -> AcmeOrder {
        order_for(host, edges, true)
    }

    fn order_for(host: &str, edges: &[&Identity], expired: bool) -> AcmeOrder {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![host.to_string()]).unwrap();
        if expired {
            params.not_before = rcgen::date_time_ymd(2020, 1, 1);
            params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        }
        let cert = params.self_signed(&key).unwrap();
        let recipients: Vec<(String, Vec<u8>)> = edges
            .iter()
            .map(|e| (e.edge_id.clone(), e.public_key.clone()))
            .collect();
        let sealed = hpke::encrypt_for_recipients(
            key.serialize_pem().as_bytes(),
            secrets::INFO,
            secrets::KIND_CERT.as_bytes(),
            &recipients,
        )
        .unwrap();
        AcmeOrder {
            order_id: "order-1".into(),
            directory: "dir".into(),
            host: host.into(),
            status: "VALID".into(),
            encrypted_keys: sealed
                .into_iter()
                .map(|(edge_id, ciphertext)| {
                    let key_id = recipients
                        .iter()
                        .find(|(id, _)| *id == edge_id)
                        .map(|(_, key)| secrets::key_id(key))
                        .unwrap_or_default();
                    RecipientCipher {
                        edge_id,
                        key_id,
                        ciphertext,
                    }
                })
                .collect(),
            certificate: Some(cert.pem()),
            not_after: Some(now() + 86_400),
            certificate_generation: 1,
            ..Default::default()
        }
    }

    /// Installation is independent of peer progress.
    #[tokio::test]
    async fn an_edge_installs_without_waiting_for_its_peers() {
        let store = InMemoryStore::new();
        let a = identity("edge-a");
        let b = identity("edge-b");
        store.enroll_edge("edge-a", &a.public_key).await.unwrap();
        store.enroll_edge("edge-b", &b.public_key).await.unwrap();
        store
            .create_order(&valid_order("example.com", &[&a, &b]))
            .await
            .unwrap();

        let hosts = vec!["example.com".to_string()];
        let resolver_a = DynamicCertResolver::new(crate::acme::ChallengeAnswers::new());
        let act_a = Activator::new(Arc::clone(&resolver_a));

        act_a
            .activate_ready(&store, &a, "dir", &hosts, now())
            .await
            .unwrap();
        assert!(
            resolver_a.has_any(),
            "edge-b has not looked at this order yet, and that is not edge-a's problem"
        );
        assert_eq!(
            act_a.active_order_for("example.com").as_deref(),
            Some("order-1")
        );

        // And edge-b gets there on its own pass, from its own sealed copy.
        let resolver_b = DynamicCertResolver::new(crate::acme::ChallengeAnswers::new());
        Activator::new(Arc::clone(&resolver_b))
            .activate_ready(&store, &b, "dir", &hosts, now())
            .await
            .unwrap();
        assert!(resolver_b.has_any());
    }

    /// A renewal in flight is a newer order than the certificate in service. An
    /// edge that restarted while one was pending or failing found only that row
    /// and installed nothing, so it came back unable to terminate TLS for a
    /// host whose certificate was still perfectly good.
    #[tokio::test]
    async fn a_restart_during_a_renewal_comes_back_with_the_certificate_it_had() {
        let store = InMemoryStore::new();
        let a = identity("edge-a");
        store.enroll_edge("edge-a", &a.public_key).await.unwrap();
        store
            .create_order(&valid_order("example.com", &[&a]))
            .await
            .unwrap();
        for status in ["PENDING", "FAILED"] {
            let mut renewal = valid_order("example.com", &[&a]);
            renewal.order_id = format!("renewal-{status}");
            renewal.status = status.into();
            renewal.certificate = None;
            store.create_order(&renewal).await.unwrap();
        }

        let resolver = DynamicCertResolver::new(crate::acme::ChallengeAnswers::new());
        let activator = Activator::new(Arc::clone(&resolver));
        activator
            .activate_ready(&store, &a, "dir", &["example.com".to_string()], now())
            .await
            .unwrap();
        assert!(
            resolver.has_any(),
            "a pending renewal must not take a working certificate out of service"
        );
        assert_eq!(
            activator.active_order_for("example.com").as_deref(),
            Some("order-1")
        );
    }

    /// An order sealed to someone else is another tenant's, not a failure — the
    /// leader's host list covers the whole fleet.
    #[tokio::test]
    async fn an_order_this_edge_holds_no_copy_of_is_skipped() {
        let store = InMemoryStore::new();
        let a = identity("edge-a");
        let stranger = identity("edge-stranger");
        store.enroll_edge("edge-a", &a.public_key).await.unwrap();
        store
            .create_order(&valid_order("example.com", &[&a]))
            .await
            .unwrap();

        let resolver = DynamicCertResolver::new(crate::acme::ChallengeAnswers::new());
        Activator::new(Arc::clone(&resolver))
            .activate_ready(&store, &stranger, "dir", &["example.com".into()], now())
            .await
            .expect("an order addressed to someone else is not an error");
        assert!(!resolver.has_any());
    }

    /// Validation reads the certificate itself, not what the order claims about
    /// it, so a stale or wrong `not_after` cannot get an expired chain installed.
    #[tokio::test]
    async fn an_expired_certificate_is_never_installed() {
        let store = InMemoryStore::new();
        let a = identity("edge-a");
        store.enroll_edge("edge-a", &a.public_key).await.unwrap();
        let mut order = expired_order("example.com", &[&a]);
        order.not_after = Some(now() + 86_400); // the order lies; the chain does not
        store.create_order(&order).await.unwrap();

        let resolver = DynamicCertResolver::new(crate::acme::ChallengeAnswers::new());
        let activator = Activator::new(Arc::clone(&resolver));
        activator
            .activate_ready(&store, &a, "dir", &["example.com".to_string()], now())
            .await
            .unwrap();
        assert!(!resolver.has_any());
        assert_eq!(activator.active_order_for("example.com"), None);
    }
}
