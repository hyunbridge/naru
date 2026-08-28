//! The issuance control loop.
//!
//! Every edge runs this. Only the lease holder talks to the CA; every edge runs
//! the install pass, because every edge has to open its own sealed copy.

use crate::acme::activate::Activator;
use crate::acme::ca::{self, CertificateAuthority, Directory};
use crate::acme::identity::Identity;
use crate::acme::issue::Issuer;
use crate::acme::lease::LeaseHolder;
use crate::acme::store::AcmeStore;
use std::sync::Arc;
use tracing::{info, warn};

/// How often the loop wakes. Issuance is rare; this cadence is really about
/// renewing the lease and noticing a certificate a peer just issued.
/// How often every edge refreshes the answers it might be asked for, and
/// therefore how long a freshly published one can take to reach the fleet.
/// `issue.rs` waits on this before letting a CA validate.
pub(crate) const ACME_TICK: std::time::Duration = std::time::Duration::from_secs(5);
/// How often the leader re-seals secrets for the current edge set, which is
/// what lets a rebuilt edge serve without anything being re-issued.
const RESEAL_INTERVAL_SECS: u64 = 300;

pub struct Settings {
    pub directory: Directory,
    pub edge_id: String,
    pub lease_ttl_secs: u64,
    pub contact: Vec<String>,
    /// External Account Binding: key identifier and base64url MAC key.
    pub eab: Option<(String, String)>,
    pub agree_tos: bool,
    /// Renew once this much of a certificate's life remains. Sized against
    /// what the CA actually issues, which is why it is configurable: the
    /// default suits a 90-day certificate, and a CA profile that halves the
    /// lifetime has to halve this too or every tick will look like a renewal.
    pub renewal_window_secs: u64,
}

/// The issuance control loop.
///
/// Every edge runs this. Only the lease holder talks to the CA; everyone runs
/// the install pass, because every edge has to open its own sealed copy.
pub async fn run(
    store: Arc<dyn AcmeStore>,
    identity: Arc<Identity>,
    activator: Arc<Activator>,
    answers: Arc<crate::acme::ChallengeAnswers>,
    metrics: Arc<crate::metrics::Metrics>,
    settings: Settings,
) {
    let store_ref: &dyn AcmeStore = store.as_ref();
    let mut lease = LeaseHolder::new(
        store_ref,
        "acme",
        &settings.edge_id,
        settings.lease_ttl_secs,
    );
    // One pass can run far longer than a tick — a CA answers on its own
    // schedule. The default behaviour would then fire every tick it missed back
    // to back, so a slow pass is followed by a burst of passes with no pause
    // between them, each hammering Supabase. Delay simply resumes the
    // cadence from whenever the last pass actually finished.
    let mut ticker = tokio::time::interval(ACME_TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_reseal = 0u64;
    let mut enrolled = false;

    loop {
        ticker.tick().await;
        let now = crate::now();

        // Enrollment publishes this edge's public key and nothing else. Peers
        // cannot seal secrets to an edge that has not published one, so nothing
        // below is worth attempting until it lands — but it is also the first
        // thing a Supabase outage breaks, which is why it is retried here
        // rather than being a condition of starting at all.
        if !enrolled {
            match store
                .enroll_edge(&settings.edge_id, &identity.public_key)
                .await
            {
                Ok(()) => {
                    enrolled = true;
                    info!("edge identity enrolled");
                }
                Err(error) => {
                    warn!(%error, "edge enrollment failed; retrying");
                    continue;
                }
            }
        }

        // Nothing in the fleet blocks on this any more — it is how an operator
        // tells a running edge from one that stopped, and that is enough reason
        // to keep stamping it.
        if let Err(error) = store.heartbeat().await {
            warn!(%error, "heartbeat failed; this edge will appear stopped in Supabase");
        }

        let leading = match lease.step(now).await {
            Ok(leading) => leading,
            Err(error) => {
                warn!(%error, "issuance lease step failed");
                false
            }
        };

        // Asked after the lease step, not before: Supabase answers
        // with the whole fleet's hosts for the leader and this edge's own for
        // anyone else, so asking first would leave an edge that has just taken
        // over driving a subset of the fleet for a tick.
        let hosts = match store.acme_hosts().await {
            Ok(hosts) => hosts,
            Err(error) => {
                warn!(%error, "cannot list hosts needing certificates");
                continue;
            }
        };

        if leading {
            let mut reissue = Vec::new();
            if now >= last_reseal.saturating_add(RESEAL_INTERVAL_SECS) {
                match reseal_secrets(store_ref, &identity, &settings.directory.url, &hosts).await {
                    Ok(stale) => reissue = stale,
                    Err(error) => warn!(
                        error = crate::chain(&error),
                        "re-sealing secrets for the current edge set failed"
                    ),
                }
                last_reseal = now;
            }
            drive_issuance(
                store_ref, &mut lease, &identity, &answers, &metrics, &settings, &hosts, &reissue,
            )
            .await;
        } else {
            tracing::debug!("another edge holds the issuance lease");
        }

        // Every edge, holder or not, keeps the answers it might be asked for:
        // the CA validates against whichever edge the balancer picks, and
        // neither a handshake nor a request should wait on Supabase.
        match store.active_challenges().await {
            Ok(challenges) => answers.replace(&challenges),
            Err(error) => warn!(%error, "cannot list challenge answers"),
        }

        // A certificate a peer issued becomes live here once this edge has
        // decrypted and validated it. It does not wait for the others.
        if let Err(error) = activator
            .activate_ready(store_ref, &identity, &settings.directory.url, &hosts, now)
            .await
        {
            warn!(
                error = crate::chain(&error),
                "certificate install pass failed"
            );
        }
    }
}

/// Re-seal what the current recipient sets no longer cover, and report the
/// hosts that re-sealing cannot rescue.
///
/// This is what makes replacing an edge routine: the new edge enrolls a fresh
/// identity, and the leader — which can still decrypt with its own key — seals
/// new copies for it. No certificate is re-issued and no key is transmitted.
///
/// It stops working exactly where a certificate key is not sealed to this edge,
/// which is now every host it does not serve. Nothing can fix that in place:
/// re-sealing needs a decryptable copy, and every edge holding one is already
/// covered. Those hosts come back as a list, for a fresh key sealed to the set
/// that should have it. The alternative was leaving the new edge unable to
/// serve until the certificate happened to renew — up to the whole renewal
/// window, during which that host has an edge in rotation that cannot answer
/// for it.
async fn reseal_secrets(
    store: &dyn AcmeStore,
    identity: &Identity,
    directory: &str,
    hosts: &[String],
) -> anyhow::Result<Vec<String>> {
    use crate::acme::secrets;
    let mut reissue = Vec::new();

    if let Some(mut account) = store.load_account(directory).await? {
        let recipients = store.edge_public_keys().await?;
        if !secrets::covers(&account.encrypted_keys, &recipients)
            && secrets::open_for_self(identity, secrets::KIND_ACCOUNT, &account.encrypted_keys)
                .is_some()
        {
            account.encrypted_keys = secrets::reseal_for_edges(
                store,
                identity,
                None,
                secrets::KIND_ACCOUNT,
                &account.encrypted_keys,
            )
            .await?;
            store.save_account(&account).await?;
        }
    }
    for host in hosts {
        let Some(mut order) = store.load_order_for_host(directory, host, None).await? else {
            continue;
        };
        if order.encrypted_keys.is_empty() {
            continue;
        }
        // Asked before anything is rewritten: a set that is already covered is
        // the common case, and re-sealing it every interval would rewrite every
        // order in the fleet to reach the same bytes.
        let recipients = store.cert_recipients(host).await?;
        if secrets::covers(&order.encrypted_keys, &recipients) {
            continue;
        }
        if secrets::open_for_self(identity, secrets::KIND_CERT, &order.encrypted_keys).is_none() {
            reissue.push(host.clone());
            continue;
        }
        order.encrypted_keys = secrets::reseal_for_edges(
            store,
            identity,
            Some(host),
            secrets::KIND_CERT,
            &order.encrypted_keys,
        )
        .await?;
        store.update_order(&order).await?;
    }
    Ok(reissue)
}

/// Lease holder only: resolve the account, then issue or renew each host.
// Every argument here is a distinct collaborator with a distinct lifetime;
// bundling them into a struct would move the list rather than shorten it.
#[allow(clippy::too_many_arguments)]
async fn drive_issuance(
    store: &dyn AcmeStore,
    lease: &mut LeaseHolder<'_, dyn AcmeStore>,
    identity: &Identity,
    answers: &crate::acme::ChallengeAnswers,
    metrics: &crate::metrics::Metrics,
    settings: &Settings,
    hosts: &[String],
    reissue: &[String],
) {
    let issuer = Issuer::new(store, answers, identity, &settings.directory.url)
        .with_renewal_window(settings.renewal_window_secs);

    let ca: Box<dyn CertificateAuthority> = match issuer.load_account_credentials().await {
        Ok(Some(credentials)) => match ca::restore(&settings.directory, &credentials).await {
            Ok(ca) => ca,
            Err(error) => {
                warn!(
                    error = crate::chain(&error),
                    "cannot restore the ACME account"
                );
                return;
            }
        },
        Ok(None) => {
            let eab = settings
                .eab
                .as_ref()
                .map(|(kid, key)| (kid.as_str(), key.as_str()));
            match ca::register(
                &settings.directory,
                &settings.contact,
                settings.agree_tos,
                eab,
            )
            .await
            {
                Ok((ca, credentials)) => {
                    // Persist before anything else uses this account, or a
                    // restart would register a second one against the CA.
                    if let Err(error) = issuer.persist_account(&credentials).await {
                        warn!(
                            error = crate::chain(&error),
                            "could not persist the new ACME account"
                        );
                        return;
                    }
                    info!("ACME account registered");
                    ca
                }
                Err(error) => {
                    warn!(
                        error = crate::chain(&error),
                        "could not register an ACME account"
                    );
                    return;
                }
            }
        }
        Err(error) => {
            warn!(
                error = crate::chain(&error),
                "cannot load the ACME account credentials"
            );
            return;
        }
    };

    for host in hosts {
        // One host's issuance can outlast the whole lease: the CA is polled for
        // readiness and again for the certificate, and neither is bounded by
        // the tick. Re-check against the clock *now*, not the one this pass
        // started with, so a leader that was replaced stops ordering instead of
        // racing the edge that took over — the duplicate orders the lease
        // exists to prevent. A leader that merely overran, with no contender,
        // takes its own lease back and carries on.
        // Read once per host, and used for the issuance too — not just the
        // lease. Both are answering the same question about the same clock, and
        // the pass they sit in can run for minutes: on the stale value a
        // failure's `retry_at` was set short by however long the pass had
        // already taken, and an expiring certificate looked fresher than it was.
        let now = crate::now();
        match lease.step(now).await {
            Ok(true) => {}
            Ok(false) => {
                warn!("issuance lease lost mid-pass; another edge has taken over");
                return;
            }
            Err(error) => {
                warn!(%error, "cannot confirm the issuance lease; ending this pass");
                return;
            }
        }
        let outcome = if reissue.iter().any(|stale| stale == host) {
            info!(%host, "re-issuing: an edge serving this host holds no usable key");
            issuer
                .issue_for_host(ca.as_ref(), host, now)
                .await
                .map(Some)
        } else {
            issuer.ensure_certificate(ca.as_ref(), host, now).await
        };
        match outcome {
            Ok(Some(order)) => {
                tracing::debug!(%host, order = %order.order_id, "certificate ready")
            }
            // Backing off after a failure, which the failure itself already
            // counted.
            Ok(None) => {}
            Err(error) => {
                metrics
                    .acme_issuance_failures
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                warn!(error = crate::chain(&error), %host, "issuance failed");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acme::hpke;
    use crate::acme::secrets;
    use crate::acme::store::{AcmeOrder, InMemoryStore};

    fn identity(edge_id: &str) -> Identity {
        let (private_key, public_key) = hpke::gen_keypair();
        Identity {
            edge_id: edge_id.to_string(),
            private_key,
            public_key,
        }
    }

    async fn order_sealed_to(store: &InMemoryStore, host: &str) -> AcmeOrder {
        let encrypted_keys = secrets::seal_for_edges(store, Some(host), secrets::KIND_CERT, b"key")
            .await
            .unwrap();
        let mut order = AcmeOrder {
            directory: "dir".into(),
            host: host.into(),
            status: "VALID".into(),
            encrypted_keys,
            ..Default::default()
        };
        order.order_id = store.create_order(&order).await.unwrap();
        store.update_order(&order).await.unwrap();
        order
    }

    /// A rebuilt edge is the cheap case: a survivor still holds a decryptable
    /// copy, so nothing is re-issued.
    #[tokio::test]
    async fn a_survivor_reseals_rather_than_re_issuing() {
        let store = InMemoryStore::new();
        let a = identity("edge-a");
        let b_old = identity("edge-b");
        store.enroll_edge("edge-a", &a.public_key).await.unwrap();
        store
            .enroll_edge("edge-b", &b_old.public_key)
            .await
            .unwrap();
        order_sealed_to(&store, "a.example").await;

        let b_new = identity("edge-b");
        store
            .enroll_edge("edge-b", &b_new.public_key)
            .await
            .unwrap();

        let hosts = vec!["a.example".to_string()];
        let reissue = reseal_secrets(&store, &a, "dir", &hosts).await.unwrap();
        assert!(reissue.is_empty());

        let order = store
            .load_order_for_host("dir", "a.example", None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            secrets::open_for_self(&b_new, secrets::KIND_CERT, &order.encrypted_keys).unwrap(),
            b"key"
        );
    }

    /// The leader holds no copy of this host's key — which is the ordinary case
    /// once a certificate is sealed only to the edges serving it. Re-sealing
    /// cannot reach it, so the host comes back for a fresh key.
    #[tokio::test]
    async fn a_recipient_the_leader_cannot_help_forces_a_re_issue() {
        let store = InMemoryStore::new();
        let a = identity("edge-a");
        store.enroll_edge("edge-a", &a.public_key).await.unwrap();
        order_sealed_to(&store, "a.example").await;

        // A second edge joins the site after the key was sealed, and the edge
        // running this pass is not a recipient of it.
        let b = identity("edge-b");
        store.enroll_edge("edge-b", &b.public_key).await.unwrap();

        let hosts = vec!["a.example".to_string()];
        let reissue = reseal_secrets(&store, &b, "dir", &hosts).await.unwrap();
        assert_eq!(reissue, vec!["a.example".to_string()]);
    }
}
