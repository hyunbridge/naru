//! The issuance control loop.
//!
//! Every edge runs this. Only the lease holder talks to the CA; every edge runs
//! the activation pass, because activation is a vote that needs all of them.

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
const ACME_TICK: std::time::Duration = std::time::Duration::from_secs(5);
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
}

/// The issuance control loop.
///
/// Every edge runs this. Only the lease holder talks to the CA; everyone runs
/// the activation pass, because activation is a vote that requires all of them.
pub async fn run(
    store: Arc<dyn AcmeStore>,
    identity: Arc<Identity>,
    activator: Arc<Activator>,
    answers: Arc<crate::acme::ChallengeAnswers>,
    metrics: Arc<crate::serve::Metrics>,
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
    // between them, each hammering the control plane. Delay simply resumes the
    // cadence from whenever the last pass actually finished.
    let mut ticker = tokio::time::interval(ACME_TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_reseal = 0u64;
    let mut enrolled = false;

    loop {
        ticker.tick().await;
        let now = now_secs();

        // Enrollment publishes this edge's public key and nothing else. Peers
        // cannot seal secrets to an edge that has not published one, so nothing
        // below is worth attempting until it lands — but it is also the first
        // thing a control-plane outage breaks, which is why it is retried here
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

        // Before anything else: an edge that has gone quiet is one the others
        // must stop waiting on, and an edge that is here must say so before it
        // asks them to wait on it.
        if let Err(error) = store.heartbeat().await {
            warn!(%error, "heartbeat failed; peers may stop counting this edge");
        }

        let hosts = match store.acme_hosts().await {
            Ok(hosts) => hosts,
            Err(error) => {
                warn!(%error, "cannot list hosts needing certificates");
                continue;
            }
        };

        match lease.step(now).await {
            Ok(true) => {
                if now >= last_reseal.saturating_add(RESEAL_INTERVAL_SECS) {
                    if let Err(error) =
                        reseal_secrets(store_ref, &identity, &settings.directory.url, &hosts).await
                    {
                        warn!(
                            error = crate::serve::chain(&error),
                            "re-sealing secrets for the current edge set failed"
                        );
                    }
                    last_reseal = now;
                }
                drive_issuance(
                    store_ref, &mut lease, &identity, &answers, &metrics, &settings, &hosts, now,
                )
                .await;
            }
            Ok(false) => tracing::debug!("another edge holds the issuance lease"),
            Err(error) => warn!(%error, "issuance lease step failed"),
        }

        // Every edge, holder or not, keeps the answers it might be asked for:
        // the CA validates against whichever edge the balancer picks, and
        // neither a handshake nor a request should wait on the control plane.
        match store.active_challenges().await {
            Ok(challenges) => answers.replace(&challenges),
            Err(error) => warn!(%error, "cannot list challenge answers"),
        }

        // A certificate a peer issued becomes live here only once this edge has
        // decrypted and validated it too.
        if let Err(error) = activator
            .activate_ready(store_ref, &identity, &settings.directory.url, &hosts, now)
            .await
        {
            warn!(
                error = crate::serve::chain(&error),
                "certificate activation pass failed"
            );
        }
    }
}

/// Re-seal the account and certificate keys for the current edge set.
///
/// This is what makes replacing an edge routine: the new edge enrolls a fresh
/// identity, and the leader — which can still decrypt with its own key — seals
/// new copies for it. No certificate is re-issued and no key is transmitted.
async fn reseal_secrets(
    store: &dyn AcmeStore,
    identity: &Identity,
    directory: &str,
    hosts: &[String],
) -> anyhow::Result<()> {
    use crate::acme::secrets;

    if let Some(mut account) = store.load_account(directory).await? {
        if secrets::open_for_self(identity, secrets::KIND_ACCOUNT, &account.encrypted_keys)
            .is_some()
        {
            account.encrypted_keys = secrets::reseal_for_edges(
                store,
                identity,
                secrets::KIND_ACCOUNT,
                &account.encrypted_keys,
            )
            .await?;
            store.save_account(&account).await?;
        }
    }
    for host in hosts {
        let Some(mut order) = store.load_order_for_host(directory, host).await? else {
            continue;
        };
        if order.encrypted_keys.is_empty()
            || secrets::open_for_self(identity, secrets::KIND_CERT, &order.encrypted_keys).is_none()
        {
            continue;
        }
        order.encrypted_keys =
            secrets::reseal_for_edges(store, identity, secrets::KIND_CERT, &order.encrypted_keys)
                .await?;
        store.update_order(&order).await?;
    }
    Ok(())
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
    metrics: &crate::serve::Metrics,
    settings: &Settings,
    hosts: &[String],
    now: u64,
) {
    let issuer = Issuer::new(store, answers, identity, &settings.directory.url);

    let ca: Box<dyn CertificateAuthority> = match issuer.load_account_credentials().await {
        Ok(Some(credentials)) => match ca::restore(&settings.directory, &credentials).await {
            Ok(ca) => ca,
            Err(error) => {
                warn!(
                    error = crate::serve::chain(&error),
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
                            error = crate::serve::chain(&error),
                            "could not persist the new ACME account"
                        );
                        return;
                    }
                    info!("ACME account registered");
                    ca
                }
                Err(error) => {
                    warn!(
                        error = crate::serve::chain(&error),
                        "could not register an ACME account"
                    );
                    return;
                }
            }
        }
        Err(error) => {
            warn!(
                error = crate::serve::chain(&error),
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
        match lease.step(now_secs()).await {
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
        match issuer.ensure_certificate(ca.as_ref(), host, now).await {
            Ok(order) => tracing::debug!(%host, order = %order.order_id, "certificate ready"),
            Err(error) => {
                metrics
                    .acme_issuance_failures
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                warn!(error = crate::serve::chain(&error), %host, "issuance failed");
            }
        }
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
