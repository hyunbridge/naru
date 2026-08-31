//! Deciding when to issue, and keeping the result usable by every edge.
//!
//! The protocol belongs to [`crate::acme::ca`]. What is here is naru's part:
//! not re-issuing a still-fresh certificate, backing off after a failure,
//! sealing the private key to every edge *before* the CA is asked to sign it,
//! and persisting each step so a failover resumes rather than restarts.

use crate::acme::ca::{CertificateAuthority, Challenge, ChallengePublisher};
use crate::acme::identity::Identity;
use crate::acme::store::{AcmeAccount, AcmeChallenge, AcmeOrder, AcmeStore};
use crate::acme::{cert, secrets};
use anyhow::{Context, Result, anyhow};
use async_trait::async_trait;
use std::sync::Mutex;
use zeroize::Zeroizing;

pub struct Issuer<'a, S: AcmeStore + ?Sized> {
    store: &'a S,
    /// Seeded as answers are published, so the CA is not told to validate
    /// something this edge cannot yet serve.
    answers: &'a crate::acme::ChallengeAnswers,
    identity: &'a Identity,
    directory: String,
    /// How long a published challenge answer stays serveable.
    challenge_ttl_secs: u64,
    /// Renew once remaining lifetime drops below this.
    renewal_window_secs: u64,
    /// How long to let a published challenge answer reach the rest of the
    /// fleet before the CA is allowed to validate against any of it. Zero in
    /// tests, which have no fleet and no patience.
    propagation: std::time::Duration,
}

impl<'a, S: AcmeStore + ?Sized> Issuer<'a, S> {
    /// An issuer with no fleet to wait for. Tests only: on a real edge the
    /// wait is what stops a CA validating against a peer that has not heard of
    /// the answer yet.
    #[cfg(test)]
    pub fn immediate(
        store: &'a S,
        answers: &'a crate::acme::ChallengeAnswers,
        identity: &'a Identity,
        directory: &str,
    ) -> Self {
        Issuer {
            propagation: std::time::Duration::ZERO,
            ..Issuer::new(store, answers, identity, directory)
        }
    }

    pub fn new(
        store: &'a S,
        answers: &'a crate::acme::ChallengeAnswers,
        identity: &'a Identity,
        directory: &str,
    ) -> Self {
        Issuer {
            store,
            answers,
            identity,
            directory: directory.to_string(),
            challenge_ttl_secs: 3600,
            renewal_window_secs: 30 * 24 * 3600,
            propagation: crate::acme::control::ACME_TICK * 2,
        }
    }

    /// Override the default renewal window. Separate from `new` so the tests,
    /// which care about issuance and not about calendars, keep the default.
    pub fn with_renewal_window(mut self, secs: u64) -> Self {
        self.renewal_window_secs = secs;
        self
    }

    /// This edge's copy of the account credentials, if it has one.
    pub async fn load_account_credentials(&self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let Some(account) = self.store.load_account(&self.directory).await? else {
            return Ok(None);
        };
        match secrets::open_for_self(
            self.identity,
            secrets::KIND_ACCOUNT,
            &account.encrypted_keys,
        ) {
            Some(plaintext) => Ok(Some(Zeroizing::new(plaintext))),
            None => Err(anyhow!(
                "an account exists but this edge holds no decryptable copy; \
                 a surviving edge must re-seal it"
            )),
        }
    }

    /// Seal freshly registered account credentials to every edge and persist.
    pub async fn persist_account(&self, credentials: &[u8]) -> Result<()> {
        let encrypted_keys =
            secrets::seal_for_edges(self.store, None, secrets::KIND_ACCOUNT, credentials).await?;
        self.store
            .save_account(&AcmeAccount {
                directory: self.directory.clone(),
                encrypted_keys,
            })
            .await?;
        Ok(())
    }

    /// Issue or renew as needed.
    ///
    /// `Ok(None)` means the host is inside its failure backoff. Backoff is not
    /// counted as a new issuance failure.
    pub async fn ensure_certificate(
        &self,
        ca: &dyn CertificateAuthority,
        host: &str,
        now: u64,
    ) -> Result<Option<AcmeOrder>> {
        if let Some(existing) = self
            .store
            .load_order_for_host(&self.directory, host, None)
            .await?
        {
            if existing.status == "VALID"
                && existing.certificate.is_some()
                && let Some(not_after) = existing.not_after
                && not_after.saturating_sub(now) > self.renewal_window_secs
            {
                return Ok(Some(existing));
            }
            // Retrying a rejected order every tick is the fastest way to get
            // rate-limited by the CA.
            if existing.status == "FAILED"
                && let Some(retry_at) = existing.retry_at
                && retry_at > now
            {
                tracing::debug!(%host, retry_at, "issuance is backing off");
                return Ok(None);
            }
        }
        self.issue_for_host(ca, host, now).await.map(Some)
    }

    /// One full issuance, persisting each step.
    pub async fn issue_for_host(
        &self,
        ca: &dyn CertificateAuthority,
        host: &str,
        now: u64,
    ) -> Result<AcmeOrder> {
        // Resume the last incomplete order when there is one; otherwise record
        // a fresh one before any remote action, so a crash still leaves
        // something to resume from.
        let mut record = match self
            .store
            .load_order_for_host(&self.directory, host, None)
            .await?
            .filter(|record| record.status != "VALID")
        {
            Some(mut record) => {
                record.error = None;
                record.retry_at = None;
                record
            }
            None => {
                let mut record = AcmeOrder {
                    directory: self.directory.clone(),
                    host: host.to_string(),
                    status: "PENDING".to_string(),
                    ..Default::default()
                };
                record.order_id = self.store.create_order(&record).await?;
                record
            }
        };

        if let Err(error) = self.drive(ca, host, &mut record, now).await {
            record.status = "FAILED".to_string();
            record.retry_count = record.retry_count.saturating_add(1);
            // Capped so a long-broken host still retries about hourly.
            let backoff = 60u64.saturating_mul(1 << record.retry_count.saturating_sub(1).min(6));
            record.retry_at = Some(now.saturating_add(backoff));
            record.error = Some(format!("{error:#}").chars().take(2000).collect());
            self.store
                .update_order(&record)
                .await
                .context("persist issuance failure")?;
            return Err(error);
        }
        Ok(record)
    }

    async fn drive(
        &self,
        ca: &dyn CertificateAuthority,
        host: &str,
        record: &mut AcmeOrder,
        now: u64,
    ) -> Result<()> {
        // Generate and seal the key before the CA signs anything. If this edge
        // dies right after, every other edge can still use what arrives.
        let key_pem =
            match secrets::open_for_self(self.identity, secrets::KIND_CERT, &record.encrypted_keys)
            {
                Some(existing) => Zeroizing::new(
                    String::from_utf8(existing).context("certificate key is not utf8")?,
                ),
                None => {
                    let (key_pem, _) = cert::generate_csr(&[host.to_string()])?;
                    let key_pem = Zeroizing::new(key_pem);
                    record.encrypted_keys = secrets::seal_for_edges(
                        self.store,
                        Some(host),
                        secrets::KIND_CERT,
                        key_pem.as_bytes(),
                    )
                    .await?;
                    record.status = "ISSUING".to_string();
                    self.store.update_order(record).await?;
                    key_pem
                }
            };
        let csr_der = cert::generate_csr_with_key(&[host.to_string()], &key_pem)?;

        let publisher = StorePublisher {
            propagation: self.propagation,
            store: self.store,
            answers: self.answers,
            expires_at: now + self.challenge_ttl_secs,
            record: Mutex::new(record.clone()),
        };
        let outcome = ca
            .obtain(host, record.order_url.as_deref(), &csr_der, &publisher)
            .await;

        // The publisher has already persisted the order URL; this only carries
        // it back into the record this pass goes on to write.
        if let Some(url) = publisher.record.lock().unwrap().order_url.clone() {
            record.order_url = Some(url);
        }
        let certificate_pem = outcome?;

        // Validate before recording success: a chain we cannot verify must not
        // reach the activation path.
        let info = cert::validate_certificate(&certificate_pem, host, now)?;

        // A certificate that is born inside the renewal window is due the
        // moment it is installed, so the next tick orders another one, and the
        // one after that. The CA notices this as rate limiting long before an
        // operator notices it as cost. It happens when the window is left at a
        // 90-day default and the CA profile issues something much shorter.
        let lifetime = info.not_after.saturating_sub(now);
        if lifetime <= self.renewal_window_secs {
            tracing::warn!(
                %host,
                lifetime_days = lifetime / 86_400,
                renewal_window_days = self.renewal_window_secs / 86_400,
                "the certificate this CA issued is no longer than the renewal window; \
                 every pass will re-issue it until NARU_ACME_RENEWAL_WINDOW_DAYS is lowered"
            );
        }

        record.status = "VALID".to_string();
        record.certificate = Some(certificate_pem);
        record.not_after = Some(info.not_after);
        self.store.update_order(record).await?;
        Ok(())
    }
}

/// Publishes challenge answers into Supabase, where any edge can find
/// them — the CA reaches whichever edge the load balancer picks.
struct StorePublisher<'a, S: AcmeStore + ?Sized> {
    propagation: std::time::Duration,
    store: &'a S,
    answers: &'a crate::acme::ChallengeAnswers,
    expires_at: u64,
    /// The order as stored, so the URL the CA names can be persisted the moment
    /// it is known and read back by `drive` afterwards.
    record: Mutex<AcmeOrder>,
}

impl<S: AcmeStore + ?Sized> StorePublisher<'_, S> {
    async fn write(&self, host: &str, challenge: &Challenge, status: &str) -> Result<()> {
        let record = AcmeChallenge {
            order_id: Some(self.record.lock().unwrap().order_id.clone()),
            kind: challenge.kind.as_str().to_string(),
            host: host.to_string(),
            token: challenge.token.clone(),
            response: challenge.response.clone(),
            status: status.to_string(),
            expires_at: self.expires_at,
        };
        self.store.upsert_challenge(&record).await?;
        if status != "ACTIVE" {
            self.answers.retire(&record);
            return Ok(());
        }

        // This edge is about to be asked for it, so it learns now.
        self.answers.publish(&record);

        // And then wait, because it is not the one that will be asked.
        //
        // The CA reaches whichever edge the balancer picks, and a peer only
        // learns of an answer on its next refresh. Publishing and validating in
        // the same breath is correct on a single edge and a coin flip on a
        // fleet: half the validations land on an edge that has never heard of
        // the token and answers 404. Let's Encrypt does retry, and its retries
        // are not patient enough — with two edges this failed every attempt,
        // consistently, while the answer was demonstrably serveable from both a
        // few seconds later.
        //
        // Two ticks rather than one: a peer that refreshed a moment before the
        // write needs a full tick to come back, and the write itself has to
        // reach Supabase first. This delays issuance and nothing else;
        // no request path waits on it.
        tokio::time::sleep(self.propagation).await;
        Ok(())
    }
}

#[async_trait]
impl<S: AcmeStore + ?Sized> ChallengePublisher for StorePublisher<'_, S> {
    async fn order_created(&self, order_url: &str) -> Result<()> {
        // Persisted here rather than when the issuance returns. Between the two
        // the CA is validating, which is the longest and likeliest place to
        // lose the process; an order whose URL was never written cannot be
        // resumed, and the next pass spends a fresh one against the CA's
        // duplicate-order budget.
        let record = {
            let mut record = self.record.lock().unwrap();
            record.order_url = Some(order_url.to_string());
            record.clone()
        };
        self.store.update_order(&record).await?;
        Ok(())
    }

    async fn publish(&self, host: &str, challenge: &Challenge) -> Result<()> {
        self.write(host, challenge, "ACTIVE").await
    }

    async fn retire(&self, host: &str, challenge: &Challenge) -> Result<()> {
        self.write(host, challenge, "VALID").await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acme::ca::ChallengeKind;
    use crate::acme::hpke;
    use crate::acme::store::InMemoryStore;
    use rcgen::{CertificateParams, KeyPair};
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn identity(edge_id: &str) -> Identity {
        let (private_key, public_key) = hpke::gen_keypair();
        Identity {
            edge_id: edge_id.to_string(),
            private_key,
            public_key,
        }
    }

    fn now() -> u64 {
        1_800_000_000
    }

    fn answers() -> std::sync::Arc<crate::acme::ChallengeAnswers> {
        crate::acme::ChallengeAnswers::new()
    }

    /// A tls-alpn-01 response is a base64url SHA-256 digest, not free text: it
    /// is built into a certificate the moment it is published.
    fn fake_response(kind: ChallengeKind) -> String {
        match kind {
            ChallengeKind::Http01 => "resp-http-01".to_string(),
            ChallengeKind::TlsAlpn01 => {
                base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, [9u8; 32])
            }
        }
    }

    /// A CA that publishes both challenge types, then signs or fails.
    ///
    /// It records what it was asked to resume, because that is the only way to
    /// see the difference between resuming an order and spending a fresh one —
    /// the record that comes back looks the same either way.
    struct FakeCa {
        orders: AtomicU32,
        resumed: StdMutex<Vec<Option<String>>>,
        fail: bool,
    }

    impl FakeCa {
        fn new() -> FakeCa {
            FakeCa {
                orders: AtomicU32::new(0),
                resumed: StdMutex::new(Vec::new()),
                fail: false,
            }
        }
        fn failing() -> FakeCa {
            FakeCa {
                orders: AtomicU32::new(0),
                resumed: StdMutex::new(Vec::new()),
                fail: true,
            }
        }
        /// What `resume` carried on each call, oldest first.
        fn resume_arguments(&self) -> Vec<Option<String>> {
            self.resumed.lock().unwrap().clone()
        }
        fn order_count(&self) -> u32 {
            self.orders.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl CertificateAuthority for FakeCa {
        async fn obtain(
            &self,
            host: &str,
            resume: Option<&str>,
            _csr_der: &[u8],
            publisher: &dyn ChallengePublisher,
        ) -> Result<String> {
            self.orders.fetch_add(1, Ordering::SeqCst);
            self.resumed
                .lock()
                .unwrap()
                .push(resume.map(str::to_string));
            // A real CA names the order before anything else can happen to it.
            publisher.order_created("https://acme.test/order/1").await?;
            for kind in [ChallengeKind::Http01, ChallengeKind::TlsAlpn01] {
                publisher
                    .publish(
                        host,
                        &Challenge {
                            kind,
                            token: format!("tok-{}", kind.as_str()),
                            response: fake_response(kind),
                        },
                    )
                    .await?;
            }
            if self.fail {
                return Err(anyhow!("CA rejected the CSR"));
            }
            for kind in [ChallengeKind::Http01, ChallengeKind::TlsAlpn01] {
                publisher
                    .retire(
                        host,
                        &Challenge {
                            kind,
                            token: format!("tok-{}", kind.as_str()),
                            response: fake_response(kind),
                        },
                    )
                    .await?;
            }
            let key = KeyPair::generate().unwrap();
            Ok(CertificateParams::new(vec![host.to_string()])
                .unwrap()
                .self_signed(&key)
                .unwrap()
                .pem())
        }
    }

    async fn store_with(edges: &[&Identity]) -> InMemoryStore {
        let store = InMemoryStore::new();
        for edge in edges {
            store
                .enroll_edge(&edge.edge_id, &edge.public_key)
                .await
                .unwrap();
        }
        store
    }

    /// A CA that names the order, then reads back what the edge has actually
    /// stored — which is all a process that dies during validation leaves
    /// behind — before failing the way a dead process would.
    struct InspectingCa<'a> {
        store: &'a InMemoryStore,
        stored_url: StdMutex<Option<String>>,
    }

    #[async_trait]
    impl CertificateAuthority for InspectingCa<'_> {
        async fn obtain(
            &self,
            host: &str,
            _resume: Option<&str>,
            _csr_der: &[u8],
            publisher: &dyn ChallengePublisher,
        ) -> Result<String> {
            publisher.order_created("https://acme.test/order/9").await?;
            *self.stored_url.lock().unwrap() = self
                .store
                .load_order_for_host("dir", host, None)
                .await
                .unwrap()
                .and_then(|order| order.order_url);
            Err(anyhow!("the process died while the CA was validating"))
        }
    }

    /// Validation is the longest part of an issuance and the likeliest place to
    /// lose the process. Keeping the order URL in memory until the pass returned
    /// meant a kill in that window left an order that could not be resumed, and
    /// the next pass spent a fresh one against the CA's duplicate-order budget.
    #[tokio::test]
    async fn the_order_url_is_stored_before_the_ca_starts_validating() {
        let a = identity("edge-a");
        let store = store_with(&[&a]).await;
        let ca = InspectingCa {
            store: &store,
            stored_url: StdMutex::new(None),
        };
        let _ = Issuer::immediate(&store, &answers(), &a, "dir")
            .ensure_certificate(&ca, "example.com", now())
            .await;

        assert_eq!(
            ca.stored_url.into_inner().unwrap().as_deref(),
            Some("https://acme.test/order/9"),
            "an order the CA has already created must be resumable from storage"
        );
    }

    #[tokio::test]
    async fn issuance_seals_the_key_to_every_edge() {
        let a = identity("edge-a");
        let b = identity("edge-b");
        let store = store_with(&[&a, &b]).await;
        let order = Issuer::immediate(&store, &answers(), &a, "dir")
            .ensure_certificate(&FakeCa::new(), "example.com", now())
            .await
            .unwrap()
            .expect("a host with no order is issued for, not deferred");

        assert_eq!(order.status, "VALID");
        assert!(order.certificate.is_some());
        // The peer must be able to open the key, or it could never activate.
        assert!(secrets::open_for_self(&b, secrets::KIND_CERT, &order.encrypted_keys).is_some());
    }

    #[tokio::test]
    async fn an_answer_is_serveable_while_the_ca_is_still_checking() {
        let a = identity("edge-a");
        let store = store_with(&[&a]).await;
        // Fails after publishing — exactly the window the CA verifies in.
        let _ = Issuer::immediate(&store, &answers(), &a, "dir")
            .ensure_certificate(&FakeCa::failing(), "example.com", now())
            .await;

        let active = store.active_challenges().await.unwrap();
        let kinds: Vec<&str> = active.iter().map(|c| c.kind.as_str()).collect();
        assert_eq!(
            kinds,
            ["http-01", "tls-alpn-01"],
            "both challenge types must be answerable; the CA chooses"
        );
        assert!(active.iter().all(|c| c.host == "example.com"));
    }

    #[tokio::test]
    async fn answers_stop_being_served_once_the_ca_accepts() {
        let a = identity("edge-a");
        let store = store_with(&[&a]).await;
        Issuer::immediate(&store, &answers(), &a, "dir")
            .ensure_certificate(&FakeCa::new(), "example.com", now())
            .await
            .unwrap();

        assert!(store.active_challenges().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_fresh_certificate_is_not_reissued() {
        let a = identity("edge-a");
        let store = store_with(&[&a]).await;
        let ca = FakeCa::new();
        let answers = answers();
        let issuer = Issuer::immediate(&store, &answers, &a, "dir");
        issuer
            .ensure_certificate(&ca, "example.com", now())
            .await
            .unwrap();
        issuer
            .ensure_certificate(&ca, "example.com", now())
            .await
            .unwrap();
        assert_eq!(
            ca.orders.load(Ordering::SeqCst),
            1,
            "a still-fresh certificate must not spend another order"
        );
    }

    #[tokio::test]
    async fn a_failure_is_persisted_and_backed_off() {
        let a = identity("edge-a");
        let store = store_with(&[&a]).await;
        let answers = answers();
        let issuer = Issuer::immediate(&store, &answers, &a, "dir");

        assert!(
            issuer
                .ensure_certificate(&FakeCa::failing(), "example.com", now())
                .await
                .is_err()
        );
        let record = store
            .load_order_for_host("dir", "example.com", None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(record.status, "FAILED");
        assert_eq!(record.retry_count, 1);
        assert!(record.retry_at.unwrap() > now());
        assert!(
            record.error.unwrap().contains("CA rejected"),
            "the persisted error must name the cause, not just the step"
        );

        // Inside the backoff this is "nothing to do", not a failure. The loop
        // ticks every five seconds; counting each of these as an issuance
        // failure buried the one signal that catches renewal dying quietly.
        let ca = FakeCa::failing();
        assert!(matches!(
            issuer.ensure_certificate(&ca, "example.com", now()).await,
            Ok(None)
        ));
        assert_eq!(
            ca.order_count(),
            0,
            "a backed-off host must not reach the CA at all"
        );
    }

    /// The order URL has to be persisted the moment the CA names it, not when
    /// issuance succeeds — a failed attempt is exactly when there is something
    /// to resume, and restarting instead spends a fresh order against the CA's
    /// rate limit on every retry.
    #[tokio::test]
    async fn a_failed_attempt_leaves_an_order_to_resume() {
        let a = identity("edge-a");
        let store = store_with(&[&a]).await;
        let answers = answers();
        let issuer = Issuer::immediate(&store, &answers, &a, "dir");

        let failing = FakeCa::failing();
        assert!(
            issuer
                .ensure_certificate(&failing, "example.com", now())
                .await
                .is_err()
        );
        assert_eq!(failing.resume_arguments(), [None], "the first order is new");

        let record = store
            .load_order_for_host("dir", "example.com", None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            record.order_url.as_deref(),
            Some("https://acme.test/order/1"),
            "a failed order must still be recorded"
        );

        // Past the backoff, the retry picks that order up again.
        let retry = FakeCa::new();
        let later = record.retry_at.unwrap() + 1;
        issuer
            .ensure_certificate(&retry, "example.com", later)
            .await
            .unwrap()
            .expect("past the backoff, issuance runs");
        assert_eq!(
            retry.resume_arguments(),
            [Some("https://acme.test/order/1".to_string())],
            "the retry must resume the order, not order again"
        );
    }

    #[tokio::test]
    async fn a_resumed_order_reuses_the_key_it_already_sealed() {
        let a = identity("edge-a");
        let store = store_with(&[&a]).await;
        let _ = Issuer::immediate(&store, &answers(), &a, "dir")
            .ensure_certificate(&FakeCa::failing(), "example.com", now())
            .await;
        let first = store
            .load_order_for_host("dir", "example.com", None)
            .await
            .unwrap()
            .unwrap();
        let sealed = secrets::open_for_self(&a, secrets::KIND_CERT, &first.encrypted_keys).unwrap();

        // Past the backoff, the retry must not mint a second key: the peers
        // already hold sealed copies of the first.
        let later = first.retry_at.unwrap() + 1;
        Issuer::immediate(&store, &answers(), &a, "dir")
            .ensure_certificate(&FakeCa::new(), "example.com", later)
            .await
            .unwrap();
        let second = store
            .load_order_for_host("dir", "example.com", None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            secrets::open_for_self(&a, secrets::KIND_CERT, &second.encrypted_keys).unwrap(),
            sealed
        );
    }

    #[tokio::test]
    async fn account_credentials_round_trip_to_a_peer() {
        let a = identity("edge-a");
        let b = identity("edge-b");
        let store = store_with(&[&a, &b]).await;
        Issuer::immediate(&store, &answers(), &a, "dir")
            .persist_account(b"{\"credentials\":\"opaque\"}")
            .await
            .unwrap();

        let loaded = Issuer::immediate(&store, &answers(), &b, "dir")
            .load_account_credentials()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&*loaded, b"{\"credentials\":\"opaque\"}");
    }

    #[tokio::test]
    async fn an_edge_with_no_sealed_copy_says_so_rather_than_registering_again() {
        let a = identity("edge-a");
        let store = store_with(&[&a]).await;
        Issuer::immediate(&store, &answers(), &a, "dir")
            .persist_account(b"creds")
            .await
            .unwrap();

        let stranger = identity("edge-z");
        let error = Issuer::immediate(&store, &answers(), &stranger, "dir")
            .load_account_credentials()
            .await
            .expect_err("registering a second account would be worse than failing");
        assert!(error.to_string().contains("re-seal"));
    }
}
