//! ACME state in the control plane.
//!
//! Every remote ACME transition is persisted here before the next one is
//! attempted, so an issuance interrupted by a restart or a failover is resumed
//! rather than restarted. Private keys are stored only as HPKE ciphertexts, one
//! per edge; see [`crate::acme::secrets`].

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
#[cfg(test)]
use std::collections::HashMap;
#[cfg(test)]
use std::sync::Mutex;

pub type Result<T> = std::result::Result<T, StoreError>;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("control plane: {0}")]
    Backend(String),
}

impl From<crate::supabase::Error> for StoreError {
    fn from(error: crate::supabase::Error) -> Self {
        StoreError::Backend(error.to_string())
    }
}

/// Binary columns cross as standard base64. Stated once here rather than by
/// mirroring every type into a parallel set of wire structs.
mod base64_bytes {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&B64.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let encoded = String::deserialize(d)?;
        B64.decode(encoded).map_err(serde::de::Error::custom)
    }
}

/// An edge's X25519 identity public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeKey {
    pub edge_id: String,
    #[serde(with = "base64_bytes")]
    pub public_key: Vec<u8>,
}

/// One sealed copy of a secret, addressed to a single edge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientCipher {
    pub edge_id: String,
    /// Fingerprint of the public key this copy was sealed to.
    ///
    /// A rebuilt edge re-enrolls a different key under the same id, and nothing
    /// in an HPKE ciphertext says which key opens it. Without this the leader
    /// cannot tell a copy that is still openable from one that is not, and the
    /// edge holding the stale copy has no way to ask for another: re-sealing
    /// requires already being able to decrypt.
    #[serde(default)]
    pub key_id: String,
    #[serde(with = "base64_bytes")]
    pub ciphertext: Vec<u8>,
}

/// A fenced lease. `generation` increments on every acquisition so a holder
/// whose lease lapsed cannot act on a stale belief that it still leads.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Lease {
    pub resource: String,
    pub holder: String,
    pub generation: u64,
    pub expires_at: u64,
}

/// A persisted ACME account. `encrypted_keys` holds the account private key
/// sealed once per active edge; plaintext is never stored.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AcmeAccount {
    pub directory: String,
    pub account_url: Option<String>,
    #[serde(default)]
    pub encrypted_keys: Vec<RecipientCipher>,
}

/// A persisted order for one host. Statuses: PENDING, FINALIZING, VALID, FAILED.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AcmeOrder {
    pub order_id: String,
    pub directory: String,
    pub host: String,
    pub order_url: Option<String>,
    pub status: String,
    #[serde(default)]
    pub encrypted_keys: Vec<RecipientCipher>,
    pub certificate: Option<String>,
    pub not_after: Option<u64>,
    pub error: Option<String>,
    #[serde(default)]
    pub retry_count: u32,
    pub retry_at: Option<u64>,
    #[serde(default)]
    pub certificate_generation: u64,
}

/// A published challenge answer. The serving path reads only ACTIVE, unexpired
/// rows.
///
/// Both HTTP-01 and TLS-ALPN-01 land here, because either may be the one the CA
/// verifies and it may verify against any edge. They are looked up differently:
/// HTTP-01 by the token in the request path, TLS-ALPN-01 by host alone, since a
/// TLS handshake carries no path.
#[derive(Debug, Clone)]
pub struct AcmeChallenge {
    pub order_id: Option<String>,
    /// `http-01` or `tls-alpn-01`.
    pub kind: String,
    pub host: String,
    pub token: String,
    /// The key authorization for HTTP-01; the base64url digest for TLS-ALPN-01.
    pub response: String,
    pub status: String,
    pub expires_at: u64,
}

#[async_trait]
pub trait AcmeStore: Send + Sync {
    /// Register this edge's identity public key. Idempotent.
    async fn enroll_edge(&self, edge_id: &str, public_key: &[u8]) -> Result<()>;

    /// Say this edge is still running. Activation waits only for edges that
    /// have said so recently, so an edge that stops calling this stops holding
    /// up the fleet's renewals.
    async fn heartbeat(&self) -> Result<()>;

    /// Every active edge's public key — the recipient set for sealing.
    ///
    /// Liveness is deliberately *not* applied here. Sealing to an edge that is
    /// down wastes one ciphertext; omitting one locks it out for good, since
    /// re-sealing a secret requires being able to decrypt it first.
    async fn edge_public_keys(&self) -> Result<Vec<EdgeKey>>;

    /// Active *and live* edges serving `host`. Activation waits for these, and
    /// only these: a node that is not running cannot serve what it is being
    /// waited on to agree about.
    async fn edge_public_keys_for_host(&self, host: &str) -> Result<Vec<EdgeKey>> {
        let _ = host;
        self.edge_public_keys().await
    }

    /// Recipients for one host's *certificate* key: the edges assigned to it
    /// and active, without the liveness filter.
    ///
    /// Neither of the sets above fits. Sealing a certificate key to the whole
    /// fleet means one compromised edge holds every tenant's key; applying
    /// liveness would drop a briefly quiet edge from a set it can never rejoin
    /// without a re-issue.
    async fn cert_recipients(&self, host: &str) -> Result<Vec<EdgeKey>>;

    /// Every host this edge has business with — its own, or all of them while
    /// it leads issuance.
    async fn acme_hosts(&self) -> Result<Vec<String>>;

    /// Acquire a lease, or `None` if another live holder has it.
    async fn acquire_lease(
        &self,
        resource: &str,
        holder: &str,
        ttl_secs: u64,
        now: u64,
    ) -> Result<Option<Lease>>;

    /// Renew a lease, fenced by the generation the caller believes it holds.
    async fn renew_lease(
        &self,
        resource: &str,
        holder: &str,
        generation: u64,
        ttl_secs: u64,
        now: u64,
    ) -> Result<Option<Lease>>;

    async fn load_account(&self, directory: &str) -> Result<Option<AcmeAccount>>;
    async fn save_account(&self, account: &AcmeAccount) -> Result<()>;

    async fn create_order(&self, order: &AcmeOrder) -> Result<String>;
    async fn load_order_for_host(&self, directory: &str, host: &str) -> Result<Option<AcmeOrder>>;
    async fn update_order(&self, order: &AcmeOrder) -> Result<()>;

    async fn upsert_challenge(&self, challenge: &AcmeChallenge) -> Result<()>;

    /// Every active, unexpired answer of either kind.
    ///
    /// In bulk, once per tick, never per request. A TLS handshake cannot wait on
    /// the control plane, and neither should an HTTP request: a per-token lookup
    /// on the serving path is a database query any unauthenticated client can
    /// ask for, against the control plane the whole fleet shares.
    async fn active_challenges(&self) -> Result<Vec<AcmeChallenge>>;

    /// Record that this edge decrypted and validated a certificate.
    async fn record_cert_validated(&self, order_id: &str, edge_id: &str) -> Result<()>;
    /// Which edges have validated a certificate.
    async fn cert_validations(&self, order_id: &str) -> Result<Vec<String>>;
}

// ---------------------------------------------------------------------------
// Supabase
// ---------------------------------------------------------------------------

pub struct SupabaseStore {
    client: crate::supabase::Client,
}

impl SupabaseStore {
    pub fn new(client: crate::supabase::Client) -> SupabaseStore {
        SupabaseStore { client }
    }
}

#[async_trait]
impl AcmeStore for SupabaseStore {
    async fn enroll_edge(&self, edge_id: &str, public_key: &[u8]) -> Result<()> {
        let _: serde_json::Value = self
            .client
            .rpc(
                "naru_edge_enroll",
                &serde_json::json!({ "p_edge_id": edge_id, "p_public_key": B64.encode(public_key) }),
            )
            .await?;
        Ok(())
    }

    async fn heartbeat(&self) -> Result<()> {
        let _: serde_json::Value = self
            .client
            .rpc("naru_edge_heartbeat", &serde_json::json!({}))
            .await?;
        Ok(())
    }

    async fn edge_public_keys(&self) -> Result<Vec<EdgeKey>> {
        Ok(self
            .client
            .rpc("naru_edge_public_keys", &serde_json::json!({}))
            .await?)
    }

    async fn edge_public_keys_for_host(&self, host: &str) -> Result<Vec<EdgeKey>> {
        Ok(self
            .client
            .rpc(
                "naru_edge_public_keys_for_host",
                &serde_json::json!({ "p_host": host }),
            )
            .await?)
    }

    async fn cert_recipients(&self, host: &str) -> Result<Vec<EdgeKey>> {
        Ok(self
            .client
            .rpc(
                "naru_edge_cert_recipients",
                &serde_json::json!({ "p_host": host }),
            )
            .await?)
    }

    async fn acme_hosts(&self) -> Result<Vec<String>> {
        Ok(self
            .client
            .rpc("naru_edge_acme_hosts", &serde_json::json!({}))
            .await?)
    }

    async fn acquire_lease(
        &self,
        resource: &str,
        holder: &str,
        ttl_secs: u64,
        now: u64,
    ) -> Result<Option<Lease>> {
        Ok(self
            .client
            .rpc(
                "naru_edge_acquire_lease",
                &serde_json::json!({
                    "p_resource": resource, "p_holder": holder,
                    "p_ttl_secs": ttl_secs, "p_now": now
                }),
            )
            .await?)
    }

    async fn renew_lease(
        &self,
        resource: &str,
        holder: &str,
        generation: u64,
        ttl_secs: u64,
        now: u64,
    ) -> Result<Option<Lease>> {
        Ok(self
            .client
            .rpc(
                "naru_edge_renew_lease",
                &serde_json::json!({
                    "p_resource": resource, "p_holder": holder, "p_generation": generation,
                    "p_ttl_secs": ttl_secs, "p_now": now
                }),
            )
            .await?)
    }

    async fn load_account(&self, directory: &str) -> Result<Option<AcmeAccount>> {
        Ok(self
            .client
            .rpc(
                "naru_edge_load_account",
                &serde_json::json!({ "p_directory": directory }),
            )
            .await?)
    }

    async fn save_account(&self, account: &AcmeAccount) -> Result<()> {
        let _: serde_json::Value = self
            .client
            .rpc(
                "naru_edge_save_account",
                &serde_json::json!({
                    "p_directory": account.directory,
                    "p_account_url": account.account_url,
                    "p_encrypted_keys": account.encrypted_keys,
                }),
            )
            .await?;
        Ok(())
    }

    async fn create_order(&self, order: &AcmeOrder) -> Result<String> {
        Ok(self
            .client
            .rpc(
                "naru_edge_create_order",
                &serde_json::json!({
                    "p_directory": order.directory,
                    "p_host": order.host,
                    "p_order_url": order.order_url,
                    "p_status": order.status,
                }),
            )
            .await?)
    }

    async fn load_order_for_host(&self, directory: &str, host: &str) -> Result<Option<AcmeOrder>> {
        Ok(self
            .client
            .rpc(
                "naru_edge_load_order",
                &serde_json::json!({ "p_directory": directory, "p_host": host }),
            )
            .await?)
    }

    async fn update_order(&self, order: &AcmeOrder) -> Result<()> {
        let _: serde_json::Value = self
            .client
            .rpc(
                "naru_edge_update_order",
                &serde_json::json!({
                    "p_order_id": order.order_id,
                    "p_order_url": order.order_url,
                    "p_status": order.status,
                    "p_encrypted_keys": order.encrypted_keys,
                    "p_certificate": order.certificate,
                    "p_not_after": order.not_after,
                    "p_error": order.error,
                    "p_retry_count": order.retry_count,
                    "p_retry_at": order.retry_at,
                }),
            )
            .await?;
        Ok(())
    }

    async fn upsert_challenge(&self, challenge: &AcmeChallenge) -> Result<()> {
        let _: serde_json::Value = self
            .client
            .rpc(
                "naru_edge_upsert_challenge",
                &serde_json::json!({
                    "p_order_id": challenge.order_id,
                    "p_kind": challenge.kind,
                    "p_host": challenge.host,
                    "p_token": challenge.token,
                    "p_response": challenge.response,
                    "p_status": challenge.status,
                    "p_expires_at": challenge.expires_at,
                }),
            )
            .await?;
        Ok(())
    }

    async fn active_challenges(&self) -> Result<Vec<AcmeChallenge>> {
        #[derive(Deserialize)]
        struct Row {
            kind: String,
            host: String,
            token: String,
            response: String,
        }
        let rows: Vec<Row> = self
            .client
            .rpc("naru_edge_active_challenges", &serde_json::json!({}))
            .await?;
        Ok(rows
            .into_iter()
            .map(|row| AcmeChallenge {
                order_id: None,
                kind: row.kind,
                host: row.host,
                token: row.token,
                response: row.response,
                status: "ACTIVE".to_string(),
                expires_at: 0,
            })
            .collect())
    }

    async fn record_cert_validated(&self, order_id: &str, edge_id: &str) -> Result<()> {
        let _: serde_json::Value = self
            .client
            .rpc(
                "naru_edge_record_cert_validated",
                &serde_json::json!({ "p_order_id": order_id, "p_edge_id": edge_id }),
            )
            .await?;
        Ok(())
    }

    async fn cert_validations(&self, order_id: &str) -> Result<Vec<String>> {
        Ok(self
            .client
            .rpc(
                "naru_edge_cert_validations",
                &serde_json::json!({ "p_order_id": order_id }),
            )
            .await?)
    }
}

// ---------------------------------------------------------------------------
// In-memory
// ---------------------------------------------------------------------------

/// A complete in-memory model of the contract above. It exists so the issuance
/// state machine, the lease, and coordinated activation can be tested for real
/// — multi-edge coordination is the part most likely to be wrong, and it cannot
/// be exercised against a live Supabase in a unit test.
///
/// Site assignment is not modelled either: `cert_recipients` answers with every
/// enrolled edge. Which edges serve which site is a join the control plane owns
/// and this side never computes, so a model of it would only restate the SQL.
/// What is worth testing here is what the edge does with the answer — that a
/// recipient without an openable copy forces a re-issue — and that takes a
/// recipient list, not a site table.
///
/// One thing it deliberately does not model: the control plane refuses every
/// ACME write from an edge that does not hold a live issuance lease. That guard
/// has no counterpart on this side to get wrong — no parameter, no call order —
/// so modelling it here would only test the model, while forcing every test
/// that touches an order to stage a lease first.
///
/// Test-only: a fake with no production caller has no business in the binary.
#[cfg(test)]
#[derive(Default)]
pub struct InMemoryStore {
    inner: Mutex<Inner>,
}

#[cfg(test)]
#[derive(Default)]
struct Inner {
    edges: Vec<EdgeKey>,
    hosts: Vec<String>,
    leases: HashMap<String, Lease>,
    accounts: HashMap<String, AcmeAccount>,
    orders: HashMap<String, AcmeOrder>,
    challenges: HashMap<(String, String), AcmeChallenge>,
    validations: HashMap<String, Vec<String>>,
    next_order: u64,
}

#[cfg(test)]
impl InMemoryStore {
    pub fn new() -> InMemoryStore {
        InMemoryStore::default()
    }
}

#[cfg(test)]
#[async_trait]
impl AcmeStore for InMemoryStore {
    async fn enroll_edge(&self, edge_id: &str, public_key: &[u8]) -> Result<()> {
        let mut inner = self.inner.lock().unwrap();
        // Re-enrolling replaces the key: this is how a rebuilt edge takes over
        // its slot with a fresh identity.
        inner.edges.retain(|e| e.edge_id != edge_id);
        inner.edges.push(EdgeKey {
            edge_id: edge_id.to_string(),
            public_key: public_key.to_vec(),
        });
        Ok(())
    }

    /// Liveness is enforced by the control plane, not modelled here; see the
    /// note on this type.
    async fn heartbeat(&self) -> Result<()> {
        Ok(())
    }

    async fn edge_public_keys(&self) -> Result<Vec<EdgeKey>> {
        Ok(self.inner.lock().unwrap().edges.clone())
    }

    async fn cert_recipients(&self, _host: &str) -> Result<Vec<EdgeKey>> {
        Ok(self.inner.lock().unwrap().edges.clone())
    }

    async fn acme_hosts(&self) -> Result<Vec<String>> {
        Ok(self.inner.lock().unwrap().hosts.clone())
    }

    async fn acquire_lease(
        &self,
        resource: &str,
        holder: &str,
        ttl_secs: u64,
        now: u64,
    ) -> Result<Option<Lease>> {
        let mut inner = self.inner.lock().unwrap();
        if let Some(current) = inner.leases.get(resource)
            && current.expires_at > now
            && current.holder != holder
        {
            return Ok(None);
        }
        let generation = inner
            .leases
            .get(resource)
            .map(|l| l.generation + 1)
            .unwrap_or(1);
        let lease = Lease {
            resource: resource.to_string(),
            holder: holder.to_string(),
            generation,
            expires_at: now + ttl_secs,
        };
        inner.leases.insert(resource.to_string(), lease.clone());
        Ok(Some(lease))
    }

    async fn renew_lease(
        &self,
        resource: &str,
        holder: &str,
        generation: u64,
        ttl_secs: u64,
        now: u64,
    ) -> Result<Option<Lease>> {
        let mut inner = self.inner.lock().unwrap();
        match inner.leases.get(resource) {
            // Fencing: a renewal from a stale generation is refused, which is
            // what stops a paused holder from acting after losing the lease.
            Some(current) if current.holder == holder && current.generation == generation => {
                let lease = Lease {
                    expires_at: now + ttl_secs,
                    ..current.clone()
                };
                inner.leases.insert(resource.to_string(), lease.clone());
                Ok(Some(lease))
            }
            _ => Ok(None),
        }
    }

    async fn load_account(&self, directory: &str) -> Result<Option<AcmeAccount>> {
        Ok(self.inner.lock().unwrap().accounts.get(directory).cloned())
    }

    async fn save_account(&self, account: &AcmeAccount) -> Result<()> {
        self.inner
            .lock()
            .unwrap()
            .accounts
            .insert(account.directory.clone(), account.clone());
        Ok(())
    }

    async fn create_order(&self, order: &AcmeOrder) -> Result<String> {
        let mut inner = self.inner.lock().unwrap();
        inner.next_order += 1;
        let order_id = if order.order_id.is_empty() {
            format!("order-{}", inner.next_order)
        } else {
            order.order_id.clone()
        };
        let generation = inner
            .orders
            .values()
            .filter(|o| o.host == order.host)
            .map(|o| o.certificate_generation)
            .max()
            .unwrap_or(0)
            + 1;
        inner.orders.insert(
            order_id.clone(),
            AcmeOrder {
                order_id: order_id.clone(),
                certificate_generation: generation,
                ..order.clone()
            },
        );
        Ok(order_id)
    }

    async fn load_order_for_host(&self, directory: &str, host: &str) -> Result<Option<AcmeOrder>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .orders
            .values()
            .filter(|o| o.directory == directory && o.host == host)
            .max_by_key(|o| o.certificate_generation)
            .cloned())
    }

    async fn update_order(&self, order: &AcmeOrder) -> Result<()> {
        let mut inner = self.inner.lock().unwrap();
        let generation = inner
            .orders
            .get(&order.order_id)
            .map(|o| o.certificate_generation)
            .unwrap_or(order.certificate_generation);
        inner.orders.insert(
            order.order_id.clone(),
            AcmeOrder {
                certificate_generation: generation,
                ..order.clone()
            },
        );
        Ok(())
    }

    async fn upsert_challenge(&self, challenge: &AcmeChallenge) -> Result<()> {
        self.inner.lock().unwrap().challenges.insert(
            (challenge.host.clone(), challenge.token.clone()),
            challenge.clone(),
        );
        Ok(())
    }

    async fn active_challenges(&self) -> Result<Vec<AcmeChallenge>> {
        let mut active: Vec<AcmeChallenge> = self
            .inner
            .lock()
            .unwrap()
            .challenges
            .values()
            .filter(|c| c.status == "ACTIVE")
            .cloned()
            .collect();
        active.sort_by(|a, b| (&a.host, &a.token).cmp(&(&b.host, &b.token)));
        Ok(active)
    }

    async fn record_cert_validated(&self, order_id: &str, edge_id: &str) -> Result<()> {
        let mut inner = self.inner.lock().unwrap();
        let entry = inner.validations.entry(order_id.to_string()).or_default();
        if !entry.iter().any(|id| id == edge_id) {
            entry.push(edge_id.to_string());
        }
        Ok(())
    }

    async fn cert_validations(&self, order_id: &str) -> Result<Vec<String>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .validations
            .get(order_id)
            .cloned()
            .unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn re_enrolling_replaces_an_edge_key() {
        let store = InMemoryStore::new();
        store
            .enroll_edge("edge-1", b"first-key-32-bytes-padding-xxxx")
            .await
            .unwrap();
        store
            .enroll_edge("edge-1", b"second-key-32-bytes-padding-xxx")
            .await
            .unwrap();
        let keys = store.edge_public_keys().await.unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].public_key, b"second-key-32-bytes-padding-xxx");
    }

    #[tokio::test]
    async fn each_order_for_a_host_gets_a_higher_generation() {
        let store = InMemoryStore::new();
        let order = AcmeOrder {
            directory: "dir".into(),
            host: "a.example".into(),
            status: "PENDING".into(),
            ..Default::default()
        };
        let first = store.create_order(&order).await.unwrap();
        let second = store.create_order(&order).await.unwrap();
        assert_ne!(first, second);
        // The newest order is the one a resumption or renewal picks up.
        let latest = store
            .load_order_for_host("dir", "a.example")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(latest.order_id, second);
        assert_eq!(latest.certificate_generation, 2);
    }

    #[tokio::test]
    async fn only_active_challenges_are_served() {
        let store = InMemoryStore::new();
        let mut challenge = AcmeChallenge {
            order_id: None,
            kind: "http-01".into(),
            host: "a.example".into(),
            token: "tok".into(),
            response: "tok.thumb".into(),
            status: "ACTIVE".into(),
            expires_at: 0,
        };
        store.upsert_challenge(&challenge).await.unwrap();
        assert_eq!(store.active_challenges().await.unwrap().len(), 1);
        challenge.status = "VALID".into();
        store.upsert_challenge(&challenge).await.unwrap();
        assert!(store.active_challenges().await.unwrap().is_empty());
    }
}
