//! Sealing ACME account and certificate private keys to edge identities.
//!
//! Plaintext keys exist only in edge memory. The control plane stores one
//! recipient-specific ciphertext per active edge, so every edge can serve the
//! certificate while the database holds nothing usable on its own.
//!
//! A surviving edge can open a secret with its own key and re-seal it for a
//! replacement edge's freshly enrolled public key. That is what makes replacing
//! an edge possible without re-issuing every certificate.

use crate::acme::hpke;
use crate::acme::identity::Identity;
use crate::acme::store::{AcmeStore, EdgeKey, RecipientCipher, Result, StoreError};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

/// HPKE `info`, binding every sealed secret to this protocol version.
pub const INFO: &[u8] = b"naru/v1/acme-secret";

/// Secret kinds, used as the HPKE AAD so a ciphertext sealed as one kind can
/// never be opened as another.
pub const KIND_ACCOUNT: &str = "acme-account";
pub const KIND_CERT: &str = "acme-cert";

fn aad(kind: &str) -> Vec<u8> {
    kind.as_bytes().to_vec()
}

/// Fingerprint of a recipient's public key, recorded beside its ciphertext.
///
/// Not a security boundary — the AEAD is what refuses the wrong key. This only
/// has to answer "was this copy sealed to the key that edge holds now", which a
/// truncated digest does.
pub fn key_id(public_key: &[u8]) -> String {
    Sha256::digest(public_key)[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Seal `plaintext` to the edges entitled to open it.
///
/// `host` picks the recipient set, and the two are not interchangeable. `None`
/// is the whole fleet, which the ACME account key needs because any edge may
/// end up leading issuance. `Some(host)` is the edges that serve that host,
/// which is all a certificate key may reach: a tenant's private key has no
/// business on an edge that does not answer for it.
pub async fn seal_for_edges<S: AcmeStore + ?Sized>(
    store: &S,
    host: Option<&str>,
    kind: &str,
    plaintext: &[u8],
) -> Result<Vec<RecipientCipher>> {
    let keys = match host {
        Some(host) => store.cert_recipients(host).await?,
        None => store.edge_public_keys().await?,
    };
    if keys.is_empty() {
        return Err(StoreError::Backend(match host {
            Some(host) => format!("no active edge serves {host} to seal its key to"),
            None => "no enrolled edges to seal the secret to".into(),
        }));
    }
    let recipients: Vec<(String, Vec<u8>)> = keys
        .iter()
        .map(|edge| (edge.edge_id.clone(), edge.public_key.clone()))
        .collect();
    Ok(
        hpke::encrypt_for_recipients(plaintext, INFO, &aad(kind), &recipients)
            .map_err(|e| StoreError::Backend(e.to_string()))?
            .into_iter()
            .map(|(edge_id, ciphertext)| RecipientCipher {
                key_id: keys
                    .iter()
                    .find(|edge| edge.edge_id == edge_id)
                    .map(|edge| key_id(&edge.public_key))
                    .unwrap_or_default(),
                edge_id,
                ciphertext,
            })
            .collect(),
    )
}

/// Whether every current recipient holds a copy it can still open.
///
/// A recipient that is missing, or whose key has been replaced since the secret
/// was sealed, cannot be helped by re-sealing: that needs a decryptable copy,
/// and the only edges holding one are the ones already covered. Re-issuing is
/// the recovery path, which is why this question is worth asking.
pub fn covers(ciphers: &[RecipientCipher], recipients: &[EdgeKey]) -> bool {
    recipients.iter().all(|edge| {
        let id = key_id(&edge.public_key);
        ciphers
            .iter()
            .any(|cipher| cipher.edge_id == edge.edge_id && cipher.key_id == id)
    })
}

/// Open the copy addressed to this edge, if there is one.
pub fn open_for_self(
    identity: &Identity,
    kind: &str,
    ciphers: &[RecipientCipher],
) -> Option<Vec<u8>> {
    let mine: Vec<Vec<u8>> = ciphers
        .iter()
        .filter(|c| c.edge_id == identity.edge_id)
        .map(|c| c.ciphertext.clone())
        .collect();
    hpke::decrypt_any(&identity.private_key, INFO, &aad(kind), &mine)
}

/// Re-seal an existing secret for the current recipient set.
pub async fn reseal_for_edges<S: AcmeStore + ?Sized>(
    store: &S,
    identity: &Identity,
    host: Option<&str>,
    kind: &str,
    ciphers: &[RecipientCipher],
) -> Result<Vec<RecipientCipher>> {
    let mut plaintext = open_for_self(identity, kind, ciphers).ok_or_else(|| {
        StoreError::Backend("this edge holds no decryptable copy to re-seal".into())
    })?;
    let sealed = seal_for_edges(store, host, kind, &plaintext).await;
    plaintext.zeroize();
    sealed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acme::store::{EdgeKey, InMemoryStore};

    fn identity(edge_id: &str) -> Identity {
        let (private_key, public_key) = hpke::gen_keypair();
        Identity {
            edge_id: edge_id.to_string(),
            private_key,
            public_key,
        }
    }

    #[tokio::test]
    async fn every_enrolled_edge_can_open_its_own_copy() {
        let store = InMemoryStore::new();
        let a = identity("edge-a");
        let b = identity("edge-b");
        store.enroll_edge("edge-a", &a.public_key).await.unwrap();
        store.enroll_edge("edge-b", &b.public_key).await.unwrap();

        let sealed = seal_for_edges(&store, None, KIND_ACCOUNT, b"account-key")
            .await
            .unwrap();
        assert_eq!(sealed.len(), 2);
        assert_eq!(
            open_for_self(&a, KIND_ACCOUNT, &sealed).unwrap(),
            b"account-key"
        );
        assert_eq!(
            open_for_self(&b, KIND_ACCOUNT, &sealed).unwrap(),
            b"account-key"
        );
    }

    #[tokio::test]
    async fn a_secret_sealed_as_one_kind_cannot_be_opened_as_another() {
        let store = InMemoryStore::new();
        let a = identity("edge-a");
        store.enroll_edge("edge-a", &a.public_key).await.unwrap();
        let sealed = seal_for_edges(&store, None, KIND_ACCOUNT, b"secret")
            .await
            .unwrap();
        assert!(open_for_self(&a, KIND_CERT, &sealed).is_none());
    }

    #[tokio::test]
    async fn a_survivor_reseals_for_a_replacement_edge() {
        let store = InMemoryStore::new();
        let a = identity("edge-a");
        let b_old = identity("edge-b");
        store.enroll_edge("edge-a", &a.public_key).await.unwrap();
        store
            .enroll_edge("edge-b", &b_old.public_key)
            .await
            .unwrap();
        let original = seal_for_edges(&store, Some("example.com"), KIND_CERT, b"cert-key")
            .await
            .unwrap();

        // edge-b is rebuilt and enrolls a new identity into the same slot.
        let b_new = identity("edge-b");
        store
            .enroll_edge("edge-b", &b_new.public_key)
            .await
            .unwrap();

        let resealed = reseal_for_edges(&store, &a, Some("example.com"), KIND_CERT, &original)
            .await
            .unwrap();
        assert_eq!(
            open_for_self(&b_new, KIND_CERT, &resealed).unwrap(),
            b"cert-key"
        );
        // The retired identity no longer opens anything.
        assert!(open_for_self(&b_old, KIND_CERT, &resealed).is_none());
    }

    #[tokio::test]
    async fn sealing_with_no_enrolled_edges_is_an_error() {
        let store = InMemoryStore::new();
        assert!(
            seal_for_edges(&store, Some("example.com"), KIND_CERT, b"secret")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn coverage_sees_both_a_missing_edge_and_a_replaced_key() {
        let store = InMemoryStore::new();
        let a = identity("edge-a");
        store.enroll_edge("edge-a", &a.public_key).await.unwrap();
        let sealed = seal_for_edges(&store, Some("example.com"), KIND_CERT, b"cert-key")
            .await
            .unwrap();

        let recipient = |edge: &Identity| EdgeKey {
            edge_id: edge.edge_id.clone(),
            public_key: edge.public_key.clone(),
        };
        assert!(covers(&sealed, &[recipient(&a)]));

        // A second edge joins the site: nothing sealed to it, and no survivor
        // can seal one for it without being asked to re-issue.
        let b = identity("edge-b");
        assert!(!covers(&sealed, &[recipient(&a), recipient(&b)]));

        // edge-a is rebuilt into the same slot. Same id, key it cannot open.
        let a_new = identity("edge-a");
        assert!(!covers(&sealed, &[recipient(&a_new)]));
        assert!(open_for_self(&a_new, KIND_CERT, &sealed).is_none());
    }
}
