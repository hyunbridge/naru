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
use crate::acme::store::{AcmeStore, RecipientCipher, Result, StoreError};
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

/// Seal `plaintext` to every active edge's identity key.
pub async fn seal_for_edges<S: AcmeStore + ?Sized>(
    store: &S,
    kind: &str,
    plaintext: &[u8],
) -> Result<Vec<RecipientCipher>> {
    let recipients: Vec<(String, Vec<u8>)> = store
        .edge_public_keys()
        .await?
        .into_iter()
        .map(|edge| (edge.edge_id, edge.public_key))
        .collect();
    if recipients.is_empty() {
        return Err(StoreError::Backend(
            "no enrolled edges to seal the secret to".into(),
        ));
    }
    Ok(
        hpke::encrypt_for_recipients(plaintext, INFO, &aad(kind), &recipients)
            .map_err(|e| StoreError::Backend(e.to_string()))?
            .into_iter()
            .map(|(edge_id, ciphertext)| RecipientCipher {
                edge_id,
                ciphertext,
            })
            .collect(),
    )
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

/// Re-seal an existing secret for the current edge set.
pub async fn reseal_for_edges<S: AcmeStore + ?Sized>(
    store: &S,
    identity: &Identity,
    kind: &str,
    ciphers: &[RecipientCipher],
) -> Result<Vec<RecipientCipher>> {
    let mut plaintext = open_for_self(identity, kind, ciphers).ok_or_else(|| {
        StoreError::Backend("this edge holds no decryptable copy to re-seal".into())
    })?;
    let sealed = seal_for_edges(store, kind, &plaintext).await;
    plaintext.zeroize();
    sealed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acme::store::InMemoryStore;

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

        let sealed = seal_for_edges(&store, KIND_ACCOUNT, b"account-key")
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
        let sealed = seal_for_edges(&store, KIND_ACCOUNT, b"secret")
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
        let original = seal_for_edges(&store, KIND_CERT, b"cert-key")
            .await
            .unwrap();

        // edge-b is rebuilt and enrolls a new identity into the same slot.
        let b_new = identity("edge-b");
        store
            .enroll_edge("edge-b", &b_new.public_key)
            .await
            .unwrap();

        let resealed = reseal_for_edges(&store, &a, KIND_CERT, &original)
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
        assert!(seal_for_edges(&store, KIND_CERT, b"secret").await.is_err());
    }
}
