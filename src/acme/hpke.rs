//! HPKE (RFC 9180) encryption of secrets to edge identity keys.
//!
//! Ciphersuite: KEM `DHKEM(X25519, HKDF-SHA256)`, KDF `HKDF-SHA256`, AEAD
//! `ChaCha20Poly1305`.
//!
//! A secret is sealed independently to each active edge's public key, and the
//! resulting recipient-specific ciphertexts are what PostgreSQL stores. Only the
//! addressed edge can open its copy, with a private key that never leaves that
//! machine — so a compromised Supabase database yields no usable TLS key.

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable};

type Kem = X25519HkdfSha256;
type Kdf = HkdfSha256;
type Aead = ChaCha20Poly1305;

/// Length of an X25519 public, private, or encapsulated key in bytes.
pub const KEY_LEN: usize = 32;

#[derive(Debug, thiserror::Error)]
pub enum HpkeError {
    #[error("hpke: {0}")]
    Hpke(String),
    #[error("bad key length {0}")]
    BadLength(usize),
}

/// Generate a fresh X25519 keypair as `(private, public)`.
pub fn gen_keypair() -> (Vec<u8>, Vec<u8>) {
    let (sk, pk) = Kem::gen_keypair();
    (sk.to_bytes().to_vec(), pk.to_bytes().to_vec())
}

/// Seal `plaintext` to a recipient public key as `encapped_key || ciphertext`.
pub fn seal(
    recipient_pk: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, HpkeError> {
    let pk = <Kem as KemTrait>::PublicKey::from_bytes(recipient_pk)
        .map_err(|e| HpkeError::Hpke(format!("{e:?}")))?;
    let (encapped, mut ctx) = hpke::setup_sender::<Aead, Kdf, Kem>(&OpModeS::Base, &pk, info)
        .map_err(|e| HpkeError::Hpke(format!("{e:?}")))?;
    let ciphertext = ctx
        .seal(plaintext, aad)
        .map_err(|e| HpkeError::Hpke(format!("{e:?}")))?;
    let mut out = encapped.to_bytes().to_vec();
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Open a message produced by [`seal`] with the recipient private key.
pub fn open(
    recipient_sk: &[u8],
    info: &[u8],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, HpkeError> {
    if sealed.len() < KEY_LEN {
        return Err(HpkeError::BadLength(sealed.len()));
    }
    let (encapped_bytes, ciphertext) = sealed.split_at(KEY_LEN);
    let sk = <Kem as KemTrait>::PrivateKey::from_bytes(recipient_sk)
        .map_err(|e| HpkeError::Hpke(format!("{e:?}")))?;
    let encapped = <Kem as KemTrait>::EncappedKey::from_bytes(encapped_bytes)
        .map_err(|e| HpkeError::Hpke(format!("{e:?}")))?;
    let mut ctx = hpke::setup_receiver::<Aead, Kdf, Kem>(&OpModeR::Base, &sk, &encapped, info)
        .map_err(|e| HpkeError::Hpke(format!("{e:?}")))?;
    ctx.open(ciphertext, aad)
        .map_err(|e| HpkeError::Hpke(format!("{e:?}")))
}

/// Encrypt one secret to many recipients, returning `(edge_id, ciphertext)`.
pub fn encrypt_for_recipients(
    secret: &[u8],
    info: &[u8],
    aad: &[u8],
    recipients: &[(String, Vec<u8>)],
) -> Result<Vec<(String, Vec<u8>)>, HpkeError> {
    recipients
        .iter()
        .map(|(id, pk)| Ok((id.clone(), seal(pk, info, aad, secret)?)))
        .collect()
}

/// Try to open a secret from the ciphertexts addressed to this edge.
pub fn decrypt_any(sk: &[u8], info: &[u8], aad: &[u8], ciphertexts: &[Vec<u8>]) -> Option<Vec<u8>> {
    ciphertexts
        .iter()
        .find_map(|ct| open(sk, info, aad, ct).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A blob sealed by the `hpke` version naru shipped before 0.14, opened
    /// here by the current one.
    ///
    /// Sealed secrets live in Supabase indefinitely — a certificate
    /// key is re-sealed, not re-encrypted, and the ACME account key outlives
    /// every certificate. So a crate upgrade that changed the ciphersuite
    /// constants or this module's `encapped || ciphertext` framing would not
    /// fail a build or a round-trip test; it would fail at runtime, on every
    /// edge at once, with every existing secret unreadable and no way back.
    ///
    /// The vector below was produced by hpke 0.12 with the same suite and
    /// framing, and is checked in so that any future bump has to open it. Both
    /// versions implement RFC 9180 and neither is free to move the bytes, but
    /// "neither is free to" is a claim about the specification, and this is the
    /// measurement.
    #[test]
    fn a_secret_sealed_by_the_previous_hpke_release_still_opens() {
        const SK: &str = "260b525b652504a3a9603ebd12b307dba10eb09c7577125710a8c828f90452e6";
        const SEALED: &str = "44f8c4d1a91d71ab303a79e2974897321001620bf0cd0ee72b0118cbd395fe31\
                              45c4ae328ae9b7d69efdbb0a635e48484adc65ceba433e17c8cb72e7a8ca926f\
                              4017ed1ee0547ef678b2a8d33589f9bc97f8107d4877b30fdd2cf343ab29f218\
                              70168d38aac7";
        const PLAINTEXT: &[u8] = b"a certificate private key, in the shape naru seals one";

        let opened = open(
            &hex::decode(SK).unwrap(),
            b"naru/acme/secret",
            b"edge-1",
            &hex::decode(SEALED.replace(char::is_whitespace, "")).unwrap(),
        )
        .expect("a secret sealed by the previous release must still open");
        assert_eq!(opened, PLAINTEXT);
    }

    /// The AAD is not decoration: a copy sealed for one edge must not open
    /// under another edge's label even with the right private key, or the
    /// per-recipient binding is cosmetic.
    #[test]
    fn the_recipient_label_is_bound_into_the_ciphertext() {
        const SK: &str = "260b525b652504a3a9603ebd12b307dba10eb09c7577125710a8c828f90452e6";
        const SEALED: &str = "44f8c4d1a91d71ab303a79e2974897321001620bf0cd0ee72b0118cbd395fe31\
                              45c4ae328ae9b7d69efdbb0a635e48484adc65ceba433e17c8cb72e7a8ca926f\
                              4017ed1ee0547ef678b2a8d33589f9bc97f8107d4877b30fdd2cf343ab29f218\
                              70168d38aac7";
        let sk = hex::decode(SK).unwrap();
        let sealed = hex::decode(SEALED.replace(char::is_whitespace, "")).unwrap();

        assert!(open(&sk, b"naru/acme/secret", b"edge-2", &sealed).is_err());
        assert!(open(&sk, b"naru/acme/other", b"edge-1", &sealed).is_err());
    }

    #[test]
    fn round_trip() {
        let (sk, pk) = gen_keypair();
        assert_eq!(pk.len(), KEY_LEN);
        let sealed = seal(&pk, b"info", b"aad", b"certificate-key").unwrap();
        assert!(sealed.len() > KEY_LEN);
        assert_eq!(
            open(&sk, b"info", b"aad", &sealed).unwrap(),
            b"certificate-key"
        );
    }

    #[test]
    fn a_different_key_cannot_open_it() {
        let (_sk1, pk1) = gen_keypair();
        let (sk2, _pk2) = gen_keypair();
        let sealed = seal(&pk1, b"i", b"a", b"secret").unwrap();
        assert!(open(&sk2, b"i", b"a", &sealed).is_err());
    }

    #[test]
    fn the_aad_is_bound_to_the_ciphertext() {
        let (sk, pk) = gen_keypair();
        let sealed = seal(&pk, b"i", b"aad-1", b"secret").unwrap();
        assert!(open(&sk, b"i", b"aad-2", &sealed).is_err());
    }

    #[test]
    fn encrypt_for_many_then_open_one() {
        let (sk_a, pk_a) = gen_keypair();
        let (_sk_b, pk_b) = gen_keypair();
        let recipients = vec![("a".to_string(), pk_a), ("b".to_string(), pk_b)];
        let sealed = encrypt_for_recipients(b"acct-key", b"info", b"aad", &recipients).unwrap();
        assert_eq!(sealed.len(), 2);
        let mine: Vec<Vec<u8>> = sealed
            .iter()
            .filter(|(id, _)| id == "a")
            .map(|(_, ct)| ct.clone())
            .collect();
        assert_eq!(
            decrypt_any(&sk_a, b"info", b"aad", &mine).unwrap(),
            b"acct-key"
        );
    }
}
