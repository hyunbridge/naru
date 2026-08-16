//! HPKE (RFC 9180) encryption of secrets to edge identity keys.
//!
//! Ciphersuite: KEM `DHKEM(X25519, HKDF-SHA256)`, KDF `HKDF-SHA256`, AEAD
//! `ChaCha20Poly1305`.
//!
//! A secret is sealed independently to each active edge's public key, and the
//! resulting recipient-specific ciphertexts are what PostgreSQL stores. Only the
//! addressed edge can open its copy, with a private key that never leaves that
//! machine — so a compromised control-plane database yields no usable TLS key.

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable};
use rand::rngs::OsRng;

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
    let (sk, pk) = Kem::gen_keypair(&mut OsRng);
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
    let (encapped, mut ctx) =
        hpke::setup_sender::<Aead, Kdf, Kem, _>(&OpModeS::Base, &pk, info, &mut OsRng)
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
