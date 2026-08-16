//! Certificate signing requests and chain validation.
//!
//! Validation runs before a certificate is trusted anywhere: before the issuer
//! records success, and again on every edge before activation. A CA response is
//! remote input, and installing an unvalidated chain would take a host offline
//! more thoroughly than not issuing at all.

use anyhow::{anyhow, Context, Result};
use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

/// Tolerance applied to a certificate's start of validity.
///
/// A freshly issued certificate has notBefore set to the moment the CA signed
/// it, so any clock difference between the CA and this edge makes it look "not
/// yet valid" and the issuance is thrown away. Skew is only forgiven at the
/// start: treating an expired certificate as usable would be a real failure,
/// while treating a seconds-old one as usable is what every TLS stack does.
const NOT_BEFORE_SKEW_SECS: u64 = 300;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertInfo {
    /// Unix seconds after which the certificate is invalid.
    pub not_after: u64,
    pub sans: Vec<String>,
}

/// Generate a fresh ECDSA P-256 key and a CSR for `domains`, returning
/// `(private_key_pem, csr_der)`. The key is the secret that must be sealed
/// before it is persisted anywhere.
pub fn generate_csr(domains: &[String]) -> Result<(String, Vec<u8>)> {
    if domains.is_empty() {
        return Err(anyhow!("no domains for CSR"));
    }
    let key = KeyPair::generate().context("generate certificate key")?;
    let csr = csr_params(domains)?
        .serialize_request(&key)
        .context("serialize CSR")?;
    Ok((key.serialize_pem(), csr.der().to_vec()))
}

/// Rebuild the CSR from an already-persisted key when a resumed order needs to
/// finalize with the key it was started with.
pub fn generate_csr_with_key(domains: &[String], key_pem: &str) -> Result<Vec<u8>> {
    if domains.is_empty() {
        return Err(anyhow!("no domains for CSR"));
    }
    let key = KeyPair::from_pem(key_pem).context("parse certificate key")?;
    Ok(csr_params(domains)?
        .serialize_request(&key)
        .context("serialize CSR")?
        .der()
        .to_vec())
}

/// CSR parameters carrying the requested names and no subject.
///
/// The subject is emptied deliberately. rcgen defaults the distinguished name
/// to `CN=rcgen self signed cert`, and a CA reads the common name as one more
/// identifier being requested: Let's Encrypt refuses the finalize outright with
/// `Cannot issue for "rcgen self signed cert"`. Pebble ignores it, which is why
/// this survived a full end-to-end run against a test CA.
///
/// A SAN-only request is also the right shape on its own terms. The common name
/// has been deprecated for host identity for years, it cannot hold more than 64
/// characters, and every name naru asks for is already in the SANs.
fn csr_params(domains: &[String]) -> Result<CertificateParams> {
    let mut params = CertificateParams::new(domains.to_vec()).context("certificate params")?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    Ok(params)
}

/// Validate a PEM chain: every link signs the next, the leaf covers
/// `expected_host`, and it is inside its validity window.
pub fn validate_certificate(cert_pem: &str, expected_host: &str, now: u64) -> Result<CertInfo> {
    validate_chain_links(cert_pem)?;
    let leaf = leaf_pem(cert_pem)?;
    let (_, pem) =
        x509_parser::pem::parse_x509_pem(leaf.as_bytes()).map_err(|e| anyhow!("parse pem: {e}"))?;
    let cert = X509Certificate::from_der(&pem.contents)
        .map_err(|e| anyhow!("parse x509: {e}"))?
        .1;

    let not_before = cert.validity().not_before.timestamp().max(0) as u64;
    let not_after = cert.validity().not_after.timestamp().max(0) as u64;
    if now.saturating_add(NOT_BEFORE_SKEW_SECS) < not_before {
        return Err(anyhow!(
            "certificate is not valid until {not_before}, beyond tolerated clock skew"
        ));
    }
    if now >= not_after {
        return Err(anyhow!("certificate expired"));
    }

    let sans = subject_alt_names(&cert)?;
    if !sans.iter().any(|san| host_matches(san, expected_host)) {
        return Err(anyhow!(
            "certificate does not cover {expected_host}: {sans:?}"
        ));
    }
    Ok(CertInfo { not_after, sans })
}

fn validate_chain_links(cert_pem: &str) -> Result<()> {
    let chain = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("parse certificate chain")?;
    if chain.is_empty() {
        return Err(anyhow!("empty certificate chain"));
    }
    for pair in chain.windows(2) {
        let (_, child) = X509Certificate::from_der(pair[0].as_ref())
            .map_err(|e| anyhow!("parse child certificate: {e}"))?;
        let (_, issuer) = X509Certificate::from_der(pair[1].as_ref())
            .map_err(|e| anyhow!("parse issuer certificate: {e}"))?;
        if child.issuer() != issuer.subject() {
            return Err(anyhow!("certificate chain issuer/subject mismatch"));
        }
        child
            .verify_signature(Some(issuer.public_key()))
            .map_err(|e| anyhow!("certificate chain signature mismatch: {e}"))?;
    }
    Ok(())
}

fn leaf_pem(cert_pem: &str) -> Result<String> {
    let start = cert_pem
        .find("-----BEGIN CERTIFICATE-----")
        .ok_or_else(|| anyhow!("no certificate in chain"))?;
    let end = cert_pem[start..]
        .find("-----END CERTIFICATE-----")
        .ok_or_else(|| anyhow!("unterminated certificate"))?
        + start
        + "-----END CERTIFICATE-----".len();
    Ok(cert_pem[start..end].to_string())
}

/// The DNS names a certificate covers, from the leaf's subject alternative
/// names. What a certificate speaks for is the certificate's own statement, so
/// it is read from there rather than configured alongside it.
pub fn subject_alt_names_of(cert_pem: &str) -> Result<Vec<String>> {
    let leaf = leaf_pem(cert_pem)?;
    let (_, pem) =
        x509_parser::pem::parse_x509_pem(leaf.as_bytes()).map_err(|e| anyhow!("parse pem: {e}"))?;
    let (_, cert) =
        X509Certificate::from_der(&pem.contents).map_err(|e| anyhow!("parse x509: {e}"))?;
    subject_alt_names(&cert)
}

fn subject_alt_names(cert: &X509Certificate) -> Result<Vec<String>> {
    let mut out = Vec::new();
    if let Some(san) = cert
        .subject_alternative_name()
        .map_err(|e| anyhow!("san: {e}"))?
    {
        for name in &san.value.general_names {
            if let GeneralName::DNSName(dns) = name {
                out.push((*dns).to_string());
            }
        }
    }
    Ok(out)
}

/// Match a SAN against a host. A wildcard covers exactly one leading label.
fn host_matches(san: &str, host: &str) -> bool {
    let san = san.to_ascii_lowercase();
    let host = host.to_ascii_lowercase();
    if san == host {
        return true;
    }
    if let Some(suffix) = san.strip_prefix("*.") {
        if let Some((first, rest)) = host.split_once('.') {
            return !first.is_empty() && rest == suffix;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn self_signed(names: Vec<String>) -> String {
        let key = KeyPair::generate().unwrap();
        CertificateParams::new(names)
            .unwrap()
            .self_signed(&key)
            .unwrap()
            .pem()
    }

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    #[test]
    fn a_csr_carries_a_key_and_der() {
        let (key_pem, csr_der) = generate_csr(&["example.com".into()]).unwrap();
        assert!(key_pem.contains("PRIVATE KEY"));
        assert_eq!(csr_der[0], 0x30, "a CSR is a DER SEQUENCE");
        assert!(generate_csr(&[]).is_err());
    }

    /// A CA reads the common name as another identifier being requested, and
    /// rcgen's default one is not a domain. Let's Encrypt refuses the finalize
    /// over it; Pebble does not, so only the subject itself pins this down.
    #[test]
    fn a_csr_requests_names_only_through_sans_and_carries_no_subject() {
        use x509_parser::certification_request::X509CertificationRequest;

        for csr_der in [
            generate_csr(&["example.com".into()]).unwrap().1,
            generate_csr_with_key(
                &["example.com".into()],
                &KeyPair::generate().unwrap().serialize_pem(),
            )
            .unwrap(),
        ] {
            let (_, csr) = X509CertificationRequest::from_der(&csr_der).unwrap();
            assert_eq!(
                csr.certification_request_info.subject.iter().count(),
                0,
                "the subject must be empty, not rcgen's default common name"
            );
            let names = format!(
                "{:?}",
                csr.requested_extensions()
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
            );
            assert!(names.contains("example.com"), "the SAN carries the name");
        }
    }

    #[test]
    fn accepts_a_chain_covering_the_host() {
        let pem = self_signed(vec!["example.com".into()]);
        let info = validate_certificate(&pem, "example.com", now()).unwrap();
        assert!(info.sans.contains(&"example.com".to_string()));
        assert!(info.not_after > now());
    }

    #[test]
    fn rejects_a_chain_for_a_different_host() {
        let pem = self_signed(vec!["other.com".into()]);
        assert!(validate_certificate(&pem, "example.com", now()).is_err());
    }

    #[test]
    fn rejects_an_expired_certificate_with_no_tolerance() {
        let pem = self_signed(vec!["example.com".into()]);
        let info = validate_certificate(&pem, "example.com", now()).unwrap();
        assert!(validate_certificate(&pem, "example.com", info.not_after).is_err());
        assert!(validate_certificate(&pem, "example.com", info.not_after + 1).is_err());
    }

    /// A certificate signed a moment ago on a CA whose clock is slightly ahead
    /// must still be usable; otherwise every issuance is a coin flip.
    #[test]
    fn tolerates_clock_skew_at_the_start_of_validity() {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["example.com".to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2030, 1, 1);
        params.not_after = rcgen::date_time_ymd(2031, 1, 1);
        let pem = params.self_signed(&key).unwrap().pem();

        let starts_at = 1_893_456_000; // 2030-01-01T00:00:00Z
        assert!(validate_certificate(&pem, "example.com", starts_at - 60).is_ok());
        assert!(
            validate_certificate(&pem, "example.com", starts_at - 86_400).is_err(),
            "a day early is not skew, it is the wrong certificate"
        );
    }

    #[test]
    fn a_wildcard_covers_exactly_one_label() {
        assert!(host_matches("*.example.com", "www.example.com"));
        assert!(!host_matches("*.example.com", "example.com"));
        assert!(!host_matches("*.example.com", "a.b.example.com"));
        assert!(host_matches("example.com", "example.com"));

        let pem = self_signed(vec!["*.example.com".into()]);
        assert!(validate_certificate(&pem, "www.example.com", now()).is_ok());
        assert!(validate_certificate(&pem, "example.com", now()).is_err());
    }
}
