//! Runtime-swappable certificate resolution.
//!
//! Certificates are selected per SNI name and can be replaced while the process
//! serves. This is the seam ACME plugs into: issuance writes here, and every
//! new handshake picks up the result without a restart or a drained listener.

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::pem::PemObject;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use x509_parser::prelude::{FromDer, X509Certificate};

#[derive(Debug, thiserror::Error)]
pub enum CertError {
    #[error("no certificates found in PEM input")]
    NoCertificates,
    #[error("no private key found in PEM input")]
    NoPrivateKey,
    #[error("certificate for {host} covers {sans:?}, and must cover only {host}")]
    CoversOtherNames { host: String, sans: Vec<String> },
    #[error("PEM parse failed: {0}")]
    Pem(#[from] rustls_pki_types::pem::Error),
    #[error("key does not match certificate: {0}")]
    Mismatch(String),
}

/// Certificates by SNI name, with no catch-all.
///
/// A name this holds nothing for gets its handshake refused, rather than an
/// answer under a certificate belonging to some other name. On a multi-tenant
/// edge a catch-all means one tenant's certificate can be presented for
/// another's name, and a request arriving with no SNI at all has nothing its
/// host header can be checked against.
///
/// The diagnosability a catch-all bought is better served by `naru_certificates`
/// and `naru_certificate_expiry_seconds` on the management listener, which name
/// the hosts this edge can actually answer for.
#[derive(Debug)]
pub struct DynamicCertResolver {
    /// Exact SNI name to certificate.
    by_host: RwLock<HashMap<String, InstalledCertificate>>,
    /// Challenge answers, shared with the serving path rather than kept here.
    /// Both kinds come from one set; see [`crate::acme::ChallengeAnswers`].
    challenges: Arc<crate::acme::ChallengeAnswers>,
}

#[derive(Debug)]
struct InstalledCertificate {
    key: Arc<CertifiedKey>,
    not_after: u64,
}

impl DynamicCertResolver {
    pub fn new(challenges: Arc<crate::acme::ChallengeAnswers>) -> Arc<DynamicCertResolver> {
        Arc::new(DynamicCertResolver {
            by_host: RwLock::new(HashMap::new()),
            challenges,
        })
    }

    /// Install a certificate for one host, replacing any current one.
    ///
    /// Per-host selection is what makes this edge multi-tenant: two customer
    /// domains need two certificates on one listener. Coordinated activation is
    /// the caller — see [`crate::acme::activate`].
    ///
    /// The certificate must cover this host and nothing else. That is the one
    /// door into the selection map, so checking it here is what makes "one host,
    /// one certificate" a property of the edge rather than a habit of the code
    /// that happens to order them. Two things downstream rest on it: the name in
    /// the handshake can be compared to the request's host as a string, because
    /// no certificate spans two names for a client to legitimately coalesce
    /// across; and one tenant's certificate can never be presented for another's
    /// name, whatever a CA hands back.
    pub fn install_for_host(
        &self,
        host: &str,
        cert_pem: &str,
        key_pem: &str,
    ) -> Result<(), CertError> {
        let host = host.to_ascii_lowercase();
        let sans: Vec<String> = crate::acme::cert::subject_alt_names_of(cert_pem)
            .map_err(|error| CertError::Mismatch(error.to_string()))?
            .into_iter()
            .map(|san| san.to_ascii_lowercase())
            .collect();
        if sans != [host.clone()] {
            return Err(CertError::CoversOtherNames { host, sans });
        }
        let key = certified_key(cert_pem, key_pem)?;
        let not_after = {
            let (_, leaf) = X509Certificate::from_der(&key.cert[0])
                .map_err(|error| CertError::Mismatch(error.to_string()))?;
            leaf.validity().not_after.timestamp().max(0) as u64
        };
        let installed = InstalledCertificate {
            key: Arc::new(key),
            not_after,
        };
        self.by_host.write().unwrap().insert(host, installed);
        Ok(())
    }

    /// Every installed host certificate's expiry, as `(host, not_after)` in
    /// epoch seconds, sorted by host.
    ///
    /// Recorded in the same installed value as the certificate, so replacement
    /// cannot update one without the other and a scrape need not parse DER while
    /// holding the resolver's read lock.
    pub fn certificate_expiries(&self) -> Vec<(String, u64)> {
        let mut expiries: Vec<(String, u64)> = self
            .by_host
            .read()
            .unwrap()
            .iter()
            .map(|(host, installed)| (host.clone(), installed.not_after))
            .collect();
        expiries.sort();
        expiries
    }

    /// Whether this edge can terminate TLS for anything at all.
    pub fn has_any(&self) -> bool {
        !self.by_host.read().unwrap().is_empty()
    }

    #[cfg(test)]
    pub fn host_count(&self) -> usize {
        self.by_host.read().unwrap().len()
    }
}

impl ResolvesServerCert for DynamicCertResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name().map(|n| n.to_ascii_lowercase());

        // A validation handshake asks for `acme-tls/1` and nothing else. Answer
        // it from the challenge set only — never fall back to the real
        // certificate, which would let the CA see a valid handshake and
        // conclude the challenge passed when it did not.
        if hello
            .alpn()
            .is_some_and(|mut offered| offered.any(|p| p == crate::acme::ca::ACME_TLS_ALPN))
        {
            return name.and_then(|name| self.challenges.tls_alpn01(&name));
        }

        let Some(name) = name else {
            tracing::debug!("tls handshake carried no sni; refusing");
            return None;
        };
        match self.by_host.read().unwrap().get(&name) {
            Some(installed) => Some(Arc::clone(&installed.key)),
            None => {
                tracing::debug!(sni = %name, "no certificate for this name; refusing the handshake");
                None
            }
        }
    }
}

pub(crate) fn certified_key(cert_pem: &str, key_pem: &str) -> Result<CertifiedKey, CertError> {
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(cert_pem.as_bytes()).collect::<Result<_, _>>()?;
    if certs.is_empty() {
        return Err(CertError::NoCertificates);
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(|error| match error {
        rustls_pki_types::pem::Error::NoItemsFound => CertError::NoPrivateKey,
        other => CertError::Pem(other),
    })?;
    let signing = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
        .map_err(|e| CertError::Mismatch(e.to_string()))?;
    Ok(CertifiedKey::new(certs, signing))
}

/// TLS for QUIC, from the same resolver that serves TCP.
///
/// TLS 1.3 only, because QUIC has no 1.2, and `h3` is the only protocol worth
/// offering: HTTP/1.1 does not exist over QUIC, and a TLS-ALPN-01 validation is
/// a TCP handshake. That the certificates come from the same resolver is the
/// point — a host activates once and is served over both transports.
#[cfg(feature = "h3")]
pub fn quic_server_config(resolver: Arc<DynamicCertResolver>) -> rustls::ServerConfig {
    let mut config =
        rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_no_client_auth()
            .with_cert_resolver(resolver);
    config.alpn_protocols = vec![b"h3".to_vec()];
    config
}

/// Build the TLS configuration. rustls' defaults already exclude TLS 1.0/1.1;
/// this states 1.2 and 1.3 explicitly so a dependency bump cannot widen it
/// silently. ALPN advertises HTTP/2 first, then HTTP/1.1.
pub fn server_config(resolver: Arc<DynamicCertResolver>) -> rustls::ServerConfig {
    let mut config = rustls::ServerConfig::builder_with_protocol_versions(&[
        &rustls::version::TLS13,
        &rustls::version::TLS12,
    ])
    .with_no_client_auth()
    .with_cert_resolver(resolver);
    // `acme-tls/1` last: it is only ever selected by a CA performing a
    // TLS-ALPN-01 validation, which offers nothing else.
    config.alpn_protocols = vec![
        b"h2".to_vec(),
        b"http/1.1".to_vec(),
        crate::acme::ca::ACME_TLS_ALPN.to_vec(),
    ];
    config
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::ServerName;
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    fn self_signed(host: &str) -> (String, String) {
        self_signed_for(vec![host.to_owned()])
    }

    fn self_signed_for(names: Vec<String>) -> (String, String) {
        let rcgen::CertifiedKey {
            cert,
            signing_key: key_pair,
        } = rcgen::generate_simple_self_signed(names).unwrap();
        (cert.pem(), key_pair.serialize_pem())
    }

    #[test]
    fn installing_for_a_host_folds_case_and_replaces() {
        let resolver = DynamicCertResolver::new(crate::acme::ChallengeAnswers::new());
        assert!(!resolver.has_any());
        let (cert, key) = self_signed("a.example");
        resolver.install_for_host("A.EXAMPLE", &cert, &key).unwrap();
        assert_eq!(resolver.host_count(), 1);
        assert!(resolver.has_any());
        // Installing again for the same host replaces rather than duplicates.
        resolver.install_for_host("a.example", &cert, &key).unwrap();
        assert_eq!(resolver.host_count(), 1);
    }

    /// One host, one certificate — enforced at the only door into the selection
    /// map, so the rest of the edge may rely on it rather than assume it.
    #[test]
    fn a_certificate_covering_more_than_its_host_is_refused() {
        let resolver = DynamicCertResolver::new(crate::acme::ChallengeAnswers::new());
        let (cert, key) = self_signed_for(vec!["a.example".into(), "b.example".into()]);
        assert!(matches!(
            resolver.install_for_host("a.example", &cert, &key),
            Err(CertError::CoversOtherNames { .. })
        ));

        // A wildcard is another name, not this one. Selection is exact, so it
        // would answer for nothing anyway.
        let (cert, key) = self_signed_for(vec!["*.example".into()]);
        assert!(matches!(
            resolver.install_for_host("a.example", &cert, &key),
            Err(CertError::CoversOtherNames { .. })
        ));

        // And a certificate for some other name entirely.
        let (cert, key) = self_signed("b.example");
        assert!(matches!(
            resolver.install_for_host("a.example", &cert, &key),
            Err(CertError::CoversOtherNames { .. })
        ));
        assert!(!resolver.has_any());
    }

    /// The point of dropping the catch-all: a name this edge holds nothing for
    /// gets no certificate at all, and rustls turns that into a refused
    /// handshake rather than an answer under some other tenant's certificate.
    #[tokio::test]
    async fn a_handshake_for_an_unknown_name_is_refused() {
        let (cert_pem, key_pem) = self_signed("known.test");
        let resolver = DynamicCertResolver::new(crate::acme::ChallengeAnswers::new());
        resolver
            .install_for_host("known.test", &cert_pem, &key_pem)
            .unwrap();
        let server = Arc::new(server_config(resolver));

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(
                CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                    .next()
                    .unwrap()
                    .unwrap(),
            )
            .unwrap();
        let client = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();

        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let (accepted, _) = tokio::join!(
            TlsAcceptor::from(server).accept(server_io),
            TlsConnector::from(Arc::new(client)).connect(
                ServerName::try_from("unknown.test").unwrap().to_owned(),
                client_io,
            )
        );
        assert!(
            accepted.is_err(),
            "an unknown name must not be answered under another name's certificate"
        );
    }

    #[test]
    fn rejects_malformed_pem() {
        let resolver = DynamicCertResolver::new(crate::acme::ChallengeAnswers::new());
        let (cert, key) = self_signed("a.example");
        assert!(
            resolver
                .install_for_host("a.example", "not a cert", &key)
                .is_err()
        );
        assert!(
            resolver
                .install_for_host("a.example", &cert, "not a key")
                .is_err()
        );
    }

    async fn handshake(version: &'static rustls::SupportedProtocolVersion) {
        let (cert_pem, key_pem) = self_signed("example.test");
        let resolver = DynamicCertResolver::new(crate::acme::ChallengeAnswers::new());
        resolver
            .install_for_host("example.test", &cert_pem, &key_pem)
            .unwrap();
        let server = Arc::new(server_config(resolver));

        let mut roots = rustls::RootCertStore::empty();
        let der = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .next()
            .unwrap()
            .unwrap();
        roots.add(der).unwrap();
        let mut client = rustls::ClientConfig::builder_with_protocol_versions(&[version])
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"http/1.1".to_vec()];

        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let (accepted, connected) = tokio::join!(
            TlsAcceptor::from(server).accept(server_io),
            TlsConnector::from(Arc::new(client)).connect(
                ServerName::try_from("example.test").unwrap().to_owned(),
                client_io,
            )
        );
        assert_eq!(
            accepted.unwrap().get_ref().1.protocol_version(),
            Some(version.version)
        );
        assert_eq!(
            connected.unwrap().get_ref().1.protocol_version(),
            Some(version.version)
        );
    }

    #[tokio::test]
    async fn tls_12_and_13_both_complete() {
        handshake(&rustls::version::TLS12).await;
        handshake(&rustls::version::TLS13).await;
    }
}
