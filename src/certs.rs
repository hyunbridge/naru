//! Runtime-swappable certificate resolution.
//!
//! Certificates are selected per SNI name and can be replaced while the process
//! serves. This is the seam ACME plugs into: issuance writes here, and every
//! new handshake picks up the result without a restart or a drained listener.

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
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
    Pem(#[from] std::io::Error),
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
#[derive(Debug, Default)]
pub struct DynamicCertResolver {
    /// Exact SNI name to certificate.
    by_host: RwLock<HashMap<String, Arc<CertifiedKey>>>,
    /// TLS-ALPN-01 answers, by host.
    ///
    /// A TLS handshake cannot wait on the control plane, so these are kept
    /// locally and refreshed by the issuance loop. They are served only to a
    /// client negotiating `acme-tls/1`, which no real client does.
    challenges: RwLock<HashMap<String, Arc<CertifiedKey>>>,
}

impl DynamicCertResolver {
    pub fn new() -> Arc<DynamicCertResolver> {
        Arc::new(DynamicCertResolver::default())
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
        self.by_host.write().unwrap().insert(host, Arc::new(key));
        Ok(())
    }

    /// Install the answer to a TLS-ALPN-01 challenge for one host.
    pub fn install_challenge(&self, host: &str, digest_b64: &str) -> Result<(), CertError> {
        let (cert_pem, key_pem) = crate::acme::ca::tls_alpn_certificate(host, digest_b64)
            .map_err(|e| CertError::Mismatch(e.to_string()))?;
        let key = certified_key(&cert_pem, &key_pem)?;
        self.challenges
            .write()
            .unwrap()
            .insert(host.to_ascii_lowercase(), Arc::new(key));
        Ok(())
    }

    /// Replace the whole challenge set, dropping answers that are no longer
    /// active so a stale one cannot be served.
    pub fn retain_challenges(&self, hosts: &[String]) {
        let keep: std::collections::HashSet<String> =
            hosts.iter().map(|h| h.to_ascii_lowercase()).collect();
        self.challenges
            .write()
            .unwrap()
            .retain(|host, _| keep.contains(host));
    }

    #[cfg(test)]
    pub fn challenge_count(&self) -> usize {
        self.challenges.read().unwrap().len()
    }

    /// Every installed host certificate's expiry, as `(host, not_after)` in
    /// epoch seconds, sorted by host.
    ///
    /// Read back out of the certificate rather than recorded alongside it. The
    /// certificate actually being served is what an operator needs the truth
    /// about, and a parallel record is one more thing that can drift from it.
    /// There are a handful of these and this runs on a metrics scrape.
    pub fn certificate_expiries(&self) -> Vec<(String, u64)> {
        let mut expiries: Vec<(String, u64)> = self
            .by_host
            .read()
            .unwrap()
            .iter()
            .filter_map(|(host, key)| {
                let (_, leaf) = X509Certificate::from_der(key.cert.first()?).ok()?;
                Some((
                    host.clone(),
                    leaf.validity().not_after.timestamp().max(0) as u64,
                ))
            })
            .collect();
        expiries.sort();
        expiries
    }

    #[cfg(test)]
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
            return name
                .and_then(|name| self.challenges.read().unwrap().get(&name).map(Arc::clone));
        }

        let Some(name) = name else {
            tracing::debug!("tls handshake carried no sni; refusing");
            return None;
        };
        match self.by_host.read().unwrap().get(&name) {
            Some(key) => Some(Arc::clone(key)),
            None => {
                tracing::debug!(sni = %name, "no certificate for this name; refusing the handshake");
                None
            }
        }
    }
}

fn certified_key(cert_pem: &str, key_pem: &str) -> Result<CertifiedKey, CertError> {
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut cert_pem.as_bytes()).collect::<Result<_, _>>()?;
    if certs.is_empty() {
        return Err(CertError::NoCertificates);
    }
    let key: PrivateKeyDer<'static> =
        rustls_pemfile::private_key(&mut key_pem.as_bytes())?.ok_or(CertError::NoPrivateKey)?;
    let signing = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
        .map_err(|e| CertError::Mismatch(e.to_string()))?;
    Ok(CertifiedKey::new(certs, signing))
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
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(names).unwrap();
        (cert.pem(), key_pair.serialize_pem())
    }

    #[test]
    fn installing_for_a_host_folds_case_and_replaces() {
        let resolver = DynamicCertResolver::new();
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
        let resolver = DynamicCertResolver::new();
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
        let resolver = DynamicCertResolver::new();
        resolver
            .install_for_host("known.test", &cert_pem, &key_pem)
            .unwrap();
        let server = Arc::new(server_config(resolver));

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(
                rustls_pemfile::certs(&mut cert_pem.as_bytes())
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
    fn a_challenge_answer_is_installed_and_pruned() {
        let resolver = DynamicCertResolver::new();
        let digest =
            base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, [3u8; 32]);
        resolver.install_challenge("A.EXAMPLE", &digest).unwrap();
        resolver.install_challenge("b.example", &digest).unwrap();
        assert_eq!(resolver.challenge_count(), 2);

        // An answer no longer active must stop being served.
        resolver.retain_challenges(&["a.example".to_string()]);
        assert_eq!(resolver.challenge_count(), 1);
        resolver.retain_challenges(&[]);
        assert_eq!(resolver.challenge_count(), 0);
    }

    #[test]
    fn rejects_malformed_pem() {
        let resolver = DynamicCertResolver::new();
        let (cert, key) = self_signed("a.example");
        assert!(resolver
            .install_for_host("a.example", "not a cert", &key)
            .is_err());
        assert!(resolver
            .install_for_host("a.example", &cert, "not a key")
            .is_err());
    }

    async fn handshake(version: &'static rustls::SupportedProtocolVersion) {
        let (cert_pem, key_pem) = self_signed("example.test");
        let resolver = DynamicCertResolver::new();
        resolver
            .install_for_host("example.test", &cert_pem, &key_pem)
            .unwrap();
        let server = Arc::new(server_config(resolver));

        let mut roots = rustls::RootCertStore::empty();
        let der = rustls_pemfile::certs(&mut cert_pem.as_bytes())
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
