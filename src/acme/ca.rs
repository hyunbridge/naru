//! The certificate authority, behind a seam naru's coordination can drive.
//!
//! RFC 8555 itself is `instant-acme`'s job. What stays here is the shape naru
//! needs: an issuance that hands its challenges to Supabase before
//! validation, and that finalizes with a CSR whose key naru generated and
//! sealed first.

use anyhow::{Context, Result, anyhow};
use async_trait::async_trait;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures_util::StreamExt;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, NewAccount,
    NewOrder, Order, OrderStatus, RetryPolicy,
};
use rustls::pki_types::pem::PemObject;
use serde::{Deserialize, Serialize};
use tracing::info;
use x509_parser::prelude::{FromDer, X509Certificate};

const MAX_ACME_BODY_BYTES: usize = 1024 * 1024;

/// The challenge types naru can answer.
///
/// DNS-01 is absent because it needs credentials for the customer's zone, which
/// an edge has no business holding. Both of the others are answered by this
/// process on a port it already listens on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeKind {
    /// Answered on port 80, under `/.well-known/acme-challenge/`.
    Http01,
    /// Answered during the TLS handshake, on the `acme-tls/1` protocol.
    TlsAlpn01,
}

impl ChallengeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ChallengeKind::Http01 => "http-01",
            ChallengeKind::TlsAlpn01 => "tls-alpn-01",
        }
    }

    fn to_acme(self) -> ChallengeType {
        match self {
            ChallengeKind::Http01 => ChallengeType::Http01,
            ChallengeKind::TlsAlpn01 => ChallengeType::TlsAlpn01,
        }
    }
}

/// What an edge must be able to answer for one challenge.
#[derive(Debug, Clone)]
pub struct Challenge {
    pub kind: ChallengeKind,
    /// Identifies the challenge. For HTTP-01 this is the last path segment; for
    /// TLS-ALPN-01 there is no path, so it is only a key.
    pub token: String,
    /// For HTTP-01, the key authorization served verbatim. For TLS-ALPN-01, the
    /// base64url SHA-256 digest that goes in the certificate's acmeIdentifier.
    pub response: String,
}

/// What an in-flight issuance hands back so it can survive being interrupted.
///
/// Challenge answers go here because the CA reaches whichever edge the balancer
/// picks, rarely the one that ordered. The order URL goes here for a different
/// reason: it is the only way to resume rather than restart, and it has to be
/// recorded the moment the order exists — not when issuance finishes, which is
/// exactly when there is nothing left to resume.
#[async_trait]
pub trait ChallengePublisher: Send + Sync {
    /// The order this issuance will drive, as soon as the CA has named it.
    async fn order_created(&self, order_url: &str) -> Result<()>;
    async fn publish(&self, host: &str, challenge: &Challenge) -> Result<()>;
    /// Called once the CA has accepted, so the answer stops being served.
    async fn retire(&self, host: &str, challenge: &Challenge) -> Result<()>;
}

#[async_trait]
pub trait CertificateAuthority: Send + Sync {
    /// Run one issuance for `host`.
    ///
    /// `resume` is a previously persisted order URL; passing it picks that order
    /// up rather than spending a new one. `csr_der` is finalized as-is, so the
    /// private key never leaves the caller. Returns the certificate chain as
    /// PEM; the order's own URL reaches the caller through the publisher, which
    /// hears about it early enough to be worth resuming from.
    async fn obtain(
        &self,
        host: &str,
        resume: Option<&str>,
        csr_der: &[u8],
        publisher: &dyn ChallengePublisher,
    ) -> Result<String>;
}

/// How the account is reached: a directory URL, and optionally extra trust for
/// a CA that is not publicly trusted.
pub struct Directory {
    pub url: String,
    pub ca_bundle_path: Option<std::path::PathBuf>,
    /// The issuance profile to ask this CA for, if any. Free-form because the
    /// names are the CA's, not ACME's: Let's Encrypt offers `classic`,
    /// `tlsserver` and `shortlived`; Google Trust Services offers `minimal` and
    /// `standard`. They do not mean the same things either — Let's Encrypt's
    /// profiles change the validity period, Google's change what the leaf
    /// carries. `None` takes whatever the CA issues by default.
    ///
    /// An unknown name is an error from the CA rather than a silent fallback,
    /// which is the behaviour worth having: asking for 45-day certificates and
    /// quietly getting 90-day ones is how a renewal window ends up wrong.
    pub profile: Option<String>,
    /// Select among the chains the CA offers under RFC 8555 section 7.4.2.
    pub preferred_chain_root_common_name: Option<String>,
}

impl Directory {
    fn builder(&self) -> Result<instant_acme::AccountBuilder> {
        Ok(match &self.ca_bundle_path {
            Some(path) => Account::builder_with_root(path)
                .with_context(|| format!("load the ACME CA bundle {}", path.display()))?,
            None => Account::builder().context("build the ACME client")?,
        })
    }
}

/// Register a new account, returning it with the credentials to persist.
///
/// The credentials are the account key. They are returned rather than stored so
/// the caller can seal them to every edge before anything else uses them.
pub async fn register(
    directory: &Directory,
    contact: &[String],
    agree_tos: bool,
    eab: Option<(&str, &str)>,
) -> Result<(Box<dyn CertificateAuthority>, Vec<u8>)> {
    let contact: Vec<&str> = contact.iter().map(String::as_str).collect();
    let external = eab
        .map(|(kid, key_b64)| {
            let key = URL_SAFE_NO_PAD
                .decode(key_b64)
                .context("NARU_ACME_EAB_HMAC_KEY must be base64url without padding")?;
            Ok::<_, anyhow::Error>(instant_acme::ExternalAccountKey::new(kid.to_string(), &key))
        })
        .transpose()?;

    let (account, credentials) = directory
        .builder()?
        .create(
            &NewAccount {
                contact: &contact,
                terms_of_service_agreed: agree_tos,
                only_return_existing: false,
            },
            directory.url.clone(),
            external.as_ref(),
        )
        .await
        .map_err(|error| not_a_directory(error, &directory.url))?;

    let serialized = serde_json::to_vec(&credentials).context("serialize account credentials")?;
    let preferred_chain = PreferredChain::new(
        directory,
        &account,
        credentials.private_key().secret_pkcs8_der(),
    )?;
    Ok((
        Box::new(InstantAcme {
            account,
            profile: directory.profile.clone(),
            preferred_chain,
        }),
        serialized,
    ))
}

/// Restore an account from previously sealed credentials.
pub async fn restore(
    directory: &Directory,
    credentials: &[u8],
) -> Result<Box<dyn CertificateAuthority>> {
    let credentials: AccountCredentials =
        serde_json::from_slice(credentials).context("parse account credentials")?;
    let key = zeroize::Zeroizing::new(credentials.private_key().secret_pkcs8_der().to_vec());
    let account = directory
        .builder()?
        .from_credentials(credentials)
        .await
        .map_err(|error| not_a_directory(error, &directory.url))?;
    let preferred_chain = PreferredChain::new(directory, &account, &key)?;
    Ok(Box::new(InstantAcme {
        account,
        profile: directory.profile.clone(),
        preferred_chain,
    }))
}

/// Turn "the directory URL answered with something that is not a directory"
/// into a sentence an operator can act on.
///
/// instant-acme fetches the directory while building an account, and a 404 can
/// otherwise surface only as an unrelated deserialization failure.
fn not_a_directory(error: instant_acme::Error, url: &str) -> anyhow::Error {
    let rendered = error.to_string();
    if rendered.contains("expected struct Directory") {
        anyhow::anyhow!("{url} is not an ACME directory: {rendered}")
    } else {
        anyhow::Error::new(error).context("reach the ACME directory")
    }
}

struct InstantAcme {
    account: Account,
    profile: Option<String>,
    preferred_chain: Option<PreferredChain>,
}

impl InstantAcme {
    async fn download_certificate(
        &self,
        order: &mut Order,
        context: &'static str,
    ) -> Result<String> {
        let default = order
            .poll_certificate(&RetryPolicy::default())
            .await
            .context(context)?;
        let Some(preference) = &self.preferred_chain else {
            return Ok(default);
        };
        let url = order
            .state()
            .certificate
            .as_deref()
            .ok_or_else(|| anyhow!("valid order has no certificate URL"))?;
        Ok(preference.select(url, default).await)
    }
}

// instant-acme discards certificate response Link headers. Delete this
// POST-as-GET shim when it exposes RFC 8555 alternate chains.
struct PreferredChain {
    root_common_name: String,
    directory_url: String,
    account_id: String,
    key: EcdsaKeyPair,
    http: reqwest::Client,
}

#[derive(Deserialize)]
struct AcmeDirectory {
    #[serde(rename = "newNonce")]
    new_nonce: String,
}

#[derive(Serialize)]
struct Jose {
    protected: String,
    payload: &'static str,
    signature: String,
}

impl PreferredChain {
    fn new(directory: &Directory, account: &Account, key: &[u8]) -> Result<Option<Self>> {
        let Some(root_common_name) = directory.preferred_chain_root_common_name.clone() else {
            return Ok(None);
        };
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(10))
            .timeout(std::time::Duration::from_secs(60));
        if let Some(path) = &directory.ca_bundle_path {
            let pem = std::fs::read(path)
                .with_context(|| format!("load the ACME CA bundle {}", path.display()))?;
            for certificate in
                reqwest::Certificate::from_pem_bundle(&pem).context("parse the ACME CA bundle")?
            {
                builder = builder.add_root_certificate(certificate);
            }
        }
        Ok(Some(Self {
            root_common_name,
            directory_url: directory.url.clone(),
            account_id: account.id().to_string(),
            key: EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, key)
                .map_err(|error| anyhow!("parse the ACME account key: {error}"))?,
            http: builder
                .build()
                .context("build the preferred-chain client")?,
        }))
    }

    async fn select(&self, certificate_url: &str, fallback: String) -> String {
        match self.chains(certificate_url).await {
            Ok(chains) => {
                for (index, chain) in chains.iter().enumerate() {
                    if chain_has_root_common_name(chain, &self.root_common_name) {
                        info!(
                            root_common_name = %self.root_common_name,
                            alternate = index != 0,
                            "selected preferred ACME certificate chain"
                        );
                        return chain.clone();
                    }
                }
                tracing::warn!(
                    root_common_name = %self.root_common_name,
                    "the CA offered no matching certificate chain; using its default"
                );
                chains.into_iter().next().unwrap_or(fallback)
            }
            Err(error) => {
                tracing::warn!(
                    error = crate::chain(&error),
                    root_common_name = %self.root_common_name,
                    "could not inspect alternate certificate chains; using the CA default"
                );
                fallback
            }
        }
    }

    async fn chains(&self, certificate_url: &str) -> Result<Vec<String>> {
        let directory: AcmeDirectory = serde_json::from_slice(
            &response_body(self.http.get(&self.directory_url).send().await?).await?,
        )
        .context("parse the ACME directory for preferred-chain selection")?;
        let (headers, default) = self
            .post_as_get(certificate_url, &directory.new_nonce)
            .await?;
        let base = url::Url::parse(certificate_url).context("parse the ACME certificate URL")?;
        let mut chains = vec![default];
        for alternate in alternate_links(&headers).into_iter().take(8) {
            let url = base
                .join(&alternate)
                .context("resolve an alternate chain URL")?;
            if url.username() != ""
                || url.password().is_some()
                || (base.scheme() == "https" && url.scheme() != "https")
            {
                return Err(anyhow!("unsafe alternate chain URL {url}"));
            }
            match self.post_as_get(url.as_str(), &directory.new_nonce).await {
                Ok((_, chain)) => chains.push(chain),
                Err(error) => tracing::warn!(
                    %url,
                    error = crate::chain(&error),
                    "could not download an alternate certificate chain"
                ),
            }
        }
        Ok(chains)
    }

    async fn post_as_get(
        &self,
        url: &str,
        new_nonce_url: &str,
    ) -> Result<(reqwest::header::HeaderMap, String)> {
        let nonce_response = self.http.head(new_nonce_url).send().await?;
        if !nonce_response.status().is_success() {
            return Err(anyhow!(
                "ACME newNonce returned {}",
                nonce_response.status()
            ));
        }
        let nonce = nonce_response
            .headers()
            .get("replay-nonce")
            .and_then(|value| value.to_str().ok())
            .ok_or_else(|| anyhow!("ACME newNonce returned no Replay-Nonce"))?;
        let protected = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&serde_json::json!({
            "alg": "ES256",
            "kid": self.account_id,
            "nonce": nonce,
            "url": url,
        }))?);
        let signing_input = format!("{protected}.");
        let signature = self
            .key
            .sign(&SystemRandom::new(), signing_input.as_bytes())
            .map_err(|_| anyhow!("sign the ACME certificate request"))?;
        let body = serde_json::to_vec(&Jose {
            protected,
            payload: "",
            signature: URL_SAFE_NO_PAD.encode(signature.as_ref()),
        })?;
        let response = self
            .http
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/jose+json")
            .header(reqwest::header::ACCEPT, "application/pem-certificate-chain")
            .body(body)
            .send()
            .await?;
        let status = response.status();
        let headers = response.headers().clone();
        let body = response_body(response).await?;
        if !status.is_success() {
            return Err(anyhow!("download the ACME certificate: HTTP {status}"));
        }
        Ok((
            headers,
            String::from_utf8(body).context("ACME certificate is not UTF-8 PEM")?,
        ))
    }
}

async fn response_body(response: reqwest::Response) -> Result<Vec<u8>> {
    let mut stream = response.bytes_stream();
    let mut body = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if body.len().saturating_add(chunk.len()) > MAX_ACME_BODY_BYTES {
            return Err(anyhow!("ACME response exceeds {MAX_ACME_BODY_BYTES} bytes"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn alternate_links(headers: &reqwest::header::HeaderMap) -> Vec<String> {
    headers
        .get_all(reqwest::header::LINK)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(',').map(str::trim))
        .filter_map(|value| {
            let (target, parameters) = value.strip_prefix('<')?.split_once('>')?;
            parameters
                .split(';')
                .filter_map(|parameter| parameter.trim().split_once('='))
                .any(|(name, relations)| {
                    name.eq_ignore_ascii_case("rel")
                        && relations
                            .trim_matches('"')
                            .split_ascii_whitespace()
                            .any(|relation| relation.eq_ignore_ascii_case("alternate"))
                })
                .then(|| target.to_string())
        })
        .collect()
}

fn chain_has_root_common_name(chain: &str, expected: &str) -> bool {
    let Some(last) = rustls::pki_types::CertificateDer::pem_slice_iter(chain.as_bytes()).last()
    else {
        return false;
    };
    let Ok(last) = last else { return false };
    let Ok((_, certificate)) = X509Certificate::from_der(last.as_ref()) else {
        return false;
    };
    certificate
        .issuer()
        .iter_common_name()
        .filter_map(|name| name.as_str().ok())
        .any(|name| name == expected)
}

#[async_trait]
impl CertificateAuthority for InstantAcme {
    async fn obtain(
        &self,
        host: &str,
        resume: Option<&str>,
        csr_der: &[u8],
        publisher: &dyn ChallengePublisher,
    ) -> Result<String> {
        // ACME orders expire. Resume usable orders, but replace missing,
        // unreadable or invalid ones so a persisted URL cannot wedge a host.
        let mut resumed = None;
        if let Some(url) = resume {
            match self.account.order(url.to_string()).await {
                Ok(mut existing) => match existing.refresh().await.map(|state| state.status) {
                    // `poll_ready` does not complete for already finalized orders.
                    Ok(OrderStatus::Valid | OrderStatus::Processing) => {
                        return self
                            .download_certificate(
                                &mut existing,
                                "download the certificate of a resumed order",
                            )
                            .await;
                    }
                    Ok(OrderStatus::Pending | OrderStatus::Ready) => resumed = Some(existing),
                    Ok(OrderStatus::Invalid) => {
                        info!(%host, "the stored order is invalid; ordering a new one")
                    }
                    Err(error) => {
                        info!(%host, %error, "the stored order could not be read; ordering a new one")
                    }
                },
                Err(error) => {
                    info!(%host, %error, "the stored order is gone; ordering a new one")
                }
            }
        }

        let mut order = match resumed {
            Some(order) => order,
            None => {
                let identifiers = [Identifier::Dns(host.to_string())];
                let mut new_order = NewOrder::new(&identifiers);
                if let Some(profile) = self.profile.as_deref() {
                    new_order = new_order.profile(profile);
                }
                self.account.new_order(&new_order).await.with_context(|| {
                    match self.profile.as_deref() {
                        Some(profile) => format!("create an ACME order on profile {profile}"),
                        None => "create an ACME order".to_string(),
                    }
                })?
            }
        };
        // Persist before challenge work so an interruption can resume this order.
        publisher.order_created(order.url()).await?;

        // Publish the answer before telling the CA anything is ready: the CA
        // may reach any edge, so it has to be in Supabase first.
        //
        // RFC 8555 needs exactly one challenge completed per authorization, so
        // naru answers the first type it can. HTTP-01 comes first because port
        // 80 is always listening, while TLS-ALPN-01 needs the handshake to
        // reach us on 443 — which a network that blocks 80 usually allows, so
        // it is the fallback rather than an unsupported case.
        let mut published = Vec::new();
        let mut authorizations = order.authorizations();
        while let Some(authorization) = authorizations.next().await {
            let mut authorization = authorization.context("read an ACME authorization")?;
            match authorization.status {
                AuthorizationStatus::Valid => continue,
                AuthorizationStatus::Pending => {}
                other => return Err(anyhow!("authorization for {host} is {other:?}")),
            }

            let offered = [ChallengeKind::Http01, ChallengeKind::TlsAlpn01]
                .into_iter()
                .find(|kind| {
                    let wanted = kind.to_acme();
                    authorization
                        .challenges
                        .iter()
                        .any(|challenge| challenge.r#type == wanted)
                })
                .ok_or_else(|| anyhow!("the CA offered no challenge naru can answer for {host}"))?;

            let mut handle = authorization
                .challenge(offered.to_acme())
                .expect("the challenge was just found");
            let key_authorization = handle.key_authorization();
            let challenge = Challenge {
                kind: offered,
                token: token_of(key_authorization.as_str()),
                response: match offered {
                    ChallengeKind::Http01 => key_authorization.as_str().to_string(),
                    ChallengeKind::TlsAlpn01 => URL_SAFE_NO_PAD.encode(key_authorization.digest()),
                },
            };
            publisher.publish(host, &challenge).await?;
            handle
                .set_ready()
                .await
                .with_context(|| format!("signal readiness for {}", offered.as_str()))?;
            published.push(challenge);
        }

        let status = order
            .poll_ready(&RetryPolicy::default())
            .await
            .context("wait for the order to become ready")?;
        if status != OrderStatus::Ready {
            return Err(anyhow!("order for {host} ended as {status:?}"));
        }

        // Retire the answers now that the CA has accepted them, so nothing
        // stays serveable longer than it must.
        for challenge in &published {
            if let Err(error) = publisher.retire(host, challenge).await {
                tracing::warn!(
                    error = crate::chain(&error),
                    %host,
                    "could not retire a challenge answer"
                );
            }
        }

        order
            .finalize_csr(csr_der)
            .await
            .context("finalize the order")?;
        self.download_certificate(&mut order, "download the certificate")
            .await
    }
}

/// The challenge token, recovered from the key authorization.
///
/// RFC 8555 defines a key authorization as `token || "." || thumbprint`, so the
/// part before the first dot is the token the CA will ask for at
/// `/.well-known/acme-challenge/<token>`. `instant-acme` does not expose the
/// token on a challenge handle, and this is exact rather than a guess.
fn token_of(key_authorization: &str) -> String {
    key_authorization
        .split_once('.')
        .map(|(token, _)| token)
        .unwrap_or(key_authorization)
        .to_string()
}

/// A self-signed certificate answering a TLS-ALPN-01 challenge for `host`.
///
/// RFC 8737: the certificate carries the key authorization digest in a critical
/// `acmeIdentifier` extension, and is served only when the client negotiates
/// the `acme-tls/1` protocol.
pub fn tls_alpn_certificate(host: &str, digest_b64: &str) -> Result<(String, String)> {
    let digest = URL_SAFE_NO_PAD
        .decode(digest_b64)
        .context("challenge digest is not base64url")?;
    // RFC 8737 carries a SHA-256 digest, and rcgen asserts rather than errors on
    // any other length. These values come back from Supabase, so a
    // malformed row would panic the loop that reads them — on every edge, every
    // tick — instead of being one answer skipped with a warning.
    if digest.len() != 32 {
        return Err(anyhow!(
            "challenge digest is {} bytes, not a 32-byte SHA-256",
            digest.len()
        ));
    }
    let key = rcgen::KeyPair::generate().context("generate a challenge key")?;
    let mut params =
        rcgen::CertificateParams::new(vec![host.to_string()]).context("challenge certificate")?;
    params.custom_extensions = vec![rcgen::CustomExtension::new_acme_identifier(&digest)];
    let certificate = params
        .self_signed(&key)
        .context("sign the challenge certificate")?;
    Ok((certificate.pem(), key.serialize_pem()))
}

/// The ALPN protocol a TLS-ALPN-01 validation negotiates.
pub const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alternate_chain_metadata_is_recognized() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.append(
            reqwest::header::LINK,
            r#"<../1>; rel="alternate", <https://ca.test/index>; rel="index""#
                .parse()
                .unwrap(),
        );
        headers.append(
            reqwest::header::LINK,
            r#"<../2>; rel="up alternate""#.parse().unwrap(),
        );
        assert_eq!(alternate_links(&headers), ["../1", "../2"]);

        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["example.com".into()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "GlobalSign");
        let chain = params.self_signed(&key).unwrap().pem();
        assert!(chain_has_root_common_name(&chain, "GlobalSign"));
        assert!(!chain_has_root_common_name(&chain, "GTS Root R1"));
    }

    #[test]
    fn challenge_kinds_use_their_rfc_names() {
        assert_eq!(ChallengeKind::Http01.as_str(), "http-01");
        assert_eq!(ChallengeKind::TlsAlpn01.as_str(), "tls-alpn-01");
    }

    #[test]
    fn the_token_is_the_part_of_the_key_authorization_before_the_thumbprint() {
        assert_eq!(token_of("abc123.thumbprint-value"), "abc123");
        // A thumbprint is base64url, so a dot only ever separates the two parts.
        assert_eq!(token_of("abc123"), "abc123");
    }

    #[test]
    fn a_tls_alpn_certificate_carries_the_digest_and_covers_the_host() {
        use x509_parser::prelude::{FromDer, X509Certificate};

        let digest = URL_SAFE_NO_PAD.encode([7u8; 32]);
        let (cert_pem, key_pem) = tls_alpn_certificate("example.com", &digest).unwrap();
        assert!(key_pem.contains("PRIVATE KEY"));

        let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes()).unwrap();
        let (_, cert) = X509Certificate::from_der(&pem.contents).unwrap();

        // id-pe-acmeIdentifier, 1.3.6.1.5.5.7.1.31, and it must be critical.
        let extension = cert
            .extensions()
            .iter()
            .find(|e| e.oid.to_id_string() == "1.3.6.1.5.5.7.1.31")
            .expect("the acmeIdentifier extension is what the CA looks for");
        assert!(extension.critical);
        assert!(
            extension.value.ends_with(&[7u8; 32]),
            "the extension must carry the challenge digest"
        );

        let names = cert.subject_alternative_name().unwrap().unwrap();
        assert!(format!("{:?}", names.value.general_names).contains("example.com"));
    }

    #[test]
    fn a_bad_digest_is_refused_rather_than_signed() {
        assert!(tls_alpn_certificate("example.com", "not base64!").is_err());
        // Well-formed base64url of the wrong length reaches an assertion inside
        // rcgen, so the length is checked before it gets there.
        let short = URL_SAFE_NO_PAD.encode([1u8; 12]);
        assert!(tls_alpn_certificate("example.com", &short).is_err());
    }
}
