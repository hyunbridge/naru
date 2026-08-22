//! Certificate issuance, shared across an active-active edge fleet.
//!
//! Every edge serving a host terminates TLS for it, so each of them needs that
//! host's private key — while the control plane that coordinates them must
//! never hold one in the clear, and an edge that serves someone else must never
//! be able to open it. That shapes the whole subsystem:
//!
//! * [`identity`] — each edge's X25519 keypair. The private half never leaves.
//! * [`hpke`] / [`secrets`] — keys are sealed once per recipient, so the
//!   database stores only ciphertext that no single party can open. Which
//!   recipients depends on the secret: the ACME account key goes to the whole
//!   fleet, because any edge may lead issuance, and a certificate key only to
//!   the edges assigned to its host.
//! * [`lease`] — a fenced lease elects one issuer, so N edges do not order N
//!   certificates for the same host.
//! * [`store`] — every remote transition is persisted before the next begins,
//!   so an interrupted issuance is resumed rather than restarted.
//! * [`ca`] — the CA itself. RFC 8555 is `instant-acme`'s job; what is here is
//!   the seam naru's coordination drives it through, and the challenge answers
//!   it must be able to serve.
//! * [`cert`] — CSRs and chain validation, which stay naru's because every edge
//!   re-validates before it will activate anything.
//! * [`issue`] — the resumable issuance state machine.
//! * [`control`] — the loop every edge runs: renew the lease, issue if it holds
//!   it, and install whatever is ready either way.
//! * [`activate`] — this edge opening its own sealed copy and installing it.

pub mod activate;
pub mod ca;
pub mod cert;
pub mod control;
pub mod hpke;
pub mod identity;
pub mod issue;
pub mod lease;
pub mod secrets;
pub mod store;

/// Every challenge answer this edge can serve, of either kind.
///
/// One set, refreshed in bulk once per tick. The two challenge types differ
/// only in how the answer is handed to the CA — a response body under a
/// well-known path, or a certificate in a handshake — so they are fetched
/// together, expire together, and are replaced together. Holding them apart
/// meant two update paths for one fact.
///
/// Reading them here rather than asking the control plane is the point. A TLS
/// handshake cannot wait on a database, and neither should an HTTP request: the
/// challenge path is reachable by anyone, with any host and any token, so a
/// per-request lookup was a query an unauthenticated client could ask the whole
/// fleet's control plane for. On a four-core edge that path served 962 req/s at
/// 98ms; answering from memory serves 33,000 at 2ms.
///
/// The cost is that an answer another edge just published can take a tick to
/// appear. A CA that gets a 404 retries, and this is the window TLS-ALPN-01 has
/// always had.
#[derive(Debug, Default)]
pub struct ChallengeAnswers {
    /// Key authorizations, by host and the token in the request path.
    http01: std::sync::RwLock<std::collections::HashMap<(String, String), String>>,
    /// Handshake answers, by host. Built when the set is replaced rather than
    /// per handshake: signing a certificate is not something to do while a
    /// client waits.
    tls_alpn01: std::sync::RwLock<
        std::collections::HashMap<String, std::sync::Arc<rustls::sign::CertifiedKey>>,
    >,
}

impl ChallengeAnswers {
    pub fn new() -> std::sync::Arc<ChallengeAnswers> {
        std::sync::Arc::new(ChallengeAnswers::default())
    }

    pub fn http01(&self, host: &str, token: &str) -> Option<String> {
        self.http01
            .read()
            .unwrap()
            .get(&(host.to_ascii_lowercase(), token.to_string()))
            .cloned()
    }

    pub fn tls_alpn01(&self, host: &str) -> Option<std::sync::Arc<rustls::sign::CertifiedKey>> {
        self.tls_alpn01
            .read()
            .unwrap()
            .get(&host.to_ascii_lowercase())
            .map(std::sync::Arc::clone)
    }

    /// Publish one answer immediately, without waiting for the next fetch.
    ///
    /// The edge that ordered knows the answer the moment it writes it, and the
    /// CA is told to validate in the very next call — far inside one tick. Left
    /// to the refresh, the issuer would 404 the validation it just asked for.
    /// Peers still pick it up on their next tick; a CA that reaches one of them
    /// first retries.
    pub fn publish(&self, challenge: &store::AcmeChallenge) {
        self.merge(std::slice::from_ref(challenge), false);
    }

    /// Stop serving one answer, once the CA has accepted it.
    pub fn retire(&self, challenge: &store::AcmeChallenge) {
        let host = challenge.host.to_ascii_lowercase();
        self.http01
            .write()
            .unwrap()
            .remove(&(host.clone(), challenge.token.clone()));
        self.tls_alpn01.write().unwrap().remove(&host);
    }

    /// Replace both sets from one fetch. Wholesale, so an answer that is no
    /// longer active stops being served instead of lingering until something
    /// overwrites it.
    pub fn replace(&self, challenges: &[store::AcmeChallenge]) {
        self.merge(challenges, true);
    }

    fn merge(&self, challenges: &[store::AcmeChallenge], wholesale: bool) {
        let mut http01 = std::collections::HashMap::new();
        let mut tls_alpn01 = std::collections::HashMap::new();
        for challenge in challenges {
            let host = challenge.host.to_ascii_lowercase();
            match challenge.kind.as_str() {
                "http-01" => {
                    http01.insert((host, challenge.token.clone()), challenge.response.clone());
                }
                "tls-alpn-01" => match ca::tls_alpn_certificate(&host, &challenge.response)
                    .and_then(|(cert, key)| Ok(crate::certs::certified_key(&cert, &key)?))
                {
                    Ok(key) => {
                        tls_alpn01.insert(host, std::sync::Arc::new(key));
                    }
                    Err(error) => tracing::warn!(
                        error = crate::serve::chain(&error),
                        %host,
                        "could not build a tls-alpn-01 answer"
                    ),
                },
                other => tracing::warn!(kind = %other, %host, "unknown challenge kind; ignoring"),
            }
        }
        if wholesale {
            *self.http01.write().unwrap() = http01;
            *self.tls_alpn01.write().unwrap() = tls_alpn01;
        } else {
            self.http01.write().unwrap().extend(http01);
            self.tls_alpn01.write().unwrap().extend(tls_alpn01);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ChallengeAnswers, store::AcmeChallenge};

    fn challenge(kind: &str, host: &str, response: &str) -> AcmeChallenge {
        AcmeChallenge {
            order_id: None,
            kind: kind.into(),
            host: host.into(),
            token: "tok".into(),
            response: response.into(),
            status: "ACTIVE".into(),
            expires_at: 0,
        }
    }

    /// One replace feeds both kinds, and a retired answer stops being served.
    #[test]
    fn both_kinds_are_replaced_together() {
        let digest =
            base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, [7u8; 32]);
        let answers = ChallengeAnswers::new();
        answers.replace(&[
            challenge("http-01", "A.Example", "tok.thumb"),
            challenge("tls-alpn-01", "b.example", &digest),
        ]);
        assert_eq!(
            answers.http01("a.example", "tok").as_deref(),
            Some("tok.thumb")
        );
        assert!(answers.tls_alpn01("b.example").is_some());
        assert_eq!(answers.http01("a.example", "other"), None);
        assert!(answers.tls_alpn01("a.example").is_none());

        answers.replace(&[]);
        assert_eq!(answers.http01("a.example", "tok"), None);
        assert!(answers.tls_alpn01("b.example").is_none());
    }

    /// The issuer tells the CA to validate immediately after publishing, which
    /// is well inside one refresh. Waiting for the refresh means 404ing the
    /// validation you just asked for.
    #[test]
    fn a_published_answer_is_serveable_before_the_next_refresh() {
        let answers = ChallengeAnswers::new();
        let published = challenge("http-01", "a.example", "tok.thumb");
        answers.publish(&published);
        assert_eq!(
            answers.http01("a.example", "tok").as_deref(),
            Some("tok.thumb")
        );

        answers.retire(&published);
        assert_eq!(answers.http01("a.example", "tok"), None);
    }
}
