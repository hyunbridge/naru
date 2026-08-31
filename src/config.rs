//! Configuration from the environment.
//!
//! Production defaults fail closed: running without TLS requires the explicit
//! `NARU_DEV_MODE=true` opt-in, so a missing variable cannot quietly downgrade
//! a deployment.

use crate::listen::ConnectionLimits;
use crate::request::RequestLimits;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Clone)]
pub struct Config {
    /// Permits running without TLS.
    pub dev_mode: bool,
    /// Identifies this edge in logs and to Supabase.
    pub edge_id: String,

    /// Plaintext listener. Redirects to HTTPS; serves nothing else.
    pub http_addr: String,
    /// TLS listener (HTTP/1.1 and HTTP/2 over TLS 1.2/1.3).
    pub https_addr: String,
    /// Private management listener. Bind to a private interface only.
    pub mgmt_addr: String,
    /// Answer HTTP/3 on the TLS listener's address over UDP. Off by default:
    /// it needs UDP through the load balancer, and advertising a path that is
    /// blocked costs every client a failed attempt before it falls back.
    pub h3: bool,

    /// This edge's X25519 identity. Created on first run; never uploaded.
    pub identity_key_path: PathBuf,

    /// ACME directory URL. Issuance is off when unset.
    pub acme_directory_url: Option<String>,
    pub acme_contact: Vec<String>,
    /// External Account Binding, for CAs that require it.
    pub acme_eab_kid: Option<String>,
    pub acme_eab_hmac_key: Option<String>,
    /// Extra trust anchors for reaching the ACME service itself, for a CA that
    /// is not publicly trusted. Does not affect the certificates naru serves.
    pub acme_ca_bundle_path: Option<PathBuf>,
    /// Operator acknowledgement of the CA's terms.
    pub acme_agree_tos: bool,
    /// The CA's name for the issuance profile to order under. The names belong
    /// to the CA and mean different things at each: Let's Encrypt's `classic`,
    /// `tlsserver` and `shortlived` set the validity period (90 days, 45 days,
    /// and about a week); Google Trust Services' `minimal` and `standard` set
    /// what the leaf carries and leave the lifetime alone. Unset orders
    /// whatever the CA issues by default. A name the CA does not know fails the
    /// order rather than falling back.
    pub acme_profile: Option<String>,
    /// Prefer an ACME-offered chain whose root has this common name.
    pub acme_preferred_chain_root_common_name: Option<String>,
    /// Renew once this much of a certificate's life remains.
    pub acme_renewal_window_secs: u64,
    /// How long the issuance lease is held before it must be renewed.
    pub lease_ttl_secs: u64,

    pub supabase_url: Option<String>,
    pub supabase_publishable_key: Option<String>,
    pub auth_email: Option<String>,
    pub auth_password: Option<String>,
    pub auth_session_path: PathBuf,

    /// Authorities — `host:port`, port always explicit — this edge may reach
    /// over a network its operator controls. An upstream naming one of these
    /// may be `http://`, may resolve to a private address, and is connected
    /// without the public-address filter. Empty by default.
    ///
    /// This is deliberately not part of route data. Whether an upstream may be
    /// reached inside the edge's own network is a decision about the edge's
    /// host, and leaving it here means compromised route data can name
    /// `169.254.169.254` all it likes and no edge will connect to it.
    pub internal_upstreams: std::collections::HashSet<String>,

    pub sync_interval: Duration,
    pub drain_delay: Duration,
    pub shutdown_timeout: Duration,

    pub max_body_bytes: u64,
    pub request_limits: RequestLimits,
    pub connection_limits: ConnectionLimits,
}

/// Parse `NARU_INTERNAL_UPSTREAMS`: a comma-separated list of origins, each
/// written exactly as the upstream URL is in route data, minus any base
/// path — `http://origin:8080,http://10.0.0.5:6081`.
///
/// Origins rather than bare `host:port` so that listing the plaintext one does
/// not silently also authorize the TLS one, and so an operator can copy the
/// operator-provided value. A malformed entry is a startup failure:
/// this list is a security boundary, and an edge that quietly dropped a
/// mistyped entry would fail closed in a way that looks like a routing bug.
fn internal_upstreams(raw: &str) -> anyhow::Result<std::collections::HashSet<String>> {
    raw.split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            let url = crate::canonical::parse_origin(entry)
                .filter(|url| matches!(url.scheme(), "http" | "https"))
                .filter(|url| url.path().is_empty() || url.path() == "/")
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "NARU_INTERNAL_UPSTREAMS entry {entry:?} is not a bare                          http:// or https:// origin"
                    )
                })?;
            Ok(url.origin().ascii_serialization())
        })
        .collect()
}

fn env(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.is_empty())
}

fn env_or(key: &str, default: &str) -> String {
    env(key).unwrap_or_else(|| default.to_string())
}

fn env_u64(key: &str, default: u64) -> anyhow::Result<u64> {
    match env(key) {
        Some(value) => value
            .parse()
            .map_err(|_| anyhow::anyhow!("{key} must be an unsigned integer")),
        None => Ok(default),
    }
}

fn env_bool(key: &str, default: bool) -> anyhow::Result<bool> {
    match env(key).as_deref() {
        None => Ok(default),
        Some("1" | "true" | "yes") => Ok(true),
        Some("0" | "false" | "no") => Ok(false),
        Some(_) => Err(anyhow::anyhow!("{key} must be true/false, yes/no, or 1/0")),
    }
}

impl Config {
    pub fn from_env() -> anyhow::Result<Config> {
        let workdir = PathBuf::from(env_or("NARU_WORKDIR", "./data"));
        // Read ahead of the literal because both the request limits and the
        // HTTP/1 read buffer are derived from them.
        let max_target_bytes = env_u64("NARU_LIMIT_TARGET_BYTES", 8 * 1024)?;
        let max_header_bytes = env_u64("NARU_LIMIT_HEADER_BYTES", 16 * 1024)?;
        Ok(Config {
            dev_mode: env_bool("NARU_DEV_MODE", false)?,
            edge_id: env_or("NARU_EDGE_ID", "edge-1"),
            http_addr: env_or("NARU_HTTP_ADDR", "0.0.0.0:8080"),
            https_addr: env_or("NARU_HTTPS_ADDR", ""),
            mgmt_addr: env_or("NARU_MGMT_ADDR", "127.0.0.1:9090"),
            h3: env_bool("NARU_EXPERIMENTAL_H3", false)?,
            identity_key_path: env("NARU_IDENTITY_KEY")
                .map(PathBuf::from)
                .unwrap_or_else(|| workdir.join("identity.key")),
            acme_directory_url: env("NARU_ACME_DIRECTORY"),
            acme_contact: env("NARU_ACME_CONTACT")
                .map(|value| {
                    value
                        .split(',')
                        .map(|item| item.trim().to_string())
                        .filter(|item| !item.is_empty())
                        .collect()
                })
                .unwrap_or_default(),
            acme_eab_kid: env("NARU_ACME_EAB_KID"),
            acme_eab_hmac_key: env("NARU_ACME_EAB_HMAC_KEY"),
            acme_ca_bundle_path: env("NARU_ACME_CA_BUNDLE").map(PathBuf::from),
            acme_agree_tos: env_bool("NARU_ACME_AGREE_TOS", false)?,
            acme_profile: env("NARU_ACME_PROFILE"),
            acme_preferred_chain_root_common_name: env(
                "NARU_ACME_PREFERRED_CHAIN_ROOT_COMMON_NAME",
            ),
            // A third of the 90 days a CA issues by default, which is where
            // this number came from when it was a constant.
            acme_renewal_window_secs: env_u64("NARU_ACME_RENEWAL_WINDOW_DAYS", 30)?
                .saturating_mul(86_400),
            lease_ttl_secs: env_u64("NARU_LEASE_TTL_SECS", 60)?,
            supabase_url: env("NARU_SUPABASE_URL"),
            supabase_publishable_key: env("NARU_SUPABASE_PUBLISHABLE_KEY"),
            auth_email: env("NARU_AUTH_EMAIL"),
            auth_password: env("NARU_AUTH_PASSWORD"),
            auth_session_path: env("NARU_AUTH_SESSION")
                .map(PathBuf::from)
                .unwrap_or_else(|| workdir.join("auth-session.json")),
            internal_upstreams: internal_upstreams(&env_or("NARU_INTERNAL_UPSTREAMS", ""))?,

            sync_interval: Duration::from_secs(env_u64("NARU_SYNC_INTERVAL_SECS", 15)?),
            drain_delay: Duration::from_secs(env_u64("NARU_DRAIN_DELAY_SECS", 2)?),
            shutdown_timeout: Duration::from_secs(env_u64("NARU_SHUTDOWN_TIMEOUT_SECS", 15)?),
            max_body_bytes: env_u64("NARU_LIMIT_BODY_BYTES", 16 * 1024 * 1024)?,
            request_limits: RequestLimits {
                max_target_bytes,
                max_path_bytes: env_u64("NARU_LIMIT_PATH_BYTES", 4 * 1024)?,
                max_headers: env_u64("NARU_LIMIT_HEADERS", 100)?,
                max_header_bytes,
            },
            connection_limits: ConnectionLimits {
                max_connections: env_u64("NARU_LIMIT_CONNECTIONS", 10_000)?,
                max_streams: env_u64("NARU_LIMIT_STREAMS", 100)?.min(u32::MAX as u64) as u32,
                header_read_timeout: Duration::from_secs(env_u64(
                    "NARU_HEADER_READ_TIMEOUT_SECS",
                    15,
                )?),
                tls_handshake_timeout: Duration::from_secs(env_u64(
                    "NARU_TLS_HANDSHAKE_TIMEOUT_SECS",
                    10,
                )?),
                // Room for the whole head this edge is willing to accept —
                // request line plus headers — and nothing beyond it. hyper
                // refuses to shrink below 8 KiB.
                max_head_buffer: max_header_bytes
                    .saturating_add(max_target_bytes)
                    .saturating_add(8 * 1024)
                    .clamp(8 * 1024, usize::MAX as u64) as usize,
            },
        })
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.edge_id.trim().is_empty() {
            anyhow::bail!("NARU_EDGE_ID must not be empty");
        }
        if self.acme_eab_kid.is_some() != self.acme_eab_hmac_key.is_some() {
            anyhow::bail!(
                "NARU_ACME_EAB_KID and NARU_ACME_EAB_HMAC_KEY must be configured together"
            );
        }
        // The lease must outlive a slow ACME round trip but expire fast enough
        // that a dead leader does not stall issuance for long.
        if !(5..=300).contains(&self.lease_ttl_secs) {
            anyhow::bail!("NARU_LEASE_TTL_SECS must be between 5 and 300");
        }
        // A zero window renews nothing until the certificate has already
        // expired; anything past a couple of months exceeds what any public CA
        // issues, so every certificate would be born due and re-ordered every
        // pass until the CA rate-limits the account.
        if !(1..=75).contains(&(self.acme_renewal_window_secs / 86_400)) {
            anyhow::bail!("NARU_ACME_RENEWAL_WINDOW_DAYS must be between 1 and 75");
        }
        if self.sync_interval.is_zero() || self.shutdown_timeout.is_zero() {
            anyhow::bail!("sync and shutdown intervals must be greater than zero");
        }
        if self.connection_limits.max_connections == 0
            || self.connection_limits.max_streams == 0
            || self.request_limits.max_headers == 0
            || self.max_body_bytes == 0
        {
            anyhow::bail!("resource limits must be greater than zero");
        }

        if !self.dev_mode {
            if self.supabase_url.is_none()
                || self.supabase_publishable_key.is_none()
                || self.auth_email.is_none()
                || self.auth_password.is_none()
            {
                anyhow::bail!(
                    "NARU_SUPABASE_URL, NARU_SUPABASE_PUBLISHABLE_KEY, NARU_AUTH_EMAIL, and \
                     NARU_AUTH_PASSWORD are required unless NARU_DEV_MODE=true"
                );
            }
            if !self
                .supabase_url
                .as_deref()
                .is_some_and(crate::supabase::base_url_is_acceptable)
            {
                anyhow::bail!(
                    "NARU_SUPABASE_URL must be an https:// origin, or http:// to loopback"
                );
            }
            if self.https_addr.is_empty() {
                anyhow::bail!("NARU_HTTPS_ADDR is required unless NARU_DEV_MODE=true");
            }
            // Issuance is the only source of certificates: there is nothing on
            // disk to fall back to, so without it the TLS listener could accept
            // connections and answer none of them.
            if self.acme_directory_url.is_none() {
                anyhow::bail!("NARU_ACME_DIRECTORY is required unless NARU_DEV_MODE=true");
            }
            if self
                .acme_directory_url
                .as_deref()
                .is_some_and(|url| !url.starts_with("https://"))
            {
                anyhow::bail!("NARU_ACME_DIRECTORY must use https:// in production");
            }
            // Port 80 carries HTTP-01. Without it a CA cannot validate.
            if self.acme_directory_url.is_some() && self.http_addr.is_empty() {
                anyhow::bail!("NARU_HTTP_ADDR is required for HTTP-01 validation");
            }
        }

        let mut bound = Vec::new();
        for (name, value) in [
            ("NARU_HTTP_ADDR", self.http_addr.as_str()),
            ("NARU_HTTPS_ADDR", self.https_addr.as_str()),
            ("NARU_MGMT_ADDR", self.mgmt_addr.as_str()),
        ] {
            if value.is_empty() {
                continue;
            }
            let address = value
                .parse::<std::net::SocketAddr>()
                .map_err(|_| anyhow::anyhow!("{name} must be a socket address"))?;
            if bound.contains(&address) {
                anyhow::bail!("listener addresses must be distinct");
            }
            bound.push(address);
        }
        if self.mgmt_addr.is_empty() {
            anyhow::bail!("NARU_MGMT_ADDR must not be empty");
        }
        // HTTP/3 rides the TLS listener's address over UDP, so there has to be
        // one to ride.
        if self.h3 && self.https_addr.is_empty() {
            anyhow::bail!("NARU_EXPERIMENTAL_H3 requires NARU_HTTPS_ADDR");
        }
        // Refusing beats ignoring. A binary built without the transport that
        // silently accepted the flag would leave an operator believing HTTP/3
        // was answered, with nothing on the port to say otherwise.
        #[cfg(not(feature = "h3"))]
        if self.h3 {
            anyhow::bail!(
                "NARU_EXPERIMENTAL_H3 is set, but this binary was built without the `h3` \
                 feature: rebuild with `--features h3` or unset the variable"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_defaults_fail_closed() {
        for key in [
            "NARU_DEV_MODE",
            "NARU_EDGE_ID",
            "NARU_SUPABASE_URL",
            "NARU_HTTPS_ADDR",
            "NARU_ACME_DIRECTORY",
            "NARU_ACME_PREFERRED_CHAIN_ROOT_COMMON_NAME",
        ] {
            // Edition 2024 made this unsafe, and it is right to: the process
            // environment is global and `remove_var` races any thread reading
            // it. Sound here only because `from_env` is called from this test
            // and nowhere else in the suite — a second test touching NARU_* has
            // to take a lock or stop using the real environment.
            unsafe { std::env::remove_var(key) };
        }
        let mut cfg = Config::from_env().unwrap();
        assert_eq!(cfg.edge_id, "edge-1");
        assert!(
            cfg.validate().is_err(),
            "an unconfigured edge must not start in production mode"
        );

        // The renewal window is configured in days and used in seconds, and
        // getting that conversion wrong changes how often the fleet talks to a
        // CA without changing anything an operator would notice until the rate
        // limiting starts.
        assert_eq!(cfg.acme_renewal_window_secs, 30 * 86_400);
        assert_eq!(cfg.acme_profile, None, "no profile means the CA's default");
        assert_eq!(cfg.acme_preferred_chain_root_common_name, None);

        // Both ends of the range have a failure behind them: a window of zero
        // renews only after expiry, and one longer than any certificate the CA
        // issues makes every certificate due the moment it arrives.
        for bad in [0, 76 * 86_400] {
            cfg.acme_renewal_window_secs = bad;
            let error = cfg.validate().unwrap_err().to_string();
            assert!(
                error.contains("NARU_ACME_RENEWAL_WINDOW_DAYS"),
                "a {bad}-second window should be rejected by name, got: {error}"
            );
        }
    }

    /// This list is the only thing that lets an upstream out of the public-
    /// address guard, so a typo in it must stop the process rather than quietly
    /// shrink the set of routes an edge can serve.
    #[test]
    fn the_internal_upstream_list_is_strict_about_what_it_accepts() {
        assert!(internal_upstreams("").unwrap().is_empty());
        assert_eq!(
            internal_upstreams(" http://origin:8080 , https://10.0.0.5:6081 ").unwrap(),
            std::collections::HashSet::from([
                "http://origin:8080".to_string(),
                "https://10.0.0.5:6081".to_string(),
            ])
        );
        // Both sides normalize through the same serialization, so a default
        // port written or omitted is the same entry and matches the same
        // upstream URL either way.
        assert_eq!(
            internal_upstreams("http://origin:80").unwrap(),
            internal_upstreams("http://origin").unwrap()
        );
        for bad in [
            "origin:8080",              // no scheme
            "http://origin:8080/v1",    // a path is the route's business
            "http://user:pw@origin:80", // credentials
            "http://origin:8080?x=1",
            "ftp://origin:8080",
        ] {
            assert!(internal_upstreams(bad).is_err(), "{bad}");
        }
    }
}
