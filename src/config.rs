//! Configuration from the environment.
//!
//! Production defaults fail closed: running without a control plane or without
//! TLS requires the explicit `NARU_DEV_MODE=true` opt-in, so a missing variable
//! cannot quietly downgrade a deployment.

use crate::request::RequestLimits;
use crate::serve::ConnectionLimits;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Clone)]
pub struct Config {
    /// Permits running without a control plane and without TLS.
    pub dev_mode: bool,
    /// Identifies this edge in logs and to the control plane.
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
    /// How long the issuance lease is held before it must be renewed.
    pub lease_ttl_secs: u64,

    pub supabase_url: Option<String>,
    pub supabase_publishable_key: Option<String>,
    pub auth_email: Option<String>,
    pub auth_password: Option<String>,
    pub auth_session_path: PathBuf,

    pub sync_interval: Duration,
    pub drain_delay: Duration,
    pub shutdown_timeout: Duration,

    pub max_body_bytes: u64,
    pub request_limits: RequestLimits,
    pub connection_limits: ConnectionLimits,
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
        Ok(Config {
            dev_mode: env_bool("NARU_DEV_MODE", false)?,
            edge_id: env_or("NARU_EDGE_ID", "edge-1"),
            http_addr: env_or("NARU_HTTP_ADDR", "0.0.0.0:8080"),
            https_addr: env_or("NARU_HTTPS_ADDR", ""),
            mgmt_addr: env_or("NARU_MGMT_ADDR", "127.0.0.1:9090"),
            h3: env_bool("NARU_H3", false)?,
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
            lease_ttl_secs: env_u64("NARU_LEASE_TTL_SECS", 60)?,
            supabase_url: env("NARU_SUPABASE_URL"),
            supabase_publishable_key: env("NARU_SUPABASE_PUBLISHABLE_KEY"),
            auth_email: env("NARU_AUTH_EMAIL"),
            auth_password: env("NARU_AUTH_PASSWORD"),
            auth_session_path: env("NARU_AUTH_SESSION")
                .map(PathBuf::from)
                .unwrap_or_else(|| workdir.join("auth-session.json")),
            sync_interval: Duration::from_secs(env_u64("NARU_SYNC_INTERVAL_SECS", 15)?),
            drain_delay: Duration::from_secs(env_u64("NARU_DRAIN_DELAY_SECS", 2)?),
            shutdown_timeout: Duration::from_secs(env_u64("NARU_SHUTDOWN_TIMEOUT_SECS", 15)?),
            max_body_bytes: env_u64("NARU_LIMIT_BODY_BYTES", 16 * 1024 * 1024)?,
            request_limits: RequestLimits {
                max_target_bytes: env_u64("NARU_LIMIT_TARGET_BYTES", 8 * 1024)?,
                max_path_bytes: env_u64("NARU_LIMIT_PATH_BYTES", 4 * 1024)?,
                max_headers: env_u64("NARU_LIMIT_HEADERS", 100)?,
                max_header_bytes: env_u64("NARU_LIMIT_HEADER_BYTES", 16 * 1024)?,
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
            anyhow::bail!("NARU_H3 requires NARU_HTTPS_ADDR");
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
        ] {
            // Edition 2024 made this unsafe, and it is right to: the process
            // environment is global and `remove_var` races any thread reading
            // it. Sound here only because `from_env` is called from this test
            // and nowhere else in the suite — a second test touching NARU_* has
            // to take a lock or stop using the real environment.
            unsafe { std::env::remove_var(key) };
        }
        let cfg = Config::from_env().unwrap();
        assert_eq!(cfg.edge_id, "edge-1");
        assert!(
            cfg.validate().is_err(),
            "an unconfigured edge must not start in production mode"
        );
    }
}
