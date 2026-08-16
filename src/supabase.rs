//! Supabase Auth + Data API client.
//!
//! It deliberately knows nothing about service-role credentials: every request
//! carries an ordinary Auth session, so PostgreSQL RLS and guarded RPCs stay
//! authoritative. An edge that is compromised can reach exactly what its role
//! is allowed to reach and no more.

use futures_util::StreamExt;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Mutex;

/// Responses are bounded: a control plane that misbehaves must not be able to
/// exhaust edge memory.
const MAX_OK_BYTES: usize = 8 * 1024 * 1024;
const MAX_ERR_BYTES: usize = 64 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Supabase transport: {0}")]
    Http(#[from] reqwest::Error),
    #[error("Supabase returned {status}: {body}")]
    Status {
        status: reqwest::StatusCode,
        body: String,
    },
    #[error("Supabase response: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Auth session storage: {0}")]
    Io(#[from] std::io::Error),
    #[error("missing Supabase machine credentials")]
    MissingCredentials,
    #[error("invalid Supabase base URL: {0}")]
    BadUrl(String),
    #[error("Supabase response exceeds {max} bytes")]
    ResponseTooLarge { max: usize },
}
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone)]
pub struct Config {
    pub url: String,
    pub publishable_key: String,
    pub email: Option<String>,
    pub password: Option<String>,
    pub session_path: Option<PathBuf>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Session {
    access_token: String,
    refresh_token: String,
    expires_at: u64,
}

#[derive(Deserialize)]
struct AuthResponse {
    access_token: String,
    refresh_token: String,
    expires_in: u64,
}

#[derive(Clone)]
pub struct Client {
    cfg: Config,
    http: reqwest::Client,
    session: Arc<Mutex<Session>>,
}

impl Client {
    pub async fn connect(mut cfg: Config) -> Result<Self> {
        cfg.url = validate_base_url(&cfg.url)?;
        let http = reqwest::Client::builder()
            // Never resend a password, refresh token, API key, or bearer token
            // to a redirect target. Supabase APIs do not require redirects.
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(10))
            .timeout(std::time::Duration::from_secs(60))
            .build()?;
        let client = Client {
            cfg,
            http,
            session: Arc::new(Mutex::new(Session {
                access_token: String::new(),
                refresh_token: String::new(),
                expires_at: 0,
            })),
        };
        // A saved session survives a restart without spending a fresh login. A
        // corrupt one is not worth refusing to start over: log in instead.
        if let Ok(Some(saved)) = client.load_session() {
            *client.session.lock().await = saved;
        }
        // A control plane that is unreachable *right now* must not stop the
        // edge from starting. It still has its bootstrap certificate, `/readyz`
        // reports the missing routing table honestly, and the session is
        // established by the first call that gets through. Failing here would
        // turn a control-plane outage into an edge outage at the next restart —
        // which is precisely when restarts happen.
        if let Err(error) = client.ensure_session().await {
            tracing::warn!(
                %error,
                "could not authenticate to the control plane at startup; retrying on demand"
            );
        }
        Ok(client)
    }

    /// Call a guarded PostgreSQL function through PostgREST.
    pub async fn rpc<T: DeserializeOwned, A: Serialize + ?Sized>(
        &self,
        function: &str,
        args: &A,
    ) -> Result<T> {
        let path = format!("/rest/v1/rpc/{function}");
        let session = self.ensure_session().await?;
        let response = self.post(&path, args, &session.access_token).await?;
        if response.status() == reqwest::StatusCode::UNAUTHORIZED {
            let refreshed = self.refresh_and_store().await?;
            let retry = self.post(&path, args, &refreshed.access_token).await?;
            return decode(retry).await;
        }
        decode(response).await
    }

    async fn post<A: Serialize + ?Sized>(
        &self,
        path: &str,
        body: &A,
        token: &str,
    ) -> Result<reqwest::Response> {
        Ok(self
            .http
            .post(format!("{}{path}", self.cfg.url))
            .header("apikey", &self.cfg.publishable_key)
            .bearer_auth(token)
            .json(body)
            .send()
            .await?)
    }

    async fn ensure_session(&self) -> Result<Session> {
        let mut current = self.session.lock().await;
        if current.expires_at > now().saturating_add(30) {
            return Ok(current.clone());
        }
        self.renew_session(&mut current).await
    }

    async fn refresh_and_store(&self) -> Result<Session> {
        let mut current = self.session.lock().await;
        self.renew_session(&mut current).await
    }

    /// Replace the held session. A refresh is preferred because it is cheap,
    /// but it falls back to the password: the refresh token can be expired,
    /// revoked, or — after a start with no reachable control plane — absent
    /// entirely. Without the fallback that start would strand the edge with an
    /// empty token it could never refresh.
    async fn renew_session(&self, current: &mut Session) -> Result<Session> {
        let session = match self.refresh(&current.refresh_token).await {
            Ok(session) => session,
            Err(_) => self.password_login().await?,
        };
        self.persist_session(&session)?;
        *current = session.clone();
        Ok(session)
    }

    async fn password_login(&self) -> Result<Session> {
        let email = self.cfg.email.as_deref().ok_or(Error::MissingCredentials)?;
        let password = self
            .cfg
            .password
            .as_deref()
            .ok_or(Error::MissingCredentials)?;
        self.auth_request(
            "password",
            &serde_json::json!({ "email": email, "password": password }),
        )
        .await
    }

    async fn refresh(&self, token: &str) -> Result<Session> {
        if token.is_empty() {
            return Err(Error::MissingCredentials);
        }
        self.auth_request(
            "refresh_token",
            &serde_json::json!({ "refresh_token": token }),
        )
        .await
    }

    async fn auth_request(&self, grant: &str, body: &serde_json::Value) -> Result<Session> {
        let response = self
            .http
            .post(format!("{}/auth/v1/token?grant_type={grant}", self.cfg.url))
            .header("apikey", &self.cfg.publishable_key)
            .json(body)
            .send()
            .await?;
        let value: AuthResponse = decode(response).await?;
        Ok(Session {
            access_token: value.access_token,
            refresh_token: value.refresh_token,
            expires_at: now().saturating_add(value.expires_in),
        })
    }

    fn load_session(&self) -> Result<Option<Session>> {
        let Some(path) = &self.cfg.session_path else {
            return Ok(None);
        };
        match std::fs::read(path) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn persist_session(&self, session: &Session) -> Result<()> {
        let Some(path) = &self.cfg.session_path else {
            return Ok(());
        };
        atomic_private_write(path, &serde_json::to_vec(session)?)?;
        Ok(())
    }
}

async fn decode<T: DeserializeOwned>(response: reqwest::Response) -> Result<T> {
    let status = response.status();
    let max = if status.is_success() {
        MAX_OK_BYTES
    } else {
        MAX_ERR_BYTES
    };
    let bytes = limited_bytes(response, max).await?;
    if !status.is_success() {
        return Err(Error::Status {
            status,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        });
    }
    // PostgREST returns an empty successful body for PostgreSQL `void`
    // functions. Treat it as JSON null rather than a parse failure.
    Ok(decode_json(&bytes)?)
}

async fn limited_bytes(response: reqwest::Response, max: usize) -> Result<Vec<u8>> {
    if response
        .content_length()
        .is_some_and(|size| size > max as u64)
    {
        return Err(Error::ResponseTooLarge { max });
    }
    let mut output = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if output.len().saturating_add(chunk.len()) > max {
            return Err(Error::ResponseTooLarge { max });
        }
        output.extend_from_slice(&chunk);
    }
    Ok(output)
}

/// Whether a control-plane URL may be used at all.
///
/// Plaintext is permitted only to a loopback address, where there is no network
/// to intercept. This is the single statement of the rule; configuration
/// validation calls it rather than repeating it and drifting.
pub fn base_url_is_acceptable(value: &str) -> bool {
    validate_base_url(value).is_ok()
}

fn validate_base_url(value: &str) -> Result<String> {
    let url = reqwest::Url::parse(value).map_err(|_| Error::BadUrl(value.to_string()))?;
    let loopback = url.host_str().is_some_and(|host| {
        host.eq_ignore_ascii_case("localhost")
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|address| address.is_loopback())
    });
    if (url.scheme() != "https" && !(url.scheme() == "http" && loopback))
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || (url.path() != "/" && !url.path().is_empty())
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(Error::BadUrl(value.to_string()));
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

fn decode_json<T: DeserializeOwned>(bytes: &[u8]) -> serde_json::Result<T> {
    serde_json::from_slice(if bytes.is_empty() { b"null" } else { bytes })
}

fn atomic_private_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp-{}-{}", std::process::id(), now()));
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    use std::io::Write;
    let mut file = options.open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent() {
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_postgrest_void_response_is_null() {
        let value: serde_json::Value = decode_json(b"").unwrap();
        assert!(value.is_null());
    }

    /// A control plane that is down is not a reason to refuse to start: the
    /// edge still has its bootstrap certificate, and `/readyz` reports the
    /// missing routing table honestly. Refusing here would turn a control-plane
    /// outage into an edge outage at the next restart.
    #[tokio::test]
    async fn an_unreachable_control_plane_still_yields_a_client() {
        // Nothing listens on port 1, and loopback refuses immediately.
        let client = Client::connect(Config {
            url: "http://127.0.0.1:1".into(),
            publishable_key: "key".into(),
            email: Some("edge@example.test".into()),
            password: Some("pw".into()),
            session_path: None,
        })
        .await
        .expect("an unreachable control plane must not stop the edge from starting");
        assert!(client.session.lock().await.access_token.is_empty());
    }

    #[test]
    fn base_url_requires_https_except_for_loopback_development() {
        assert_eq!(
            validate_base_url("https://project.supabase.co/").unwrap(),
            "https://project.supabase.co"
        );
        assert!(validate_base_url("http://127.0.0.1:54321").is_ok());
        assert!(validate_base_url("http://supabase.example").is_err());
        assert!(validate_base_url("https://user:pass@supabase.example").is_err());
        assert!(validate_base_url("https://supabase.example/redirect").is_err());
    }
}
