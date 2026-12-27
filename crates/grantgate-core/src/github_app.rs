//! GitHub App Manifest setup and short-lived Installation Access Token (IAT) broker.

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::RwLock;

use crate::config::normalize_repo;
use crate::db::{now_utc_ts, Database, DbError};
use crate::secrets::{SecretError, SecretStore, SecretString};

pub const GITHUB_APP_PEM_KEY: &str = "github_app_pem";

#[derive(Debug, Error)]
pub enum GitHubAppError {
    #[error("GitHub App installation is not configured")]
    NotConfigured,
    #[error("invalid repository: {0}")]
    InvalidRepo(String),
    #[error("database error: {0}")]
    Db(#[from] DbError),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("secret store error: {0}")]
    Secret(#[from] SecretError),
    #[error("JWT signing error: {0}")]
    Jwt(#[from] jsonwebtoken::errors::Error),
    #[error("HTTP error communicating with GitHub: {0}")]
    Http(#[from] reqwest::Error),
    #[error("upstream GitHub error ({status}): {body}")]
    Upstream { status: u16, body: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallationInfo {
    pub app_id: i64,
    pub app_slug: String,
    pub installation_id: i64,
    pub allowed_repo: String,
    pub key_ref: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestConversionResult {
    pub app_id: i64,
    pub app_slug: String,
    pub installation_id: i64,
    pub allowed_repo: String,
}

#[derive(Debug, Serialize)]
struct AppJwtClaims {
    iat: i64,
    exp: i64,
    iss: String,
}

#[derive(Debug, Deserialize)]
struct InstallationTokenResponse {
    token: String,
    expires_at: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ManifestConversionResponse {
    id: i64,
    slug: String,
    pem: String,
}

struct CachedToken {
    repo: String,
    read_only: bool,
    token: SecretString,
    expires_at: DateTime<Utc>,
}

#[derive(Clone)]
pub struct GitHubAppTokenBroker {
    db: Database,
    secret_store: Arc<dyn SecretStore>,
    http_client: reqwest::Client,
    api_base_url: String,
    allowed_repo: String,
    read_only: bool,
    cache: Arc<RwLock<Option<CachedToken>>>,
}

impl GitHubAppTokenBroker {
    pub fn new(
        db: Database,
        secret_store: Arc<dyn SecretStore>,
        http_client: reqwest::Client,
        api_base_url: String,
        allowed_repo: String,
    ) -> Self {
        Self {
            db,
            secret_store,
            http_client,
            api_base_url: api_base_url.trim_end_matches('/').to_string(),
            allowed_repo: allowed_repo.to_ascii_lowercase(),
            read_only: false,
            cache: Arc::new(RwLock::new(None)),
        }
    }

    pub(crate) fn scoped(&self, repo: &str, read_only: bool) -> Self {
        Self {
            allowed_repo: repo.to_owned(),
            read_only,
            ..self.clone()
        }
    }
    pub fn api_base_url(&self) -> &str {
        &self.api_base_url
    }

    pub fn build_manifest_json(app_name: &str, callback_url: &str) -> serde_json::Value {
        serde_json::json!({
            "name": app_name,
            "url": "http://127.0.0.1",
            "redirect_url": callback_url,
            "public": false,
            "default_permissions": {
                "contents": "write",
                "pull_requests": "write",
                "metadata": "read"
            },
            "default_events": []
        })
    }

    pub async fn save_installation(
        &self,
        app_id: i64,
        app_slug: &str,
        installation_id: i64,
        allowed_repo: &str,
        pem: SecretString,
    ) -> Result<(), GitHubAppError> {
        let normalized_repo =
            normalize_repo(allowed_repo).map_err(|e| GitHubAppError::InvalidRepo(e.to_string()))?;
        self.secret_store.set_secret(GITHUB_APP_PEM_KEY, &pem)?;
        let key_ref = self.secret_store.key_ref(GITHUB_APP_PEM_KEY)?;
        let ts = now_utc_ts();

        let conn = self.db.connect()?;
        conn.execute(
            "INSERT INTO github_installations (
                id, app_id, app_slug, installation_id, allowed_repo, key_ref, created_at, updated_at
            ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?6)
            ON CONFLICT(id) DO UPDATE SET
                app_id = excluded.app_id,
                app_slug = excluded.app_slug,
                installation_id = excluded.installation_id,
                allowed_repo = excluded.allowed_repo,
                key_ref = excluded.key_ref,
                updated_at = excluded.updated_at",
            params![
                app_id,
                app_slug,
                installation_id,
                normalized_repo,
                key_ref,
                ts
            ],
        )?;

        *self.cache.write().await = None;
        Ok(())
    }

    pub fn load_installation(&self) -> Result<Option<InstallationInfo>, GitHubAppError> {
        let conn = self.db.connect()?;
        conn.query_row(
            "SELECT app_id, app_slug, installation_id, allowed_repo, key_ref, updated_at
             FROM github_installations
             WHERE id = 1",
            [],
            |r| {
                Ok(InstallationInfo {
                    app_id: r.get(0)?,
                    app_slug: r.get(1)?,
                    installation_id: r.get(2)?,
                    allowed_repo: r.get(3)?,
                    key_ref: r.get(4)?,
                    updated_at: r.get(5)?,
                })
            },
        )
        .optional()
        .map_err(GitHubAppError::from)
    }

    /// Updates only `installation_id` on the single installation row and clears the IAT cache.
    pub async fn update_installation_id(
        &self,
        installation_id: i64,
    ) -> Result<InstallationInfo, GitHubAppError> {
        let existing = self
            .load_installation()?
            .ok_or(GitHubAppError::NotConfigured)?;
        let ts = now_utc_ts();
        let conn = self.db.connect()?;
        conn.execute(
            "UPDATE github_installations
             SET installation_id = ?1, updated_at = ?2
             WHERE id = 1",
            params![installation_id, ts],
        )?;
        *self.cache.write().await = None;
        Ok(InstallationInfo {
            installation_id,
            updated_at: ts,
            ..existing
        })
    }

    pub fn create_app_jwt(
        &self,
        app_id: i64,
        pem: &SecretString,
    ) -> Result<SecretString, GitHubAppError> {
        let now = Utc::now().timestamp();
        let claims = AppJwtClaims {
            iat: now - 60,
            exp: now + 540,
            iss: app_id.to_string(),
        };
        let key = EncodingKey::from_rsa_pem(pem.expose().as_bytes())?;
        let token = encode(&Header::new(Algorithm::RS256), &claims, &key)?;
        Ok(SecretString::new(token))
    }

    pub async fn exchange_manifest_code(
        &self,
        code: &str,
        installation_id: i64,
    ) -> Result<ManifestConversionResult, GitHubAppError> {
        let url = format!("{}/app-manifests/{code}/conversions", self.api_base_url);
        let resp = self
            .http_client
            .post(url)
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", "grantgate/0.1")
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(GitHubAppError::Upstream {
                status: status.as_u16(),
                body,
            });
        }
        let parsed: ManifestConversionResponse = resp.json().await?;
        self.save_installation(
            parsed.id,
            &parsed.slug,
            installation_id,
            &self.allowed_repo,
            SecretString::new(parsed.pem),
        )
        .await?;
        Ok(ManifestConversionResult {
            app_id: parsed.id,
            app_slug: parsed.slug,
            installation_id,
            allowed_repo: self.allowed_repo.clone(),
        })
    }

    /// Returns a short-lived Installation Access Token (cached strictly in memory, zeroized on drop).
    pub async fn get_installation_token(&self) -> Result<SecretString, GitHubAppError> {
        {
            let guard = self.cache.read().await;
            if let Some(cached) = guard.as_ref() {
                if cached.repo == self.allowed_repo
                    && cached.read_only == self.read_only
                    && cached.expires_at > Utc::now() + Duration::seconds(60)
                {
                    return Ok(cached.token.clone());
                }
            }
        }

        let installation = self
            .load_installation()?
            .ok_or(GitHubAppError::NotConfigured)?;
        let pem = self
            .secret_store
            .get_secret(GITHUB_APP_PEM_KEY)?
            .ok_or(GitHubAppError::NotConfigured)?;
        let app_jwt = self.create_app_jwt(installation.app_id, &pem)?;
        if installation.allowed_repo.split('/').next() != self.allowed_repo.split('/').next() {
            return Err(GitHubAppError::InvalidRepo(self.allowed_repo.clone()));
        }
        let access = if self.read_only { "read" } else { "write" };
        let (_, repo_name) = self
            .allowed_repo
            .split_once('/')
            .ok_or_else(|| GitHubAppError::InvalidRepo(installation.allowed_repo.clone()))?;

        let url = format!(
            "{}/app/installations/{}/access_tokens",
            self.api_base_url, installation.installation_id
        );
        let resp = self
            .http_client
            .post(url)
            .bearer_auth(app_jwt.expose())
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", "grantgate/0.1")
            .json(&serde_json::json!({
                "repositories": [repo_name],
                "permissions": {
                    "contents": access,
                    "pull_requests": access,
                    "metadata": "read"
                }
            }))
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(GitHubAppError::Upstream {
                status: status.as_u16(),
                body,
            });
        }
        let parsed: InstallationTokenResponse = resp.json().await?;
        let expires_at = parsed
            .expires_at
            .as_deref()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|| Utc::now() + Duration::minutes(50));
        let token = SecretString::new(parsed.token);

        *self.cache.write().await = Some(CachedToken {
            repo: self.allowed_repo.clone(),
            read_only: self.read_only,
            token: token.clone(),
            expires_at,
        });
        Ok(token)
    }
}
