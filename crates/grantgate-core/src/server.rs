//! Local Axum HTTP server exposing strictly the agent-facing `/git`, `/mcp`, and `/health` routes.
//!
//! Control-plane actions (approve/deny, session create/revoke, audit chain verification,
//! and GitHub App Manifest setup) are intentionally NOT mounted here so agents cannot
//! invoke them over HTTP.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::State;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::approval::ApprovalService;
use crate::audit::AuditLog;
use crate::config::PolicyConfig;
use crate::db::{Database, DbError};
use crate::git_proxy::git_router;
use crate::github_app::GitHubAppTokenBroker;
use crate::mcp_proxy::mcp_router;
use crate::policy::PolicyEngine;
use crate::secrets::{build_secret_store, get_or_create_hmac_key, SecretError, SecretStore};
use crate::session::SessionManager;

pub const APPROVAL_HMAC_KEY_NAME: &str = "approval_hmac_key";
pub const AUDIT_CHAIN_KEY_NAME: &str = "audit_chain_key";

#[derive(Debug, Error)]
pub enum ServerError {
    #[error("database error: {0}")]
    Db(#[from] DbError),
    #[error("secret store error: {0}")]
    Secret(#[from] SecretError),
    #[error("HTTP client error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("bind address error: {0}")]
    Addr(#[from] std::net::AddrParseError),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Clone)]
pub struct GatewayState {
    pub config: Arc<PolicyConfig>,
    pub db: Database,
    pub secret_store: Arc<dyn SecretStore>,
    pub audit: AuditLog,
    pub sessions: SessionManager,
    pub policy: PolicyEngine,
    pub approvals: ApprovalService,
    pub github_app: GitHubAppTokenBroker,
    pub http_client: reqwest::Client,
}

impl GatewayState {
    pub fn from_config(config: PolicyConfig) -> Result<Self, ServerError> {
        let db = Database::open(&config.storage.sqlite_path)?;
        let secret_store = build_secret_store(&config.storage)?;
        let audit_key = get_or_create_hmac_key(secret_store.as_ref(), AUDIT_CHAIN_KEY_NAME)?;
        let approval_key = get_or_create_hmac_key(secret_store.as_ref(), APPROVAL_HMAC_KEY_NAME)?;
        let http_client = reqwest::Client::builder().build()?;

        let audit = AuditLog::new(db.clone(), audit_key);
        let sessions = SessionManager::new(
            db.clone(),
            audit.clone(),
            config.agents.allowed_types.clone(),
        );
        let policy = PolicyEngine::from_config(&config);
        let approvals = ApprovalService::new(
            db.clone(),
            audit.clone(),
            approval_key,
            config.approval.ttl_seconds,
        );
        let github_app = GitHubAppTokenBroker::new(
            db.clone(),
            secret_store.clone(),
            http_client.clone(),
            config.github.api_base_url.clone(),
            config.github.allowed_repo.clone(),
        );

        Ok(Self {
            config: Arc::new(config),
            db,
            secret_store,
            audit,
            sessions,
            policy,
            approvals,
            github_app,
            http_client,
        })
    }
}

async fn handle_health(State(state): State<GatewayState>) -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "allowed_repo": state.policy.allowed_repo(),
    }))
}

pub fn build_router(state: GatewayState) -> Router {
    Router::new()
        .route("/health", get(handle_health))
        .nest("/git", git_router())
        .nest("/mcp", mcp_router())
        .with_state(state)
}

pub async fn start_server(
    state: GatewayState,
) -> Result<(SocketAddr, JoinHandle<()>), ServerError> {
    let addr: SocketAddr = format!(
        "{}:{}",
        state.config.server.bind_addr, state.config.server.port
    )
    .parse()?;
    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;
    let app = build_router(state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((local_addr, handle))
}
