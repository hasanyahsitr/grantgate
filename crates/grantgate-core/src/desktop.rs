//! Desktop IPC controller and ephemeral `127.0.0.1` GitHub App Manifest listener.
//!
//! All control-plane business logic lives here inside `grantgate-core` so the Tauri
//! crate remains a thin `#[tauri::command]` bridge and agents can never reach control
//! endpoints over the agent-facing HTTP gateway.

use std::env;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use chrono::{DateTime, Utc};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, oneshot, Mutex};
use tokio::task::JoinHandle;

use crate::approval::{ApprovalError, ApprovalNotification, ApprovalRecord, ApprovalStatus};
use crate::audit::{
    AuditChannel, AuditDecision, AuditError, AuditRecordInput, ChainVerificationResult,
    VerificationStatus,
};
use crate::config::{ConfigError, PolicyConfig};
use crate::db::DbError;
use crate::github_app::{GitHubAppError, GitHubAppTokenBroker};
use crate::server::{GatewayState, ServerError};
use crate::session::{AgentSession, AgentType, SessionError};

pub const MANIFEST_FLOW_TIMEOUT_SECONDS: u64 = 300;
const DEFAULT_GITHUB_WEB_BASE_URL: &str = "https://github.com";

#[derive(Debug, Error)]
pub enum DesktopError {
    #[error("configuration error: {0}")]
    Config(#[from] ConfigError),
    #[error("server error: {0}")]
    Server(#[from] ServerError),
    #[error("database error: {0}")]
    Db(#[from] DbError),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("approval error: {0}")]
    Approval(#[from] ApprovalError),
    #[error("session error: {0}")]
    Session(#[from] SessionError),
    #[error("audit error: {0}")]
    Audit(#[from] AuditError),
    #[error("GitHub App error: {0}")]
    GitHubApp(#[from] GitHubAppError),
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayInfoDto {
    pub bind_url: String,
    pub allowed_repo: String,
}

/// Sanitized approval card DTO for React UI (`nonce` and `ticket_mac` are intentionally omitted).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalCardDto {
    pub approval_id: String,
    pub agent_session_id: String,
    pub agent_name: String,
    pub agent_type: String,
    pub repo: String,
    pub pr_number: i64,
    pub pr_title: String,
    pub target_branch: String,
    pub changed_files: i64,
    pub additions: i64,
    pub deletions: i64,
    pub head_sha: String,
    pub head_sha_short: String,
    pub status: ApprovalStatus,
    pub created_at: String,
    pub expires_at: String,
    pub remaining_seconds: i64,
}

/// Sanitized session summary DTO (`token_hash` and raw token are intentionally omitted).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSummaryDto {
    pub session_id: String,
    pub agent_type: String,
    pub display_name: String,
    pub allowed_repo: String,
    pub status: String,
    pub created_at: String,
    pub revoked_at: Option<String>,
    pub last_used_at: Option<String>,
}

/// Returned strictly once upon session creation so the user can copy the token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatedSessionDto {
    pub session: SessionSummaryDto,
    pub one_time_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEventDto {
    pub seq: i64,
    pub event_id: String,
    pub timestamp: String,
    pub agent_session_id: Option<String>,
    pub agent_type: Option<String>,
    pub channel: String,
    pub action: String,
    pub target_repo: Option<String>,
    pub decision: String,
    pub reason: String,
    pub verification_status: String,
    pub request_summary_json: String,
    pub verification_json: Option<String>,
    pub entry_hash_short: String,
}

/// Sanitized GitHub App setup status (never exposes raw `.pem` or tokens).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitHubSetupStatusDto {
    pub configured: bool,
    pub allowed_repo: String,
    pub app_id: Option<i64>,
    pub app_slug: Option<String>,
    pub installation_id: Option<i64>,
    pub key_storage_ref: Option<String>,
    pub updated_at: Option<String>,
    pub install_url: Option<String>,
    pub manifest_flow_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestFlowStartDto {
    pub start_url: String,
    pub callback_url: String,
    pub allowed_repo: String,
    pub expires_in_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestFlowEvent {
    pub status: String,
    pub setup: Option<GitHubSetupStatusDto>,
    pub error: Option<String>,
}

struct ActiveManifestHandle {
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl ActiveManifestHandle {
    fn stop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.task.abort();
    }
}

#[derive(Clone)]
struct ManifestServerState {
    gateway: GatewayState,
    expected_state: String,
    app_name: String,
    callback_url: String,
    github_web_base_url: String,
    consumed: Arc<AtomicBool>,
    shutdown_tx: Arc<std::sync::Mutex<Option<oneshot::Sender<()>>>>,
    setup_events_tx: broadcast::Sender<ManifestFlowEvent>,
}

fn short_prefix(value: &str, len: usize) -> String {
    value.chars().take(len).collect()
}

fn remaining_seconds_from(expires_at: &str) -> i64 {
    DateTime::parse_from_rfc3339(expires_at)
        .map(|dt| (dt.with_timezone(&Utc) - Utc::now()).num_seconds().max(0))
        .unwrap_or(0)
}

fn session_to_dto(s: AgentSession) -> SessionSummaryDto {
    SessionSummaryDto {
        session_id: s.session_id,
        agent_type: s.agent_type,
        display_name: s.display_name,
        allowed_repo: s.allowed_repo,
        status: match s.status {
            crate::session::SessionStatus::Active => "active".to_string(),
            crate::session::SessionStatus::Revoked => "revoked".to_string(),
        },
        created_at: s.created_at,
        revoked_at: s.revoked_at,
        last_used_at: s.last_used_at,
    }
}

fn approval_to_dto(rec: ApprovalRecord, agent_name: String, agent_type: String) -> ApprovalCardDto {
    let head_sha_short = short_prefix(&rec.head_sha, 8);
    let remaining_seconds = if rec.status == ApprovalStatus::Pending {
        remaining_seconds_from(&rec.expires_at)
    } else {
        0
    };
    ApprovalCardDto {
        approval_id: rec.approval_id,
        agent_session_id: rec.agent_session_id,
        agent_name,
        agent_type,
        repo: rec.repo,
        pr_number: rec.pr_number,
        pr_title: rec.pr_title,
        target_branch: rec.target_branch,
        changed_files: rec.changed_files,
        additions: rec.additions,
        deletions: rec.deletions,
        head_sha: rec.head_sha,
        head_sha_short,
        status: rec.status,
        created_at: rec.created_at,
        expires_at: rec.expires_at,
        remaining_seconds,
    }
}

fn escape_html_attr(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn constant_time_eq_str(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

fn build_setup_status_dto(
    gateway: &GatewayState,
    manifest_flow_active: bool,
) -> Result<GitHubSetupStatusDto, DesktopError> {
    let allowed_repo = gateway.policy.allowed_repo().to_string();
    let info = gateway.github_app.load_installation()?;
    if let Some(inst) = info {
        let install_url = Some(format!(
            "https://github.com/apps/{}/installations/new",
            inst.app_slug
        ));
        Ok(GitHubSetupStatusDto {
            configured: true,
            allowed_repo: inst.allowed_repo,
            app_id: Some(inst.app_id),
            app_slug: Some(inst.app_slug),
            installation_id: (inst.installation_id > 0).then_some(inst.installation_id),
            key_storage_ref: Some(inst.key_ref),
            updated_at: Some(inst.updated_at),
            install_url,
            manifest_flow_active,
        })
    } else {
        Ok(GitHubSetupStatusDto {
            configured: false,
            allowed_repo,
            app_id: None,
            app_slug: None,
            installation_id: None,
            key_storage_ref: None,
            updated_at: None,
            install_url: None,
            manifest_flow_active,
        })
    }
}

#[derive(Deserialize)]
struct ManifestStartQuery {
    state: Option<String>,
}

async fn handle_manifest_start(
    State(st): State<ManifestServerState>,
    Query(query): Query<ManifestStartQuery>,
) -> Response {
    let provided = query.state.as_deref().unwrap_or("");
    if !constant_time_eq_str(provided, &st.expected_state) {
        return (StatusCode::FORBIDDEN, "Invalid state verification").into_response();
    }
    let manifest = GitHubAppTokenBroker::build_manifest_json(&st.app_name, &st.callback_url);
    let manifest_escaped = escape_html_attr(&serde_json::to_string(&manifest).unwrap_or_default());
    let action_url = format!(
        "{}/settings/apps/new?state={}",
        st.github_web_base_url.trim_end_matches('/'),
        st.expected_state
    );
    let action_escaped = escape_html_attr(&action_url);
    Html(format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>GrantGate GitHub App Setup</title></head>
<body style="font-family:system-ui,sans-serif;background:#0f1115;color:#e6e9ef;padding:32px;">
<h1>GrantGate GitHub App Setup</h1>
<p>Redirecting to GitHub with single-repository least-privilege permissions…</p>
<form id="gg-manifest-form" action="{action_escaped}" method="post">
  <input type="hidden" name="manifest" value="{manifest_escaped}" />
  <button type="submit" style="padding:10px 16px;cursor:pointer;">Continue on GitHub</button>
</form>
<script>document.getElementById('gg-manifest-form').submit();</script>
</body></html>"#
    ))
    .into_response()
}

#[derive(Deserialize)]
struct ManifestCallbackQuery {
    code: Option<String>,
    state: Option<String>,
    installation_id: Option<i64>,
}

async fn handle_manifest_callback(
    State(st): State<ManifestServerState>,
    Query(query): Query<ManifestCallbackQuery>,
) -> Response {
    let provided_state = query.state.as_deref().unwrap_or("");
    if provided_state.is_empty() || !constant_time_eq_str(provided_state, &st.expected_state) {
        let _ = st.gateway.audit.append(AuditRecordInput {
            agent_session_id: None,
            agent_type: None,
            channel: AuditChannel::Setup,
            action: "github_app_manifest_callback".into(),
            target_repo: Some(st.gateway.policy.allowed_repo().to_string()),
            decision: AuditDecision::Deny,
            reason: "manifest_state_mismatch".into(),
            request_summary: json!({ "detail": "missing or mismatched OAuth/manifest state" }),
            verification_status: VerificationStatus::NotApplicable,
            verification: None,
        });
        return (StatusCode::FORBIDDEN, "Invalid or missing state parameter").into_response();
    }

    let Some(code) = query.code.as_deref().filter(|c| !c.trim().is_empty()) else {
        return (StatusCode::BAD_REQUEST, "Missing code parameter").into_response();
    };

    if st
        .consumed
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return (
            StatusCode::GONE,
            "Setup callback link has already been used",
        )
            .into_response();
    }

    let installation_id = query.installation_id.unwrap_or(0).max(0);
    let result = st
        .gateway
        .github_app
        .exchange_manifest_code(code.trim(), installation_id)
        .await;

    // Trigger immediate graceful shutdown of this ephemeral callback listener after returning.
    let shutdown_tx = st
        .shutdown_tx
        .lock()
        .ok()
        .and_then(|mut guard| guard.take());
    if let Some(tx) = shutdown_tx {
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            let _ = tx.send(());
        });
    }

    match result {
        Ok(res) => {
            let _ = st.gateway.audit.append(AuditRecordInput {
                agent_session_id: None,
                agent_type: None,
                channel: AuditChannel::Setup,
                action: "github_app_manifest_completed".into(),
                target_repo: Some(res.allowed_repo.clone()),
                decision: AuditDecision::Allow,
                reason: "github_app_configured".into(),
                request_summary: json!({
                    "app_id": res.app_id,
                    "app_slug": res.app_slug,
                    "installation_id": res.installation_id,
                }),
                verification_status: VerificationStatus::Verified,
                verification: None,
            });
            let status_dto = build_setup_status_dto(&st.gateway, false).ok();
            let _ = st.setup_events_tx.send(ManifestFlowEvent {
                status: "completed".into(),
                setup: status_dto,
                error: None,
            });
            Html(format!(
                r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Setup Complete</title></head>
<body style="font-family:system-ui,sans-serif;background:#0f1115;color:#e6e9ef;padding:32px;">
<h1>GrantGate GitHub App Saved</h1>
<p>App ID: <strong>{}</strong> ({}) — private key saved to secure local storage.</p>
<p>You can close this tab and return to the GrantGate desktop app.</p>
</body></html>"#,
                res.app_id,
                escape_html_attr(&res.app_slug)
            ))
            .into_response()
        }
        Err(err) => {
            let msg = err.to_string();
            let _ = st.gateway.audit.append(AuditRecordInput {
                agent_session_id: None,
                agent_type: None,
                channel: AuditChannel::Setup,
                action: "github_app_manifest_callback".into(),
                target_repo: Some(st.gateway.policy.allowed_repo().to_string()),
                decision: AuditDecision::Error,
                reason: "github_app_manifest_exchange_failed".into(),
                request_summary: json!({ "error": msg }),
                verification_status: VerificationStatus::NotApplicable,
                verification: None,
            });
            let _ = st.setup_events_tx.send(ManifestFlowEvent {
                status: "error".into(),
                setup: build_setup_status_dto(&st.gateway, false).ok(),
                error: Some(msg.clone()),
            });
            (
                StatusCode::BAD_GATEWAY,
                Html(format!(
                    r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Setup Failed</title></head>
<body style="font-family:system-ui,sans-serif;background:#0f1115;color:#e6e9ef;padding:32px;">
<h1>Setup Could Not Be Completed</h1>
<p>{}</p>
</body></html>"#,
                    escape_html_attr(&msg)
                )),
            )
                .into_response()
        }
    }
}

#[derive(Clone)]
pub struct DesktopController {
    gateway: GatewayState,
    active_manifest: Arc<Mutex<Option<ActiveManifestHandle>>>,
    setup_events_tx: broadcast::Sender<ManifestFlowEvent>,
}

impl DesktopController {
    pub fn new(gateway: GatewayState) -> Self {
        let (setup_events_tx, _) = broadcast::channel(16);
        Self {
            gateway,
            active_manifest: Arc::new(Mutex::new(None)),
            setup_events_tx,
        }
    }

    pub fn from_default_or_env() -> Result<Self, DesktopError> {
        let config_path = env::var("GRANTGATE_CONFIG")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                let candidates = ["policy.toml", "../../policy.toml", "policy.example.toml"];
                candidates
                    .iter()
                    .map(PathBuf::from)
                    .find(|p| Path::new(p).exists())
            });

        let config = if let Some(path) = config_path {
            PolicyConfig::from_file(path)?
        } else {
            PolicyConfig::from_toml_str(include_str!("../../../policy.example.toml"))?
        };
        let gateway = GatewayState::from_config(config)?;
        Ok(Self::new(gateway))
    }

    pub fn gateway(&self) -> &GatewayState {
        &self.gateway
    }

    pub fn gateway_info(&self, bind_url: &str) -> GatewayInfoDto {
        GatewayInfoDto {
            bind_url: bind_url.to_string(),
            allowed_repo: self.gateway.policy.allowed_repo().to_string(),
        }
    }

    pub fn subscribe_approvals(&self) -> broadcast::Receiver<ApprovalNotification> {
        self.gateway.approvals.subscribe()
    }

    pub fn subscribe_setup(&self) -> broadcast::Receiver<ManifestFlowEvent> {
        self.setup_events_tx.subscribe()
    }

    pub fn list_pending_approvals(&self) -> Result<Vec<ApprovalCardDto>, DesktopError> {
        let _ = self.gateway.approvals.expire_stale_approvals()?;
        let pending = self
            .gateway
            .approvals
            .list_approvals(Some(ApprovalStatus::Pending))?;
        let sessions = self.gateway.sessions.list_sessions()?;
        let mut cards = Vec::with_capacity(pending.len());
        for rec in pending {
            let (agent_name, agent_type) = sessions
                .iter()
                .find(|s| s.session_id == rec.agent_session_id)
                .map(|s| (s.display_name.clone(), s.agent_type.clone()))
                .unwrap_or_else(|| ("Unknown Agent".to_string(), "unknown".to_string()));
            cards.push(approval_to_dto(rec, agent_name, agent_type));
        }
        Ok(cards)
    }

    pub fn decide_approval(
        &self,
        approval_id: &str,
        approve: bool,
    ) -> Result<ApprovalCardDto, DesktopError> {
        let updated = self
            .gateway
            .approvals
            .decide_approval(approval_id, approve)?;
        let sessions = self.gateway.sessions.list_sessions()?;
        let (agent_name, agent_type) = sessions
            .iter()
            .find(|s| s.session_id == updated.agent_session_id)
            .map(|s| (s.display_name.clone(), s.agent_type.clone()))
            .unwrap_or_else(|| ("Unknown Agent".to_string(), "unknown".to_string()));
        Ok(approval_to_dto(updated, agent_name, agent_type))
    }

    pub fn list_sessions(&self) -> Result<Vec<SessionSummaryDto>, DesktopError> {
        let list = self.gateway.sessions.list_sessions()?;
        Ok(list.into_iter().map(session_to_dto).collect())
    }

    pub fn create_session(
        &self,
        agent_type: &str,
        display_name: &str,
    ) -> Result<CreatedSessionDto, DesktopError> {
        self.create_session_for_repo(agent_type, display_name, self.gateway.policy.allowed_repo())
    }

    pub fn create_session_for_repo(
        &self,
        agent_type: &str,
        display_name: &str,
        repo: &str,
    ) -> Result<CreatedSessionDto, DesktopError> {
        let allowed_repo = self.gateway.checked_repository(repo)?;
        let parsed = match agent_type.trim() {
            "codex" => AgentType::Codex,
            "claude-code" => AgentType::ClaudeCode,
            "antigravity" => AgentType::Antigravity,
            other => {
                return Err(DesktopError::InvalidArgument(format!(
                    "unsupported agent type '{other}' (expected codex, claude-code or antigravity)"
                )));
            }
        };
        let label = if display_name.trim().is_empty() {
            match parsed {
                AgentType::Codex => "Codex Session",
                AgentType::ClaudeCode => "Claude Code Session",
                AgentType::Antigravity => "Antigravity Session",
            }
        } else {
            display_name.trim()
        };
        let issued = self
            .gateway
            .sessions
            .create_session(parsed, label, &allowed_repo)?;
        Ok(CreatedSessionDto {
            session: session_to_dto(issued.session),
            one_time_token: issued.token.expose().to_string(),
        })
    }

    pub fn revoke_session(&self, session_id: &str) -> Result<bool, DesktopError> {
        Ok(self.gateway.sessions.revoke_session(session_id)?)
    }

    pub fn list_audit_events(&self, limit: usize) -> Result<Vec<AuditEventDto>, DesktopError> {
        let bounded = limit.clamp(1, 500);
        let events = self.gateway.audit.list_events(bounded)?;
        Ok(events
            .into_iter()
            .map(|ev| {
                let entry_hash_short = short_prefix(&ev.entry_hash, 12);
                AuditEventDto {
                    seq: ev.seq,
                    event_id: ev.event_id,
                    timestamp: ev.timestamp,
                    agent_session_id: ev.agent_session_id,
                    agent_type: ev.agent_type,
                    channel: ev.channel,
                    action: ev.action,
                    target_repo: ev.target_repo,
                    decision: ev.decision,
                    reason: ev.reason,
                    verification_status: ev.verification_status,
                    request_summary_json: ev.request_summary_json,
                    verification_json: ev.verification_json,
                    entry_hash_short,
                }
            })
            .collect())
    }

    pub fn verify_audit_chain(&self) -> Result<ChainVerificationResult, DesktopError> {
        Ok(self.gateway.audit.verify_chain()?)
    }

    pub async fn get_github_setup_status(&self) -> Result<GitHubSetupStatusDto, DesktopError> {
        let active = {
            let guard = self.active_manifest.lock().await;
            guard.as_ref().is_some_and(|h| !h.task.is_finished())
        };
        build_setup_status_dto(&self.gateway, active)
    }

    pub async fn set_github_installation_id(
        &self,
        installation_id: i64,
    ) -> Result<GitHubSetupStatusDto, DesktopError> {
        if installation_id <= 0 {
            return Err(DesktopError::InvalidArgument(
                "installation_id must be a positive integer".into(),
            ));
        }
        let info = self
            .gateway
            .github_app
            .update_installation_id(installation_id)
            .await?;
        let _ = self.gateway.audit.append(AuditRecordInput {
            agent_session_id: None,
            agent_type: None,
            channel: AuditChannel::Setup,
            action: "github_installation_bound".into(),
            target_repo: Some(info.allowed_repo.clone()),
            decision: AuditDecision::Allow,
            reason: "installation_id_updated".into(),
            request_summary: json!({
                "app_id": info.app_id,
                "installation_id": info.installation_id,
            }),
            verification_status: VerificationStatus::Verified,
            verification: None,
        });
        let dto = self.get_github_setup_status().await?;
        let _ = self.setup_events_tx.send(ManifestFlowEvent {
            status: "updated".into(),
            setup: Some(dto.clone()),
            error: None,
        });
        Ok(dto)
    }

    /// Starts an ephemeral, `state`-verified, one-shot `127.0.0.1:0` Manifest callback server.
    pub async fn start_github_app_manifest(
        &self,
        app_name: Option<String>,
        github_web_base_url: Option<String>,
    ) -> Result<ManifestFlowStartDto, DesktopError> {
        // Cancel any previously active listener before opening a fresh one.
        if let Some(mut prev) = self.active_manifest.lock().await.take() {
            prev.stop();
        }

        let mut state_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut state_bytes);
        let expected_state = hex::encode(state_bytes);

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let start_url = format!("http://{addr}/start?state={expected_state}");
        let callback_url = format!("http://{addr}/callback");
        let name = app_name
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "grantgate-local".to_string());
        let web_base = github_web_base_url
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_GITHUB_WEB_BASE_URL.to_string());

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let shared_shutdown = Arc::new(std::sync::Mutex::new(Some(shutdown_tx)));
        let (abort_tx, mut abort_rx) = oneshot::channel::<()>();

        let state = ManifestServerState {
            gateway: self.gateway.clone(),
            expected_state,
            app_name: name,
            callback_url: callback_url.clone(),
            github_web_base_url: web_base,
            consumed: Arc::new(AtomicBool::new(false)),
            shutdown_tx: shared_shutdown,
            setup_events_tx: self.setup_events_tx.clone(),
        };

        let router = Router::new()
            .route("/start", get(handle_manifest_start))
            .route("/callback", get(handle_manifest_callback))
            .with_state(state);

        let active_ref = self.active_manifest.clone();
        let setup_tx = self.setup_events_tx.clone();
        let gw_clone = self.gateway.clone();
        let task = tokio::spawn(async move {
            let server = axum::serve(listener, router).with_graceful_shutdown(async move {
                tokio::select! {
                    _ = shutdown_rx => {},
                    _ = &mut abort_rx => {},
                    _ = tokio::time::sleep(Duration::from_secs(MANIFEST_FLOW_TIMEOUT_SECONDS)) => {},
                }
            });
            let _ = server.await;
            let mut guard = active_ref.lock().await;
            if guard.as_ref().is_some_and(|h| h.task.is_finished()) {
                *guard = None;
            }
            drop(guard);
            let _ = setup_tx.send(ManifestFlowEvent {
                status: "closed".into(),
                setup: build_setup_status_dto(&gw_clone, false).ok(),
                error: None,
            });
        });

        *self.active_manifest.lock().await = Some(ActiveManifestHandle {
            shutdown_tx: Some(abort_tx),
            task,
        });

        let dto = self.get_github_setup_status().await?;
        let _ = self.setup_events_tx.send(ManifestFlowEvent {
            status: "started".into(),
            setup: Some(dto),
            error: None,
        });

        Ok(ManifestFlowStartDto {
            start_url,
            callback_url,
            allowed_repo: self.gateway.policy.allowed_repo().to_string(),
            expires_in_seconds: MANIFEST_FLOW_TIMEOUT_SECONDS,
        })
    }
}
