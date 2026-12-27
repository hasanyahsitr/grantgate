//! Per-agent session lifecycle (`codex`, `claude-code`) with instant revocation.

use axum::http::HeaderMap;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::audit::{
    AuditChannel, AuditDecision, AuditError, AuditLog, AuditRecordInput, VerificationStatus,
};
use crate::config::{normalize_repo, ConfigError};
use crate::db::{now_utc_ts, Database, DbError};
use crate::secrets::SecretString;

#[derive(Debug, Error)]
pub enum SessionError {
    #[error("agent type '{0}' is not allowed by policy")]
    AgentTypeNotAllowed(String),
    #[error("config error: {0}")]
    Config(#[from] ConfigError),
    #[error("database error: {0}")]
    Db(#[from] DbError),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("audit error: {0}")]
    Audit(#[from] AuditError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentType {
    #[serde(rename = "codex")]
    Codex,
    #[serde(rename = "claude-code")]
    ClaudeCode,
    #[serde(rename = "antigravity")]
    Antigravity,
}

impl AgentType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::ClaudeCode => "claude-code",
            Self::Antigravity => "antigravity",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    Active,
    Revoked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSession {
    pub session_id: String,
    pub agent_type: String,
    pub display_name: String,
    pub allowed_repo: String,
    pub status: SessionStatus,
    pub created_at: String,
    pub revoked_at: Option<String>,
    pub last_used_at: Option<String>,
}

pub struct IssuedSession {
    pub session: AgentSession,
    pub token: SecretString,
}

#[derive(Debug, Clone)]
pub enum AuthOutcome {
    Active(AgentSession),
    Revoked(AgentSession),
    Invalid,
}

pub fn hash_session_token(raw_token: &str) -> String {
    let digest = Sha256::digest(raw_token.as_bytes());
    hex::encode(digest)
}

/// Extracts an agent session token from `Authorization: Bearer <token>` or
/// `Authorization: Basic base64(user:<token>)` (Git Smart HTTP).
pub fn extract_agent_token(headers: &HeaderMap) -> Option<String> {
    let auth = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    if let Some(bearer) = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
    {
        let token = bearer.trim();
        return (!token.is_empty()).then(|| token.to_string());
    }
    if let Some(basic) = auth
        .strip_prefix("Basic ")
        .or_else(|| auth.strip_prefix("basic "))
    {
        let decoded = BASE64.decode(basic.trim()).ok()?;
        let text = String::from_utf8(decoded).ok()?;
        let (user, pass) = text.split_once(':')?;
        let candidate = if !pass.is_empty() { pass } else { user };
        let token = candidate.trim();
        return (!token.is_empty()).then(|| token.to_string());
    }
    None
}

#[derive(Clone)]
pub struct SessionManager {
    db: Database,
    audit: AuditLog,
    allowed_types: Vec<String>,
}

impl SessionManager {
    pub fn new(db: Database, audit: AuditLog, allowed_types: Vec<String>) -> Self {
        Self {
            db,
            audit,
            allowed_types,
        }
    }

    pub fn create_session(
        &self,
        agent_type: AgentType,
        display_name: &str,
        allowed_repo: &str,
    ) -> Result<IssuedSession, SessionError> {
        self.issue(agent_type, display_name, allowed_repo, None)
    }

    pub(crate) fn issue(
        &self,
        agent_type: AgentType,
        display_name: &str,
        allowed_repo: &str,
        launch: Option<bool>,
    ) -> Result<IssuedSession, SessionError> {
        let agent_str = agent_type.as_str();
        if !self.allowed_types.iter().any(|t| t == agent_str) {
            return Err(SessionError::AgentTypeNotAllowed(agent_str.to_string()));
        }
        let repo = normalize_repo(allowed_repo)?;
        let session_id = Uuid::new_v4().to_string();
        let mut raw_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut raw_bytes);
        let raw_token = format!("gg_{}", hex::encode(raw_bytes));
        let token_hash = hash_session_token(&raw_token);
        let created_at = now_utc_ts();

        let mut db = self.db.connect()?;
        let conn = db.transaction()?;
        conn.execute(
            "INSERT INTO agent_sessions (
                session_id, agent_type, display_name, token_hash, allowed_repo, status, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, 'active', ?6)",
            params![
                session_id,
                agent_str,
                display_name,
                token_hash,
                repo,
                created_at
            ],
        )?;

        if let Some(read_only) = launch {
            conn.execute("INSERT INTO launch_leases(session_id,read_only,expires) VALUES(?1,?2,unixepoch()+900)",params![session_id,read_only])?;
        }
        conn.commit()?;
        self.audit.append(AuditRecordInput {
            agent_session_id: Some(session_id.clone()),
            agent_type: Some(agent_str.to_string()),
            channel: AuditChannel::Session,
            action: "session_created".to_string(),
            target_repo: Some(repo.clone()),
            decision: AuditDecision::Allow,
            reason: "session_created".to_string(),
            request_summary: serde_json::json!({
                "display_name": display_name,
                "launch_read_only": launch,
                "agent_type": agent_str,
            }),
            verification_status: VerificationStatus::NotApplicable,
            verification: None,
        })?;

        Ok(IssuedSession {
            session: AgentSession {
                session_id,
                agent_type: agent_str.to_string(),
                display_name: display_name.to_string(),
                allowed_repo: repo,
                status: SessionStatus::Active,
                created_at,
                revoked_at: None,
                last_used_at: None,
            },
            token: SecretString::new(raw_token),
        })
    }

    pub fn authenticate(&self, raw_token: &str) -> Result<AuthOutcome, SessionError> {
        let hash = hash_session_token(raw_token);
        let conn = self.db.connect()?;
        let row = conn
            .query_row(
                "SELECT session_id, agent_type, display_name, allowed_repo, status,
                        created_at, revoked_at, last_used_at
                 FROM agent_sessions
                 WHERE token_hash = ?1",
                params![hash],
                |r| {
                    let status_str: String = r.get(4)?;
                    let status = if status_str == "active" {
                        SessionStatus::Active
                    } else {
                        SessionStatus::Revoked
                    };
                    Ok(AgentSession {
                        session_id: r.get(0)?,
                        agent_type: r.get(1)?,
                        display_name: r.get(2)?,
                        allowed_repo: r.get(3)?,
                        status,
                        created_at: r.get(5)?,
                        revoked_at: r.get(6)?,
                        last_used_at: r.get(7)?,
                    })
                },
            )
            .optional()?;

        match row {
            None => Ok(AuthOutcome::Invalid),
            Some(session) if session.status == SessionStatus::Revoked => {
                Ok(AuthOutcome::Revoked(session))
            }
            Some(mut session) => {
                let ts = now_utc_ts();
                conn.execute(
                    "UPDATE agent_sessions SET last_used_at = ?1 WHERE session_id = ?2",
                    params![ts, session.session_id],
                )?;
                session.last_used_at = Some(ts);
                Ok(AuthOutcome::Active(session))
            }
        }
    }

    pub fn is_session_active(&self, session_id: &str) -> Result<bool, SessionError> {
        let conn = self.db.connect()?;
        let status: Option<String> = conn
            .query_row(
                "SELECT status FROM agent_sessions WHERE session_id = ?1 AND NOT EXISTS (SELECT 1 FROM launch_leases WHERE session_id=?1 AND expires<=unixepoch())",
                params![session_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(status.as_deref() == Some("active"))
    }

    pub fn revoke_session(&self, session_id: &str) -> Result<bool, SessionError> {
        self.end_session(session_id, "revoked_by_user")
    }

    pub(crate) fn end_session(&self, session_id: &str, reason: &str) -> Result<bool, SessionError> {
        let ts = now_utc_ts();
        let conn = self.db.connect()?;
        let meta: Option<(String, String)> = conn
            .query_row(
                "SELECT agent_type, allowed_repo FROM agent_sessions WHERE session_id = ?1",
                params![session_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let affected = conn.execute(
            "UPDATE agent_sessions
             SET status = 'revoked', revoked_at = ?1
             WHERE session_id = ?2 AND status = 'active'",
            params![ts, session_id],
        )?;
        if affected == 1 {
            let (agent_type, repo) = meta.unwrap_or_default();
            self.audit.append(AuditRecordInput {
                agent_session_id: Some(session_id.to_string()),
                agent_type: Some(agent_type),
                channel: AuditChannel::Session,
                action: "session_revoked".to_string(),
                target_repo: Some(repo),
                decision: AuditDecision::Revoked,
                reason: reason.to_string(),
                request_summary: serde_json::json!({ "session_id": session_id }),
                verification_status: VerificationStatus::NotApplicable,
                verification: None,
            })?;
            return Ok(true);
        }
        Ok(false)
    }

    pub fn list_sessions(&self) -> Result<Vec<AgentSession>, SessionError> {
        self.db.connect()?.execute("UPDATE agent_sessions SET status='revoked',revoked_at=?1 WHERE status='active' AND session_id IN (SELECT session_id FROM launch_leases WHERE expires<=unixepoch())",[now_utc_ts()])?;
        let conn = self.db.connect()?;
        let mut stmt = conn.prepare(
            "SELECT session_id, agent_type, display_name, allowed_repo, status,
                    created_at, revoked_at, last_used_at
             FROM agent_sessions
             ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            let status_str: String = r.get(4)?;
            let status = if status_str == "active" {
                SessionStatus::Active
            } else {
                SessionStatus::Revoked
            };
            Ok(AgentSession {
                session_id: r.get(0)?,
                agent_type: r.get(1)?,
                display_name: r.get(2)?,
                allowed_repo: r.get(3)?,
                status,
                created_at: r.get(5)?,
                revoked_at: r.get(6)?,
                last_used_at: r.get(7)?,
            })
        })?;
        let mut list = Vec::new();
        for row in rows {
            list.push(row?);
        }
        Ok(list)
    }
}
