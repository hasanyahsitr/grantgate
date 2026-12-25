//! Hash-chained SQLite audit log and post-action verification recorder.

use hmac::{Hmac, Mac};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::db::{now_utc_ts, Database, DbError};

type HmacSha256 = Hmac<Sha256>;

pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

const SECRET_MARKERS: &[&str] = &[
    "ghs_",
    "ghp_",
    "ghu_",
    "ag_",
    "BEGIN PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
];

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("database error: {0}")]
    Db(#[from] DbError),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("audit write lock poisoned")]
    LockPoisoned,
    #[error("hmac error")]
    Hmac,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditChannel {
    Git,
    Mcp,
    Approval,
    Session,
    Setup,
    System,
}

impl AuditChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Git => "git",
            Self::Mcp => "mcp",
            Self::Approval => "approval",
            Self::Session => "session",
            Self::Setup => "setup",
            Self::System => "system",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditDecision {
    Allow,
    Deny,
    PendingApproval,
    Approved,
    Revoked,
    Error,
}

impl AuditDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::PendingApproval => "pending_approval",
            Self::Approved => "approved",
            Self::Revoked => "revoked",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationStatus {
    Verified,
    Mismatch,
    NotApplicable,
}

impl VerificationStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Mismatch => "mismatch",
            Self::NotApplicable => "not_applicable",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuditRecordInput {
    pub agent_session_id: Option<String>,
    pub agent_type: Option<String>,
    pub channel: AuditChannel,
    pub action: String,
    pub target_repo: Option<String>,
    pub decision: AuditDecision,
    pub reason: String,
    pub request_summary: serde_json::Value,
    pub verification_status: VerificationStatus,
    pub verification: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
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
    pub request_summary_json: String,
    pub verification_status: String,
    pub verification_json: Option<String>,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainVerificationResult {
    pub valid: bool,
    pub checked_events: usize,
    pub first_broken_seq: Option<i64>,
    pub error_detail: Option<String>,
}

fn scrub_value(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(s) => {
            if SECRET_MARKERS.iter().any(|marker| s.contains(marker)) {
                *s = "[REDACTED]".to_string();
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                scrub_value(item);
            }
        }
        serde_json::Value::Object(map) => {
            for val in map.values_mut() {
                scrub_value(val);
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_entry_hash(
    key: &[u8; 32],
    prev_hash: &str,
    event_id: &str,
    timestamp: &str,
    agent_session_id: Option<&str>,
    agent_type: Option<&str>,
    channel: &str,
    action: &str,
    target_repo: Option<&str>,
    decision: &str,
    reason: &str,
    request_summary_json: &str,
    verification_status: &str,
    verification_json: Option<&str>,
) -> Result<String, AuditError> {
    let canonical = serde_json::to_vec(&serde_json::json!([
        "agentgate-audit-v1",
        prev_hash,
        event_id,
        timestamp,
        agent_session_id,
        agent_type,
        channel,
        action,
        target_repo,
        decision,
        reason,
        request_summary_json,
        verification_status,
        verification_json,
    ]))?;
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| AuditError::Hmac)?;
    mac.update(&canonical);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

#[derive(Clone)]
pub struct AuditLog {
    db: Database,
    chain_key: Zeroizing<[u8; 32]>,
}

impl AuditLog {
    pub fn new(db: Database, chain_key: Zeroizing<[u8; 32]>) -> Self {
        Self { db, chain_key }
    }

    pub fn append(&self, mut input: AuditRecordInput) -> Result<AuditEvent, AuditError> {
        let _guard = self
            .db
            .audit_write_lock()
            .lock()
            .map_err(|_| AuditError::LockPoisoned)?;

        scrub_value(&mut input.request_summary);
        if let Some(ref mut v) = input.verification {
            scrub_value(v);
        }

        let request_summary_json = serde_json::to_string(&input.request_summary)?;
        let verification_json = input
            .verification
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;

        let event_id = Uuid::new_v4().to_string();
        let timestamp = now_utc_ts();
        let channel = input.channel.as_str().to_string();
        let decision = input.decision.as_str().to_string();
        let verification_status = input.verification_status.as_str().to_string();

        let mut conn = self.db.connect()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let prev_hash: String = tx
            .query_row(
                "SELECT entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or_else(|| GENESIS_PREV_HASH.to_string());

        let entry_hash = compute_entry_hash(
            &self.chain_key,
            &prev_hash,
            &event_id,
            &timestamp,
            input.agent_session_id.as_deref(),
            input.agent_type.as_deref(),
            &channel,
            &input.action,
            input.target_repo.as_deref(),
            &decision,
            &input.reason,
            &request_summary_json,
            &verification_status,
            verification_json.as_deref(),
        )?;

        tx.execute(
            "INSERT INTO audit_events (
                event_id, timestamp, agent_session_id, agent_type, channel, action,
                target_repo, decision, reason, request_summary_json,
                verification_status, verification_json, prev_hash, entry_hash
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                event_id,
                timestamp,
                input.agent_session_id,
                input.agent_type,
                channel,
                input.action,
                input.target_repo,
                decision,
                input.reason,
                request_summary_json,
                verification_status,
                verification_json,
                prev_hash,
                entry_hash,
            ],
        )?;
        let seq = tx.last_insert_rowid();
        tx.commit()?;

        Ok(AuditEvent {
            seq,
            event_id,
            timestamp,
            agent_session_id: input.agent_session_id,
            agent_type: input.agent_type,
            channel,
            action: input.action,
            target_repo: input.target_repo,
            decision,
            reason: input.reason,
            request_summary_json,
            verification_status,
            verification_json,
            prev_hash,
            entry_hash,
        })
    }

    pub fn verify_chain(&self) -> Result<ChainVerificationResult, AuditError> {
        let conn = self.db.connect()?;
        let mut stmt = conn.prepare(
            "SELECT seq, event_id, timestamp, agent_session_id, agent_type, channel, action,
                    target_repo, decision, reason, request_summary_json,
                    verification_status, verification_json, prev_hash, entry_hash
             FROM audit_events
             ORDER BY seq ASC",
        )?;

        let rows = stmt.query_map([], |row| {
            Ok(AuditEvent {
                seq: row.get(0)?,
                event_id: row.get(1)?,
                timestamp: row.get(2)?,
                agent_session_id: row.get(3)?,
                agent_type: row.get(4)?,
                channel: row.get(5)?,
                action: row.get(6)?,
                target_repo: row.get(7)?,
                decision: row.get(8)?,
                reason: row.get(9)?,
                request_summary_json: row.get(10)?,
                verification_status: row.get(11)?,
                verification_json: row.get(12)?,
                prev_hash: row.get(13)?,
                entry_hash: row.get(14)?,
            })
        })?;

        let mut expected_prev = GENESIS_PREV_HASH.to_string();
        let mut checked = 0usize;

        for row in rows {
            let ev = row?;
            checked += 1;
            if ev.prev_hash != expected_prev {
                return Ok(ChainVerificationResult {
                    valid: false,
                    checked_events: checked,
                    first_broken_seq: Some(ev.seq),
                    error_detail: Some(format!("prev_hash mismatch at seq {}", ev.seq)),
                });
            }
            let recomputed = compute_entry_hash(
                &self.chain_key,
                &ev.prev_hash,
                &ev.event_id,
                &ev.timestamp,
                ev.agent_session_id.as_deref(),
                ev.agent_type.as_deref(),
                &ev.channel,
                &ev.action,
                ev.target_repo.as_deref(),
                &ev.decision,
                &ev.reason,
                &ev.request_summary_json,
                &ev.verification_status,
                ev.verification_json.as_deref(),
            )?;
            let matches: bool = recomputed.as_bytes().ct_eq(ev.entry_hash.as_bytes()).into();
            if !matches {
                return Ok(ChainVerificationResult {
                    valid: false,
                    checked_events: checked,
                    first_broken_seq: Some(ev.seq),
                    error_detail: Some(format!("entry_hash mismatch at seq {}", ev.seq)),
                });
            }
            expected_prev = ev.entry_hash;
        }

        Ok(ChainVerificationResult {
            valid: true,
            checked_events: checked,
            first_broken_seq: None,
            error_detail: None,
        })
    }

    pub fn list_events(&self, limit: usize) -> Result<Vec<AuditEvent>, AuditError> {
        let conn = self.db.connect()?;
        let mut stmt = conn.prepare(
            "SELECT seq, event_id, timestamp, agent_session_id, agent_type, channel, action,
                    target_repo, decision, reason, request_summary_json,
                    verification_status, verification_json, prev_hash, entry_hash
             FROM audit_events
             ORDER BY seq DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(AuditEvent {
                seq: row.get(0)?,
                event_id: row.get(1)?,
                timestamp: row.get(2)?,
                agent_session_id: row.get(3)?,
                agent_type: row.get(4)?,
                channel: row.get(5)?,
                action: row.get(6)?,
                target_repo: row.get(7)?,
                decision: row.get(8)?,
                reason: row.get(9)?,
                request_summary_json: row.get(10)?,
                verification_status: row.get(11)?,
                verification_json: row.get(12)?,
                prev_hash: row.get(13)?,
                entry_hash: row.get(14)?,
            })
        })?;
        let mut events = Vec::new();
        for row in rows {
            events.push(row?);
        }
        Ok(events)
    }
}
