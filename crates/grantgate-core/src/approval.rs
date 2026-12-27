//! Cryptographically bound, single-use human approval tickets.

use chrono::{Duration, Utc};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::sync::broadcast;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::audit::{
    AuditChannel, AuditDecision, AuditError, AuditLog, AuditRecordInput, VerificationStatus,
};
use crate::config::normalize_repo;
use crate::db::{format_utc_ts, now_utc_ts, Database, DbError};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum ApprovalError {
    #[error("approval field contains forbidden newline characters")]
    InvalidField,
    #[error("approval not found")]
    NotFound,
    #[error("approval ticket MAC is invalid")]
    InvalidMac,
    #[error("approval ticket binding mismatch: {0}")]
    BindingMismatch(String),
    #[error("PR head_sha changed after approval (expected {expected}, live {live})")]
    HeadShaChanged { expected: String, live: String },
    #[error("approval ticket already consumed")]
    AlreadyConsumed,
    #[error("approval ticket expired")]
    Expired,
    #[error("approval ticket denied")]
    Denied,
    #[error("approval ticket is still pending human decision")]
    StillPending,
    #[error("invalid repository: {0}")]
    InvalidRepo(String),
    #[error("database error: {0}")]
    Db(#[from] DbError),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("audit error: {0}")]
    Audit(#[from] AuditError),
}

impl ApprovalError {
    pub fn reason_code(&self) -> &'static str {
        match self {
            Self::InvalidField => "approval_invalid_field",
            Self::NotFound => "approval_not_found",
            Self::InvalidMac => "approval_mac_invalid",
            Self::BindingMismatch(_) | Self::InvalidRepo(_) => "approval_binding_mismatch",
            Self::HeadShaChanged { .. } => "approval_head_sha_changed",
            Self::AlreadyConsumed => "approval_already_consumed",
            Self::Expired => "approval_expired",
            Self::Denied => "approval_denied",
            Self::StillPending => "approval_still_pending",
            Self::Db(_) | Self::Sqlite(_) | Self::Audit(_) => "approval_internal_error",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    Expired,
    Consumed,
}

impl ApprovalStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Consumed => "consumed",
        }
    }

    pub fn from_db(s: &str) -> Self {
        match s {
            "approved" => Self::Approved,
            "denied" => Self::Denied,
            "expired" => Self::Expired,
            "consumed" => Self::Consumed,
            _ => Self::Pending,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRecord {
    pub approval_id: String,
    pub nonce: String,
    pub agent_session_id: String,
    pub tool_name: String,
    pub repo: String,
    pub pr_number: i64,
    pub head_sha: String,
    pub target_branch: String,
    pub pr_title: String,
    pub changed_files: i64,
    pub additions: i64,
    pub deletions: i64,
    pub ticket_mac: String,
    pub status: ApprovalStatus,
    pub created_at: String,
    pub expires_at: String,
    pub decided_at: Option<String>,
    pub consumed_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ApprovalBinding<'a> {
    pub approval_id: &'a str,
    pub nonce: &'a str,
    pub agent_session_id: &'a str,
    pub tool_name: &'a str,
    pub repo: &'a str,
    pub pr_number: i64,
    pub head_sha: &'a str,
    pub expires_at: &'a str,
}

#[derive(Debug, Clone)]
pub struct CreateApprovalRequest {
    pub agent_session_id: String,
    pub agent_type: String,
    pub tool_name: String,
    pub repo: String,
    pub pr_number: i64,
    pub head_sha: String,
    pub target_branch: String,
    pub pr_title: String,
    pub changed_files: i64,
    pub additions: i64,
    pub deletions: i64,
    pub ttl_seconds: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct ConsumeApprovalParams {
    pub approval_id: String,
    pub agent_session_id: String,
    pub tool_name: String,
    pub repo: String,
    pub pr_number: i64,
    pub requested_head_sha: Option<String>,
    pub live_head_sha: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalNotification {
    pub approval_id: String,
    pub status: ApprovalStatus,
}

fn ensure_no_newline(field: &str) -> Result<(), ApprovalError> {
    if field.contains('\n') || field.contains('\r') {
        return Err(ApprovalError::InvalidField);
    }
    Ok(())
}

/// Computes canonical HMAC-SHA256 (`grantgate-approval-v1`) binding all 8 ticket fields.
pub fn compute_ticket_mac(
    key: &[u8; 32],
    binding: &ApprovalBinding<'_>,
) -> Result<String, ApprovalError> {
    ensure_no_newline(binding.approval_id)?;
    ensure_no_newline(binding.nonce)?;
    ensure_no_newline(binding.agent_session_id)?;
    ensure_no_newline(binding.tool_name)?;
    ensure_no_newline(binding.repo)?;
    ensure_no_newline(binding.head_sha)?;
    ensure_no_newline(binding.expires_at)?;

    let canonical = format!(
        "grantgate-approval-v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        binding.approval_id,
        binding.nonce,
        binding.agent_session_id,
        binding.tool_name,
        binding.repo,
        binding.pr_number,
        binding.head_sha,
        binding.expires_at
    );
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| ApprovalError::InvalidMac)?;
    mac.update(canonical.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

pub fn verify_ticket_mac(
    key: &[u8; 32],
    binding: &ApprovalBinding<'_>,
    expected_mac: &str,
) -> Result<bool, ApprovalError> {
    let computed = compute_ticket_mac(key, binding)?;
    Ok(computed.as_bytes().ct_eq(expected_mac.as_bytes()).into())
}

fn map_approval_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ApprovalRecord> {
    let status_str: String = row.get(13)?;
    Ok(ApprovalRecord {
        approval_id: row.get(0)?,
        nonce: row.get(1)?,
        agent_session_id: row.get(2)?,
        tool_name: row.get(3)?,
        repo: row.get(4)?,
        pr_number: row.get(5)?,
        head_sha: row.get(6)?,
        target_branch: row.get(7)?,
        pr_title: row.get(8)?,
        changed_files: row.get(9)?,
        additions: row.get(10)?,
        deletions: row.get(11)?,
        ticket_mac: row.get(12)?,
        status: ApprovalStatus::from_db(&status_str),
        created_at: row.get(14)?,
        expires_at: row.get(15)?,
        decided_at: row.get(16)?,
        consumed_at: row.get(17)?,
    })
}

#[derive(Clone)]
pub struct ApprovalService {
    db: Database,
    audit: AuditLog,
    hmac_key: Zeroizing<[u8; 32]>,
    default_ttl_seconds: u64,
    events_tx: broadcast::Sender<ApprovalNotification>,
}

impl ApprovalService {
    pub fn new(
        db: Database,
        audit: AuditLog,
        hmac_key: Zeroizing<[u8; 32]>,
        default_ttl_seconds: u64,
    ) -> Self {
        let (events_tx, _) = broadcast::channel(64);
        Self {
            db,
            audit,
            hmac_key,
            default_ttl_seconds,
            events_tx,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ApprovalNotification> {
        self.events_tx.subscribe()
    }

    pub fn create_pending_approval(
        &self,
        req: CreateApprovalRequest,
    ) -> Result<ApprovalRecord, ApprovalError> {
        let repo =
            normalize_repo(&req.repo).map_err(|e| ApprovalError::InvalidRepo(e.to_string()))?;
        let approval_id = Uuid::new_v4().to_string();
        let mut nonce_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = hex::encode(nonce_bytes);
        let now = Utc::now();
        let created_at = format_utc_ts(now);
        let ttl = req.ttl_seconds.unwrap_or(self.default_ttl_seconds);
        let expires_at = format_utc_ts(now + Duration::seconds(ttl as i64));

        let ticket_mac = compute_ticket_mac(
            &self.hmac_key,
            &ApprovalBinding {
                approval_id: &approval_id,
                nonce: &nonce,
                agent_session_id: &req.agent_session_id,
                tool_name: &req.tool_name,
                repo: &repo,
                pr_number: req.pr_number,
                head_sha: &req.head_sha,
                expires_at: &expires_at,
            },
        )?;

        let conn = self.db.connect()?;
        conn.execute(
            "INSERT INTO approvals (
                approval_id, nonce, agent_session_id, tool_name, repo, pr_number, head_sha,
                target_branch, pr_title, changed_files, additions, deletions,
                ticket_mac, status, created_at, expires_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 'pending', ?14, ?15)",
            params![
                approval_id,
                nonce,
                req.agent_session_id,
                req.tool_name,
                repo,
                req.pr_number,
                req.head_sha,
                req.target_branch,
                req.pr_title,
                req.changed_files,
                req.additions,
                req.deletions,
                ticket_mac,
                created_at,
                expires_at,
            ],
        )?;

        let record = ApprovalRecord {
            approval_id: approval_id.clone(),
            nonce,
            agent_session_id: req.agent_session_id.clone(),
            tool_name: req.tool_name.clone(),
            repo: repo.clone(),
            pr_number: req.pr_number,
            head_sha: req.head_sha.clone(),
            target_branch: req.target_branch.clone(),
            pr_title: req.pr_title.clone(),
            changed_files: req.changed_files,
            additions: req.additions,
            deletions: req.deletions,
            ticket_mac,
            status: ApprovalStatus::Pending,
            created_at,
            expires_at: expires_at.clone(),
            decided_at: None,
            consumed_at: None,
        };

        self.audit.append(AuditRecordInput {
            agent_session_id: Some(req.agent_session_id),
            agent_type: Some(req.agent_type),
            channel: AuditChannel::Approval,
            action: "approval_requested".to_string(),
            target_repo: Some(repo),
            decision: AuditDecision::PendingApproval,
            reason: "human_approval_required".to_string(),
            request_summary: serde_json::json!({
                "approval_id": record.approval_id,
                "tool_name": record.tool_name,
                "pr_number": record.pr_number,
                "target_branch": record.target_branch,
                "head_sha": record.head_sha,
                "changed_files": record.changed_files,
                "additions": record.additions,
                "deletions": record.deletions,
                "expires_at": expires_at,
            }),
            verification_status: VerificationStatus::NotApplicable,
            verification: None,
        })?;

        let _ = self.events_tx.send(ApprovalNotification {
            approval_id: record.approval_id.clone(),
            status: ApprovalStatus::Pending,
        });
        Ok(record)
    }

    pub fn decide_approval(
        &self,
        approval_id: &str,
        approve: bool,
    ) -> Result<ApprovalRecord, ApprovalError> {
        let now = now_utc_ts();
        let target_status = if approve {
            ApprovalStatus::Approved
        } else {
            ApprovalStatus::Denied
        };
        let conn = self.db.connect()?;
        let affected = conn.execute(
            "UPDATE approvals
             SET status = ?1, decided_at = ?2
             WHERE approval_id = ?3 AND status = 'pending' AND expires_at > ?2",
            params![target_status.as_str(), now, approval_id],
        )?;
        if affected == 0 {
            let current = self.get_approval(approval_id)?;
            return Err(match current.status {
                ApprovalStatus::Consumed => ApprovalError::AlreadyConsumed,
                ApprovalStatus::Denied => ApprovalError::Denied,
                ApprovalStatus::Expired => ApprovalError::Expired,
                ApprovalStatus::Pending if current.expires_at <= now => {
                    let _ = conn.execute(
                        "UPDATE approvals SET status = 'expired' WHERE approval_id = ?1 AND status = 'pending'",
                        params![approval_id],
                    );
                    ApprovalError::Expired
                }
                _ => ApprovalError::BindingMismatch(
                    "approval cannot transition from current state".into(),
                ),
            });
        }

        let updated = self.get_approval(approval_id)?;
        self.audit.append(AuditRecordInput {
            agent_session_id: Some(updated.agent_session_id.clone()),
            agent_type: None,
            channel: AuditChannel::Approval,
            action: if approve {
                "approval_granted"
            } else {
                "approval_denied"
            }
            .to_string(),
            target_repo: Some(updated.repo.clone()),
            decision: if approve {
                AuditDecision::Approved
            } else {
                AuditDecision::Deny
            },
            reason: if approve {
                "approved_by_user"
            } else {
                "denied_by_user"
            }
            .to_string(),
            request_summary: serde_json::json!({
                "approval_id": updated.approval_id,
                "pr_number": updated.pr_number,
                "head_sha": updated.head_sha,
            }),
            verification_status: VerificationStatus::NotApplicable,
            verification: None,
        })?;

        let _ = self.events_tx.send(ApprovalNotification {
            approval_id: updated.approval_id.clone(),
            status: updated.status,
        });
        Ok(updated)
    }

    /// Verifies cryptographic binding, live `head_sha` (TOCTOU), expiry, and atomically
    /// consumes the ticket in SQLite (`rows_affected() == 1`).
    pub fn verify_and_consume_approval(
        &self,
        params_in: ConsumeApprovalParams,
    ) -> Result<ApprovalRecord, ApprovalError> {
        let req_repo = normalize_repo(&params_in.repo)
            .map_err(|e| ApprovalError::InvalidRepo(e.to_string()))?;
        let stored = self.get_approval(&params_in.approval_id)?;

        let mac_valid = verify_ticket_mac(
            &self.hmac_key,
            &ApprovalBinding {
                approval_id: &stored.approval_id,
                nonce: &stored.nonce,
                agent_session_id: &stored.agent_session_id,
                tool_name: &stored.tool_name,
                repo: &stored.repo,
                pr_number: stored.pr_number,
                head_sha: &stored.head_sha,
                expires_at: &stored.expires_at,
            },
            &stored.ticket_mac,
        )?;
        if !mac_valid {
            return Err(ApprovalError::InvalidMac);
        }

        if stored.agent_session_id != params_in.agent_session_id {
            return Err(ApprovalError::BindingMismatch(
                "agent_session_id mismatch".into(),
            ));
        }
        if stored.tool_name != params_in.tool_name {
            return Err(ApprovalError::BindingMismatch("tool_name mismatch".into()));
        }
        if stored.repo != req_repo {
            return Err(ApprovalError::BindingMismatch(format!(
                "repo mismatch (ticket '{}', request '{}')",
                stored.repo, req_repo
            )));
        }
        if stored.pr_number != params_in.pr_number {
            return Err(ApprovalError::BindingMismatch("pr_number mismatch".into()));
        }
        if let Some(ref requested_sha) = params_in.requested_head_sha {
            if requested_sha != &stored.head_sha {
                return Err(ApprovalError::HeadShaChanged {
                    expected: stored.head_sha,
                    live: requested_sha.clone(),
                });
            }
        }
        if params_in.live_head_sha != stored.head_sha {
            return Err(ApprovalError::HeadShaChanged {
                expected: stored.head_sha,
                live: params_in.live_head_sha,
            });
        }

        let now = now_utc_ts();
        let conn = self.db.connect()?;
        let affected = conn.execute(
            "UPDATE approvals
             SET status = 'consumed', consumed_at = ?1
             WHERE approval_id = ?2
               AND nonce = ?3
               AND agent_session_id = ?4
               AND tool_name = ?5
               AND repo = ?6
               AND pr_number = ?7
               AND head_sha = ?8
               AND ticket_mac = ?9
               AND status = 'approved'
               AND expires_at > ?1",
            params![
                now,
                stored.approval_id,
                stored.nonce,
                params_in.agent_session_id,
                params_in.tool_name,
                req_repo,
                params_in.pr_number,
                params_in.live_head_sha,
                stored.ticket_mac,
            ],
        )?;

        if affected == 1 {
            let mut consumed = stored;
            consumed.status = ApprovalStatus::Consumed;
            consumed.consumed_at = Some(now);
            let _ = self.events_tx.send(ApprovalNotification {
                approval_id: consumed.approval_id.clone(),
                status: ApprovalStatus::Consumed,
            });
            return Ok(consumed);
        }

        let current = self.get_approval(&params_in.approval_id)?;
        Err(match current.status {
            ApprovalStatus::Consumed => ApprovalError::AlreadyConsumed,
            ApprovalStatus::Denied => ApprovalError::Denied,
            ApprovalStatus::Pending => {
                if current.expires_at <= now {
                    ApprovalError::Expired
                } else {
                    ApprovalError::StillPending
                }
            }
            ApprovalStatus::Expired => ApprovalError::Expired,
            ApprovalStatus::Approved if current.expires_at <= now => {
                let _ = conn.execute(
                    "UPDATE approvals SET status = 'expired' WHERE approval_id = ?1 AND status = 'approved'",
                    params![current.approval_id],
                );
                ApprovalError::Expired
            }
            ApprovalStatus::Approved => {
                ApprovalError::BindingMismatch("ticket state failed atomic consumption".into())
            }
        })
    }

    pub fn expire_stale_approvals(&self) -> Result<usize, ApprovalError> {
        let now = now_utc_ts();
        let conn = self.db.connect()?;
        let affected = conn.execute(
            "UPDATE approvals
             SET status = 'expired'
             WHERE status = 'pending' AND expires_at <= ?1",
            params![now],
        )?;
        Ok(affected)
    }

    pub fn get_approval(&self, approval_id: &str) -> Result<ApprovalRecord, ApprovalError> {
        let conn = self.db.connect()?;
        conn.query_row(
            "SELECT approval_id, nonce, agent_session_id, tool_name, repo, pr_number, head_sha,
                    target_branch, pr_title, changed_files, additions, deletions,
                    ticket_mac, status, created_at, expires_at, decided_at, consumed_at
             FROM approvals
             WHERE approval_id = ?1",
            params![approval_id],
            map_approval_row,
        )
        .optional()?
        .ok_or(ApprovalError::NotFound)
    }

    pub fn list_approvals(
        &self,
        status: Option<ApprovalStatus>,
    ) -> Result<Vec<ApprovalRecord>, ApprovalError> {
        let conn = self.db.connect()?;
        let mut records = Vec::new();
        if let Some(st) = status {
            let mut stmt = conn.prepare(
                "SELECT approval_id, nonce, agent_session_id, tool_name, repo, pr_number, head_sha,
                        target_branch, pr_title, changed_files, additions, deletions,
                        ticket_mac, status, created_at, expires_at, decided_at, consumed_at
                 FROM approvals
                 WHERE status = ?1
                 ORDER BY created_at DESC",
            )?;
            let rows = stmt.query_map(params![st.as_str()], map_approval_row)?;
            for r in rows {
                records.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT approval_id, nonce, agent_session_id, tool_name, repo, pr_number, head_sha,
                        target_branch, pr_title, changed_files, additions, deletions,
                        ticket_mac, status, created_at, expires_at, decided_at, consumed_at
                 FROM approvals
                 ORDER BY created_at DESC",
            )?;
            let rows = stmt.query_map([], map_approval_row)?;
            for r in rows {
                records.push(r?);
            }
        }
        Ok(records)
    }
}
