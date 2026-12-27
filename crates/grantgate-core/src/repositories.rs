//! The primary repository in policy.toml anchors a local, same-owner allowlist.
//! Only desktop IPC can edit it. Membership never widens an existing session.
use crate::{
    audit::{AuditChannel, AuditDecision, AuditRecordInput, VerificationStatus},
    config::normalize_repo,
    db::now_utc_ts,
    desktop::DesktopError,
    policy::PolicyEngine,
    server::GatewayState,
    session::AgentSession,
};
use rusqlite::params;
use std::sync::Arc;

impl GatewayState {
    pub fn repositories(&self) -> Result<Vec<String>, DesktopError> {
        let primary = self.policy.allowed_repo();
        let mut repos = vec![primary.to_owned()];
        let conn = self.db.connect()?;
        let mut stmt =
            conn.prepare("SELECT repo FROM repository_scopes WHERE primary_repo=?1 ORDER BY repo")?;
        for row in stmt.query_map([primary], |r| r.get(0))? {
            repos.push(row?);
        }
        Ok(repos)
    }

    pub fn checked_repository(&self, raw: &str) -> Result<String, DesktopError> {
        let repo = normalize_repo(raw)?;
        if repo.split('/').next() != self.policy.allowed_repo().split('/').next()
            || !self.repositories()?.contains(&repo)
        {
            return Err(DesktopError::InvalidArgument(
                "Repository is outside this installation's allowlist".into(),
            ));
        }
        Ok(repo)
    }

    pub fn change_repository(&self, raw: &str, add: bool) -> Result<Vec<String>, DesktopError> {
        let repo = normalize_repo(raw)?;
        let primary = self.policy.allowed_repo();
        if repo == primary || repo.split('/').next() != primary.split('/').next() {
            return Err(DesktopError::InvalidArgument(
                "Choose another repository under the same GitHub owner".into(),
            ));
        }
        let mut conn = self.db.connect()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let changed = if add {
            tx.execute(
                "INSERT OR IGNORE INTO repository_scopes(primary_repo,repo) VALUES(?1,?2)",
                params![primary, repo],
            )?
        } else {
            tx.execute(
                "DELETE FROM repository_scopes WHERE primary_repo=?1 AND repo=?2",
                params![primary, repo],
            )?
        };
        if changed == 0 {
            return Err(DesktopError::InvalidArgument(
                "Repository list already up to date".into(),
            ));
        }
        // Re-adding a repository never resurrects its previous credentials.
        let revoked = if !add {
            tx.execute("UPDATE agent_sessions SET status='revoked',revoked_at=?1 WHERE allowed_repo=?2 AND status='active'",params![now_utc_ts(),repo])?
        } else {
            0
        };
        tx.commit()?;
        let event = if add {
            "repository_added"
        } else {
            "repository_removed"
        };
        self.audit.append(AuditRecordInput {
            agent_session_id: None,
            agent_type: None,
            channel: AuditChannel::Session,
            action: event.into(),
            target_repo: Some(repo),
            decision: AuditDecision::Allow,
            reason: event.into(),
            request_summary: serde_json::json!({"sessions_revoked":revoked}),
            verification_status: VerificationStatus::NotApplicable,
            verification: None,
        })?;
        self.repositories()
    }

    pub(crate) fn for_session(&self, session: &AgentSession) -> Result<(Self, bool), DesktopError> {
        let repo = self.checked_repository(&session.allowed_repo)?;
        let conn = self.db.connect()?;
        let read_only:bool=conn.query_row(
            "SELECT COALESCE(l.read_only,0) FROM agent_sessions a LEFT JOIN launch_leases l USING(session_id)
             WHERE a.session_id=?1 AND a.status='active' AND a.allowed_repo=?2 AND (l.expires IS NULL OR l.expires>unixepoch())",
            params![session.session_id,repo],|row|row.get(0))?;
        let mut cfg = (*self.config).clone();
        cfg.github.allowed_repo = repo.clone();
        if read_only {
            cfg.mcp_policy.allowed_tools.retain(|t| t == "read_repo");
        }
        Ok((
            Self {
                policy: PolicyEngine::from_config(&cfg),
                config: Arc::new(cfg),
                github_app: self.github_app.scoped(&repo, read_only),
                ..self.clone()
            },
            read_only,
        ))
    }
}
