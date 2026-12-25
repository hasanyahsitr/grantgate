PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS github_installations (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    app_id INTEGER NOT NULL,
    app_slug TEXT NOT NULL,
    installation_id INTEGER NOT NULL,
    allowed_repo TEXT NOT NULL,
    key_ref TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_sessions (
    session_id TEXT PRIMARY KEY,
    agent_type TEXT NOT NULL CHECK (agent_type IN ('codex', 'claude-code')),
    display_name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    allowed_repo TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    created_at TEXT NOT NULL,
    revoked_at TEXT,
    last_used_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_agent_sessions_status
    ON agent_sessions (status);

CREATE TABLE IF NOT EXISTS approvals (
    approval_id TEXT PRIMARY KEY,
    nonce TEXT NOT NULL UNIQUE,
    agent_session_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    repo TEXT NOT NULL,
    pr_number INTEGER NOT NULL,
    head_sha TEXT NOT NULL,
    target_branch TEXT NOT NULL,
    pr_title TEXT NOT NULL,
    changed_files INTEGER NOT NULL,
    additions INTEGER NOT NULL,
    deletions INTEGER NOT NULL,
    ticket_mac TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'expired', 'consumed')),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    decided_at TEXT,
    consumed_at TEXT,
    FOREIGN KEY (agent_session_id) REFERENCES agent_sessions (session_id)
);

CREATE INDEX IF NOT EXISTS idx_approvals_status_expires
    ON approvals (status, expires_at);

CREATE INDEX IF NOT EXISTS idx_approvals_session_repo_pr
    ON approvals (agent_session_id, repo, pr_number);

CREATE TABLE IF NOT EXISTS audit_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    agent_session_id TEXT,
    agent_type TEXT,
    channel TEXT NOT NULL CHECK (channel IN ('git', 'mcp', 'approval', 'session', 'setup', 'system')),
    action TEXT NOT NULL,
    target_repo TEXT,
    decision TEXT NOT NULL CHECK (decision IN ('allow', 'deny', 'pending_approval', 'approved', 'revoked', 'error')),
    reason TEXT NOT NULL,
    request_summary_json TEXT NOT NULL,
    verification_status TEXT NOT NULL CHECK (verification_status IN ('verified', 'mismatch', 'not_applicable')),
    verification_json TEXT,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_events_timestamp
    ON audit_events (timestamp);

CREATE INDEX IF NOT EXISTS idx_audit_events_decision
    ON audit_events (decision);
