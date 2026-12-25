CREATE TABLE agent_sessions_v2 (
    session_id TEXT PRIMARY KEY,
    agent_type TEXT NOT NULL CHECK (agent_type IN ('codex', 'claude-code', 'antigravity')),
    display_name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    allowed_repo TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    created_at TEXT NOT NULL,
    revoked_at TEXT,
    last_used_at TEXT
);

INSERT INTO agent_sessions_v2 (session_id, agent_type, display_name, token_hash, allowed_repo, status, created_at, revoked_at, last_used_at)
    SELECT session_id, agent_type, display_name, token_hash, allowed_repo, status, created_at, revoked_at, last_used_at FROM agent_sessions;
DROP TABLE agent_sessions;
ALTER TABLE agent_sessions_v2 RENAME TO agent_sessions;
CREATE INDEX idx_agent_sessions_status ON agent_sessions (status);
