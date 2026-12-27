CREATE TABLE IF NOT EXISTS repository_scopes (
 primary_repo TEXT NOT NULL,
 repo TEXT NOT NULL,
 PRIMARY KEY(primary_repo,repo)
);
CREATE TABLE IF NOT EXISTS launch_leases (
 session_id TEXT PRIMARY KEY REFERENCES agent_sessions(session_id) ON DELETE CASCADE,
 read_only INTEGER NOT NULL CHECK(read_only IN (0,1)),
 expires INTEGER NOT NULL
);
INSERT OR IGNORE INTO schema_migrations(version,applied_at) VALUES(3,strftime('%Y-%m-%dT%H:%M:%fZ','now'));
