# Changelog

## 0.1.0 — Windows preview candidate

- Discover Codex, Antigravity and Claude Code from the desktop. Choose the repository for a single run.
- Configure several repositories under one owner and GitHub App installation. Removing a secondary repository revokes its sessions.
- Start local read-only MCP tasks or an isolated Codex task in Docker. Branch and PR mode requires explicit selection.
- Bind merge approvals to a single commit, verify upstream results and inspect the SQLite audit chain.
- Store App secrets through the platform credential backend. The installer creates a per-user sample policy on first run.
- Add English and Turkish walkthroughs and distinguish a recorded Codex merge from simulated Claude Code checks.

### Upgrade notes

The installed Windows application now uses `%APPDATA%\io.grantgate.desktop\policy.toml` by default. If you already have a policy, back up the policy and data first. Set `GRANTGATE_CONFIG` to the absolute path of that policy and use absolute storage paths to retain your database. Keep the same Windows account for Credential Manager. Do not run two desktop instances against one database.

Older non-Windows builds may have used a nonpersistent test backend. Back up existing data before upgrading. Verify access to previous keys before relying on historical audit records. Never overwrite an existing credential to clear a verification error.
