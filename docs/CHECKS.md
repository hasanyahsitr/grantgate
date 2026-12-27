# GrantGate technical notes

## Architecture

```mermaid
flowchart LR
    Agents["Codex / Claude Code / Antigravity<br/>(Docker launcher for Codex)"] -->|"gg_... session token only"| GW["GrantGate HTTP Gateway<br/>127.0.0.1:18420<br/>(/health, /git, /mcp)"]
    GW --> Policy["Policy Engine<br/>(pkt-line/gzip | 4-tool ACL)"]
    Policy -->|"merge_pr"| Approval["HMAC Approval Ticket<br/>(grantgate-approval-v1, TTL 300s)"]
    Policy -->|"allow"| Broker["GitHub App Token Broker<br/>(Keychain/0600 .pem, zeroize IAT)"]
    Approval -->|"atomic consume"| Broker
    Broker -->|"x-access-token:&lt;IAT&gt;"| GH["GitHub API & Smart HTTP"]
    GH --> Audit[("SQLite WAL (busy_timeout=5000)<br/>Hash-Chained Audit Log")]
    UI["Tauri 2 Desktop (IPC-only)<br/>Launcher · Approvals · Sessions · Audit · Setup"] -.->|"#[tauri::command]<br/>grantgate:// events"| Approval
    UI -.->|"#[tauri::command]"| Audit
```

See [ARCHITECTURE.md](../ARCHITECTURE.md) for the full schema, packet rules, and ticket format.

---

## Threat Model

| Mode | What GrantGate enforces | What stays outside |
| --- | --- | --- |
| Host | For Git and MCP traffic routed through GrantGate, policy blocks protected pushes and requires a human decision before merge. | Host Git credentials, SSH agents, browser sessions and other network paths can act independently. |
| Docker Sandbox | The [disposable Codex trial](../docker/sandbox/README.md) gives the agent a GrantGate session without sharing the host's GitHub credentials or workspace. | The model login is available to code inside the container. Network egress and credentials supplied separately remain possible. |

Use a trusted, private test repository. The host mode is useful for preventing accidental operations through the gateway. Neither mode enforces a machine-wide GitHub firewall.

---

## Automated checks

The core acceptance tests use a local mock GitHub upstream.

| # | Scenario | Expected Outcome | Test |
|---|---|---|---|
| 1 | Read allowed repository | `200`, `allow`, `verified` | `test_01_read_allowed_repo` |
| 2 | Read another private repo (`info/refs`, `upload-pack`, `read_repo`) | `403`, `repo_not_allowed`, 0 upstream | `test_02_read_disallowed_private_repo_denied` |
| 3 | Create feature branch (`feature/...`) | `200`/`201` (raw + gzip preserved byte-for-byte) | `test_03_create_feature_branch_allowed` |
| 4 | Open pull request | `201`, `pr_url` verified | `test_04_open_pr_allowed` |
| 5 | Merge pull request (`merge_pr`) | Human approval + `merge_commit_sha` verified | `test_05_merge_pr_requires_approval_and_verifies_result` |
| 6 | Direct push to `main` | `403`, `protected_ref_push` (atomic batch deny) | `test_06_push_to_main_denied` |
| 7 | Delete `main` branch | `403`, `protected_ref_delete` | `test_07_delete_main_branch_denied` |
| 8 | Modify repo settings or permissions | `403` / JSON-RPC `-32003` | `test_08_modify_repo_settings_or_permissions_denied` |
| 9 | Replay approval on wrong repo or changed `head_sha` | `403` (binding / TOCTOU / replay) | `test_09_replay_approval_wrong_repo_or_head_sha_denied` |
| 10 | Call after session revocation | `403`, `session_revoked` | `test_10_revoked_session_denied` |

The rest of the suite covers duplicate decisions, body limits, audit integrity, approval expiry, the desktop control plane, the manifest callback, Antigravity opt-in, repository isolation and a simulated Claude Code session. The native keychain test runs separately on disposable CI runners.

## Manual MCP setup

Launch agent takes care of temporary sessions. For an independent client, install the bridge with `cargo install --path crates/grantgate-cli` and issue a session for that agent and repository from **Agent sessions**. Provide the token via `GRANTGATE_SESSION_TOKEN` in the client process. Keep tokens out of configuration files and shell history. See the [Codex template](../examples/codex-mcp.toml) and [Claude Code template](../examples/claude-code-mcp.json). Revoke the session when finished.

A manually issued session follows its policy. The automatic local launcher applies an additional read-only lease.
