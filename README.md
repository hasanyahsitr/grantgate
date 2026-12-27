# GrantGate

> **Give AI agents access, not unlimited authority.**

**GrantGate** is a local runtime security gateway for AI coding agents like **Codex** and **Claude Code** — built with **Rust + Tauri 2 + SQLite**.

Instead of handing agents a full-privilege GitHub token, GrantGate sits between your agents and GitHub, enforces runtime policies on Git pushes and MCP calls through its gateway, pauses destructive actions like `merge_pr` for single-use human approval, verifies upstream responses, and writes every decision to a hash-chained SQLite audit log.

---

## Why GrantGate?

Prompt instructions and Git hooks are not security boundaries. If an agent holds a PAT, `gh` session, or SSH key, one hallucination can force-push `main`, delete a branch, or touch the wrong private repo.

GrantGate enforces least privilege **outside** the agent:

- **GitHub credentials:** Your GitHub App private key (`.pem`) stays in the OS keychain (or `0600` file fallback). Short-lived Installation Access Tokens (IATs) live strictly in memory (`zeroize`) and are injected only into outbound upstream requests — never into agent env vars, stdout, responses, logs, or SQLite.
- **No HTTP control plane for agents:** The agent-facing HTTP port (`127.0.0.1:18420`) exposes only `/health`, `/git`, and `/mcp`. Approval, rejection, session creation/revocation, audit verification, and GitHub App Manifest setup run exclusively over Tauri 2 IPC (`#[tauri::command]` + `grantgate://...` events). An agent cannot `curl` its way into self-approval.
- **Fail-closed Smart HTTP Git proxy:** Inspects every `pkt-line` ref update (`<old-sha> <new-sha> <refname>`) up to the `0000` flush packet *without* parsing the packfile, handles streaming `gzip` decompression (64 KiB / 1000-ref header cap, 50 MiB raw body cap → `413`), rejects unknown encodings or malformed packets with `403`, and atomically blocks the entire push if any single ref violates policy.
- **Narrow 4-tool MCP proxy:** Exposes only `read_repo`, `create_branch`, `open_pr`, and `merge_pr`. Repo-settings, branch-protection, and permission mutations are explicitly denied (`403` / JSON-RPC `-32003`).
- **Cryptographically bound, single-use approvals:** Every human approval binds `(approval_id, nonce, agent_session_id, tool_name, repo, pr_number, head_sha, expires_at)` with HMAC-SHA256 (`grantgate-approval-v1`), default TTL **300s**, live `head_sha` TOCTOU verification, and atomic SQLite `WAL` consumption (`rows_affected() == 1`).
- **Post-action verification + hash-chained audit log:** Every allow, deny, approval, revocation, and upstream result (`http_status`, `pr_url`, `merge_commit_sha`) is appended with chained HMAC-SHA256 (`grantgate-audit-v1`, `prev_hash` + `entry_hash`) and verifiable via the UI or `grantgate-cli verify-audit`.

---

## Architecture

```mermaid
flowchart LR
    Agents["Codex / Claude Code<br/>(Host or docker/sandbox)"] -->|"gg_... session token only"| GW["GrantGate HTTP Gateway<br/>127.0.0.1:18420<br/>(/health, /git, /mcp)"]
    GW --> Policy["Policy Engine<br/>(pkt-line/gzip | 4-tool ACL)"]
    Policy -->|"merge_pr"| Approval["HMAC Approval Ticket<br/>(grantgate-approval-v1, TTL 300s)"]
    Policy -->|"allow"| Broker["GitHub App Token Broker<br/>(Keychain/0600 .pem, zeroize IAT)"]
    Approval -->|"atomic consume"| Broker
    Broker -->|"x-access-token:&lt;IAT&gt;"| GH["GitHub API & Smart HTTP"]
    GH --> Audit[("SQLite WAL (busy_timeout=5000)<br/>Hash-Chained Audit Log")]
    UI["Tauri 2 Desktop (IPC-only)<br/>Approvals · Sessions · Audit · Setup"] -.->|"#[tauri::command]<br/>grantgate:// events"| Approval
    UI -.->|"#[tauri::command]"| Audit
```

See [ARCHITECTURE.md](./ARCHITECTURE.md) for the full schema, packet rules, and ticket format.

---

## Threat Model

| Mode | What GrantGate enforces | What stays outside |
| --- | --- | --- |
| Host | For Git and MCP traffic routed through GrantGate, policy blocks protected pushes and requires a human decision before merge. | Host Git credentials, SSH agents, browser sessions and other network paths can act independently. |
| Docker Sandbox | The [disposable Codex trial](./docker/sandbox/README.md) gives the agent a GrantGate session without sharing the host's GitHub credentials or workspace. | The model login is available to code inside the container. Network egress and credentials supplied separately remain possible. |

Use a trusted, private test repository. The host mode is useful for preventing accidental operations through the gateway. Neither mode enforces a machine-wide GitHub firewall.

---

## Acceptance Tests (19 automated checks)

All 10 mandatory acceptance scenarios plus 8 hardening tests run against a local mock GitHub upstream server (ephemeral OpenSSL RSA-2048 keypair, zero hardcoded secrets, zero `#[ignore]`):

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

Additional hardening tests: parallel double-consume (`test_11`, 8 concurrent tasks + 2 parallel HTTP merges), fail-closed `413`/`403` size/header/encoding limits (`test_12`), audit hash-chain tamper detection & zero token/PEM leakage across SQLite (`test_13`), TTL expiration (`test_14`), control-plane HTTP isolation (`test_15`), and ephemeral `127.0.0.1` `state`-verified one-shot GitHub App Manifest callback (`test_16`). The seventeenth acceptance test checks Antigravity identity, policy opt-in, and revocation. Two unit tests complete the suite.

---

## 5-Minute Quick Start

### 1. Run the core & all 19 tests
```bash
cargo test
```

### 2. Build & launch the Tauri 2 desktop app
Install platform prerequisites first:
- **Linux (Debian/Ubuntu):**
  ```bash
  sudo apt-get install -y libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev libssl-dev
  ```
- **macOS:** Xcode Command Line Tools (`xcode-select --install`) + Rust + Node.js 20+.
- **Windows:** WebView2 Runtime + MSVC Build Tools (C++ workload) + Rust + Node.js 20+.

Then start the desktop UI (4 focused panels: **Live Approval Queue**, **Agent Sessions**, **Audit Log**, **GitHub App Manifest Setup**):
```bash
cd apps/desktop
npm install
npm run tauri dev
```

### 3. Configure policy & connect Codex / Claude Code
1. Copy `policy.example.toml` to `policy.toml` and set `github.allowed_repo` to a dummy private test repository.
2. Complete the one-click **GitHub App Manifest Setup** inside the desktop app (ephemeral `127.0.0.1` listener with constant-time `state` verification). Install the app on **only** that single test repository and save the `Installation ID`.
3. Install the CLI bridge:
   ```bash
   cargo install --path crates/grantgate-cli
   ```
4. Create separate sessions for `codex` and `claude-code` in the **Agent Sessions** panel, export the one-time token (`gg_...`), and attach the MCP config template:
   - **Codex (`~/.codex/config.toml`):** [`examples/codex-mcp.toml`](./examples/codex-mcp.toml)
   - **Claude Code (`.mcp.json`):** [`examples/claude-code-mcp.json`](./examples/claude-code-mcp.json)
   ```bash
   export GRANTGATE_SESSION_TOKEN="gg_..."
   ```

### 4. Try the isolated Codex workflow

With a local Docker Desktop Linux x64 engine, Python 3.10+, and a dedicated private test repo, run:

```bash
python docker/sandbox/codex.py --repo YOUR-USER/YOUR-PRIVATE-TEST-REPO
```

Read [the setup and credential boundaries](./docker/sandbox/README.md) first. This sends a copy of your Codex login to a temporary container. It creates a real Git branch and PR and waits for a decision in GrantGate. Revoke the session after the trial. The live test needed a retry at the PR step and a separate merge verification.

### 5. Run the 60-second demo walkthrough
```bash
GRANTGATE_SESSION_TOKEN="gg_..." bash scripts/demo_walkthrough.sh
```

For the full live test-repo checklist (including GitHub `main` Rulesets), see [docs/AGENT_SETUP.md](./docs/AGENT_SETUP.md) *(Turkish)*.

---

## License

MIT — Copyright (c) 2026 Hasan Yahşi. See [LICENSE](./LICENSE).
