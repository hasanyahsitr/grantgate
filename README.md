# GrantGate

**Your agent opens the pull request. You decide what lands on main.**

GrantGate is a local desktop gateway for GitHub. Select a repository, start a short-lived agent session and review a merge request before it reaches GitHub. Approval applies once, to the exact commit you reviewed. If the head changes, the approval no longer applies.

[![Three agents connected to GrantGate](docs/media/grantgate-social.png)](docs/media/grantgate.mp4)

[Watch the 36-second demo](docs/media/grantgate.mp4) · [Türkçe tanıtım](docs/media/grantgate-tr.mp4) · [English captions](docs/media/grantgate.en.srt) · [Türkçe altyazı](docs/media/grantgate.tr.srt) · [Security](SECURITY.md)

## Which agents work?

| CLI | Local launch | Isolated branch and PR | Evidence for this preview |
| --- | --- | --- | --- |
| Codex | Read via MCP | Linux x64 Docker | Live sandbox PR #5, human approval and verified merge |
| Antigravity (`agy`) | Read via MCP, opt in | — | Live local read. An earlier manual session completed PR #3 |
| Claude Code | Read via MCP | — | Simulated launcher and repository tests only |

GrantGate detects installed CLIs. You choose when to connect one. It leaves existing agent processes and global MCP configurations alone. Install and sign in to your preferred CLI separately. To opt in to Antigravity, add `"antigravity"` to `agents.allowed_types` in your policy and restart.

**Scope matters.** GrantGate controls requests that pass through its gateway. A local process still has your operating system permissions and may have independent credentials. In isolated mode, GitHub credentials stay on the host. Code in the container can read the temporary Codex login and reach the network. Use a trusted image and a disposable test repo. [Read the launcher boundaries](docs/LAUNCHER.md).

## First run on Windows x64

1. Start with a private test repository with a commit on `main`. Use the [Windows preview](https://github.com/hasanyahsitr/grantgate/releases) when available or follow the source build below. The preview installer is unsigned. Compare its SHA-256 with the release checksum before you run it.
2. Launch the installed app once, then exit it. Open `%APPDATA%\io.grantgate.desktop\policy.toml`. Set `github.allowed_repo` to `"your-account/test-repo"` and restart. An explicit `GRANTGATE_CONFIG` takes precedence.
3. In **GitHub setup**, register a GitHub App, install it on the selected test repository only and save the installation ID. Add more repos from the same installation and owner under **Launch agent → Repositories**. Each session is bound to one repo. Removing a secondary repo revokes its active sessions.
4. Choose **Local**, ask your agent to read the repository description through GrantGate and check **Audit log**. Revoke a session under **Agent sessions**.
5. For the coding demo, [build the Docker images](docs/LAUNCHER.md#prepare-docker-for-codex), select **Codex → Isolated → Branch & PR** and confirm the temporary login transfer. Review the GitHub diff and head SHA before choosing **Approve once**. Check for a verified merge in the audit log.

## What the demo proves

PR #5 added a capped retry delay and tests to a private sandbox. The film combines motion graphics with real desktop captures. It shows the session, the decision and the result. The 157 verified events are the cumulative audit history. The earlier [PR #4 recording](docs/grantgate-pr4-verification.mp4) is a separate retrospective check of 117 events.

## How it works

- **Local gateway.** Git Smart HTTP and four MCP tools use a short-lived session. GitHub App credentials stay on the gateway. Desktop commands issue sessions and record decisions.
- **Policy.** Protected refs and other repositories are blocked by the sample policy. The local launcher's read lease restricts the gateway to reads. A manual bridge uses its own session and policy context.
- **Approval.** The merge request binds the repo, PR, session and head SHA. The default review window is five minutes. GrantGate rechecks the head and consumes the approval once.
- **Audit.** The desktop verifies a chain of decisions in SQLite. Keep the database, policy and credentials outside agent worktrees.

[Architecture notes in Turkish](ARCHITECTURE.md) · [Technical checks](docs/CHECKS.md) · [Contribute](CONTRIBUTING.md)

## Build from source

Install Rust stable, Node.js 22, Git and OpenSSL for the tests. Windows development also needs the MSVC C++ build tools and WebView2. Linux builds require D-Bus development headers, GTK, WebKitGTK 4.1 and a Secret Service session. macOS requires the Xcode command-line tools. Binary distribution for this preview targets Windows x64.

```sh
git clone https://github.com/hasanyahsitr/grantgate.git
cd grantgate
cp policy.example.toml policy.toml
# Edit github.allowed_repo before starting the desktop.
cargo test --locked
cd apps/desktop
npm ci
npm run tauri dev
```

For source builds set `GRANTGATE_CONFIG` to the absolute path of your policy if needed. For the installed default policy, relative data paths live under the app configuration directory. For an explicit policy use absolute storage paths to keep the database in a known location.

See [manual MCP configuration](docs/CHECKS.md#manual-mcp-setup), [the Docker walkthrough](docker/sandbox/README.md) and [the Turkish test checklist](docs/AGENT_SETUP.md).

## License

[MIT](LICENSE) © 2026 Hasan Yahşi.
