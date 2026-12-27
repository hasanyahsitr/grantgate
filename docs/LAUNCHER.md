# GrantGate launcher

## Connect one task

Start with a private test repository. Configure `policy.toml` before opening the app, use IPv4 loopback and a trusted local account. On Windows the installed app creates `%APPDATA%\io.grantgate.desktop\policy.toml` on first launch. Exit before editing, then restart. Set `GRANTGATE_CONFIG` to an absolute path to override the default. Keep the policy, database and desktop executable outside agent worktrees. Sign in to the agent's CLI separately.

1. Complete GitHub setup. Under **Launch agent → Repositories**, add only repositories covered by this GitHub App installation. The default in `github.allowed_repo` anchors the local list. Adding a name cannot grant permissions on GitHub. The picker scopes each new run or manual session. Separate repositories share the same policy.
2. Use **Rescan** after installing tools. Detection examines CLI filenames on PATH and in common install locations. Desktop-only installations without a CLI may be absent. Use a trusted PATH. Policy must opt in to each agent. For Antigravity add `"antigravity"` to `agents.allowed_types` before restart.
3. Pick **Local** for a metadata or file review via MCP. The local launcher offers only `read_repo` on the gateway, starts in a fresh directory and injects the session for that invocation. The agent still runs with the operating system user's rights. Other credentials, integrations, host commands and direct network access can fall outside GrantGate. Keep secrets out of task text and responses. Local agent products can retain their own history.
4. For a disposable Codex checkout use **Isolated**. Confirm the local image and temporary login transfer each time. **Read only** is the default. For a coding task choose **Branch & PR** explicitly. Only pushed changes survive container exit. Review any requested merge under **Approvals**. GitHub credentials remain on the gateway.
5. **Agent sessions → Revoke** stops new requests. The launcher polls for revocation and stops its child. In-flight upstream requests may finish. Runs have a 14 minute timeout and credentials have a 15 minute ceiling. Success requires a verified repository read in the session audit. Inspect the audit separately for pushes and merges. The model's final message is untrusted.

## Prepare Docker for Codex

Use a trusted local Linux-container Docker Desktop engine with `host.docker.internal` routing to the host loopback gateway. The native Linux Docker bridge can need different networking. Keep the gateway bound to loopback. Remote Docker contexts are rejected. Build the two local images from the repository root, with LF line endings for shell scripts.

```sh
docker build -f docker/sandbox/Dockerfile -t grantgate-sandbox:local docker/sandbox
docker build -f docker/sandbox/Dockerfile.codex -t grantgate-codex:local docker/sandbox
```

The desktop release does not install Docker, the sandbox image or the model CLIs. The launcher inspects a local image and pins its ID for the run. It fails if the ID changes after discovery. No host folders, SSH agent, Docker socket or GitHub login are mounted. The launcher passes the file-based Codex login and session via stdin to a non-root container with temporary filesystems. The container can read that model login. Use only trusted images and tasks. It has outbound networking and may reach host services. Docker isolation is not a network firewall. If the desktop or engine crashes, check for leftover containers before another run.

The optional `GRANTGATE_LOCAL_VM` profile selects Docker in a preconfigured local QEMU guest. It points at an absolute private directory with an SSH identity `gg_key`, pinned OpenSSH `known` file and loopback forwarded SSH `port`. The guest user `gg` needs Docker access and QEMU NAT host routing via `10.0.2.2`. No VM image or keys belong in version control.

## Repeat the read-only smoke checks

With the desktop closed and `GRANTGATE_CONFIG` set, run from the repository root. The first command only discovers tools. The other two contact the configured repository and use the model subscription. The Docker command explicitly copies Codex login data into the container. Use the configured sandbox name exactly.

```sh
cargo run -p grantgate-core --example launch_check
cargo run -p grantgate-core --example launch_check -- owner/sandbox --local-antigravity
cargo run -p grantgate-core --example launch_check -- owner/sandbox --docker-copy-codex-auth
```

These checks bind the gateway to port 18421. The normal test suite uses a mock upstream for repository separation and write denials.
