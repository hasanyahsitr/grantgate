# Private-repository Codex trial

Use an empty **private test repository** with an initial commit on `main`, no secrets, no automation, and no `docker-proof.sh`. GrantGate must already be running with only that repository authorized, `feature/` pushes enabled, and `merge_pr` gated by human approval. Install the GitHub App only on that sandbox. Never target a production repository.

## Run

Use Python 3.10+, an up-to-date trusted **local** Docker Desktop with Linux x86-64 containers, and a signed-in ChatGPT Codex file profile. Check that your Docker context is local. The CLI image uses the pinned Linux x64 package only. Run this in the project root.

```bash
python docker/sandbox/codex.py --repo YOUR-USER/YOUR-PRIVATE-TEST-REPO
```

1. Confirm the repository. Two local Docker builds use explicit build contexts containing only the recipes and two public scripts. No local config or authentication files enter the build.
2. In **Agent Sessions**, issue a fresh Codex session. Paste its token at the hidden terminal prompt. Use `--auth PATH` to select a separate disposable Codex login file. The default is `~/.codex/auth.json`. This requires a trusted machine and image. Keychain-only profiles must sign in separately with a file-backed profile.
3. Expect HTTP 401 from the two anonymous private Git services. The container clones through GrantGate. Codex also attempts an anonymous read, writes and tests a shell example, pushes a feature branch, calls `open_pr` and requests `merge_pr`.
4. Inspect the actual PR diff, repository, branch and head SHA before choosing **Approve** or **Deny** in the desktop app. The CLI allows those two MCP calls to be requested. GrantGate still requires a separate human decision to merge. The template expects the standard merge strategy, a single new commit and a 300-second approval window.
5. Check the final remote ancestry check and the `merge_verified` event. If a call fails, inspect GitHub and the audit log before rerunning. A failed process can leave a branch, open PR or an already merged change. Revoke the session in **Agent Sessions**, including after cancellation. The container cannot call the desktop revocation API.

## What is isolated?

The launcher uses an unprivileged disposable container, a read-only image, temporary memory filesystems, no Docker socket or host folders, dropped capabilities and no new privileges. The host's GitHub credentials stay outside. The Codex login and GrantGate token travel over Docker stdin into temporary storage. **Code in the container can read them**. Use only a trusted sandbox and a short-lived profile. Treat model output and repository content as untrusted. Codex relies on Docker as the execution boundary here. Never run the inner task on the host.

This is not a network denylist. External network traffic, public repositories, reachable host services and any separately supplied credentials remain possible. Require additional network controls if your environment needs egress isolation. Keep the gateway private. The default is `host.docker.internal:18420` on Docker Desktop. If that route cannot reach the gateway, the check stops. Do not expose the gateway to the public internet.

## Evidence from the Windows trial

The live trial used temporary local Linux virtualization and Docker Engine 28.5.2 with the host reached through its private guest route. It used Codex CLI 0.180.0. Anonymous HTTPS returned 401 and Codex's own anonymous Git read failed. The first session pushed the feature commit but failed at the initial MCP PR call. A fresh container continued from that exact commit with only the two PR tools enabled. It opened the PR and requested the merge. The user approved it in the desktop app. Five parity checks passed. A separate readback verified the merged commit's ancestry after an earlier output parser reported a false negative. These checks covered the workflow in stages. The final one-command wrapper has not been run end to end against a second clean repository.

## Original manual sandbox

The existing Compose service provides a shell without the Codex login. It has a persistent workspace volume, so keep it separate from the disposable trial. See [the manual setup](#manual-shell).


## Manual shell



1. İmajı oluşturun:
   ```bash
   docker compose -f docker/sandbox/docker-compose.yml build
   ```

2. GrantGate masaüstü arayüzünün **Ajan Oturumları** panelinden tek seferlik bir oturum token'ı (`gg_...`) üretip konteyneri başlatın:
   ```bash
   GRANTGATE_SESSION_TOKEN="gg_..." \
   GRANTGATE_ALLOWED_REPO="kullanici/grantgate-sandbox" \
   docker compose -f docker/sandbox/docker-compose.yml run --rm sandbox
   ```

3. Konteyner içinde izolasyon ve geçit bağlantısını doğrulayın:
   ```bash
   check-isolation.sh
   ```

4. Artık `git clone https://github.com/<owner>/<repo>.git` komutları `entrypoint.sh` tarafından otomatik olarak `GRANTGATE_GATEWAY_URL/git/...` adresine yönlendirilir; GitHub App özel anahtarı veya Installation Token hiçbir zaman konteynere girmez.
