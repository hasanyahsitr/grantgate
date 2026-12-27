#!/bin/bash
# Fixed entrypoint supplied by GrantGate. No mounts and no secrets in docker inspect.
set -euo pipefail
umask 077
test "$(id -u)" = 1000 && test -f /.dockerenv && test ! -S /var/run/docker.sock || exit 10
mkdir -p "$HOME/.codex"
IFS= read -r GRANTGATE_SESSION_TOKEN
export GRANTGATE_SESSION_TOKEN
IFS= read -r auth
printf '%s' "$auth" | base64 -d > "$HOME/.codex/auth.json"
unset auth
IFS= read -r request
printf '%s' "$request" | base64 -d > /tmp/task
unset request
cd /workspace
# Shallow clients prepend a "shallow <sha>" line to receive-pack. The
# gateway accepts only ref commands. Keep writes on a full single branch.
clone_flags=(--single-branch --no-tags)
case "$GRANTGATE_RUN_MODE" in
  read) clone_flags+=(--depth 1) ;;
  branch) ;;
  *) exit 10 ;;
esac
/usr/local/bin/entrypoint.sh git clone --quiet --no-recurse-submodules "${clone_flags[@]}" "https://github.com/$GRANTGATE_ALLOWED_REPO.git" checkout || exit 11
cd checkout
timeout 810 codex exec --ephemeral --ignore-user-config --no-read-memories --no-subagents \
  --sandbox danger-full-access --disable apps --disable plugins --disable shell_snapshot \
  -c 'web_search="disabled"' -c 'model_reasoning_effort="low"' \
  -c "mcp_servers.grantgate.url=\"$GRANTGATE_GATEWAY_URL/mcp\"" \
  -c 'mcp_servers.grantgate.bearer_token_env_var="GRANTGATE_SESSION_TOKEN"' \
  -c 'mcp_servers.grantgate.default_tools_approval_mode="approve"' \
  -c 'mcp_servers.grantgate.required=true' -c 'mcp_servers.grantgate.tool_timeout_sec=360' - < /tmp/task
