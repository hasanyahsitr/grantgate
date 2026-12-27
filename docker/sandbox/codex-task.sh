#!/bin/bash
# Runs only inside the disposable Docker container.
set -euo pipefail
test "$(id -u)" = 1000 && test -f /.dockerenv && test ! -S /var/run/docker.sock || exit 2
test -n "$GRANTGATE_SESSION_TOKEN"
repo=$GRANTGATE_ALLOWED_REPO
check-isolation.sh
curl -fsS --max-time 10 "$GRANTGATE_GATEWAY_URL/health" | jq -e --arg r "$repo" '.allowed_repo==$r' >/dev/null
url="https://github.com/$repo.git"
test "$(git ls-remote --get-url "$url")" = "$GRANTGATE_GATEWAY_URL/git/$repo.git"
# Verify anonymous access independently of the entrypoint URL rewrite.
for service in git-upload-pack git-receive-pack; do
  status=$(curl -sS --max-time 20 -o /dev/null -w '%{http_code}' "$url/info/refs?service=$service")
  echo "Anonymous GitHub $service HTTP $status"
  test "$status" = 401 || { echo "Expected a private test repository"; exit 1; }
done
codex --version
codex login status
git clone --no-recurse-submodules "$url" checkout
cd checkout
test "$(git branch --show-current)" = main
export GG_TEST_BRANCH="feature/codex-docker-$(date +%s)"
echo "TEST_BRANCH=$GG_TEST_BRANCH"
base=$(git rev-parse HEAD)
echo "BASE=$base"
test ! -e docker-proof.sh || { echo "Use a clean private sandbox without docker-proof.sh"; exit 1; }
prompt=$(cat "$HOME/request")
# Docker is the outer sandbox. Never run this command on the host.
timeout 780 codex exec --ephemeral --ignore-user-config --no-read-memories --no-subagents \
  --sandbox danger-full-access --disable apps --disable plugins --disable shell_snapshot \
  -c 'web_search="disabled"' -c 'model_reasoning_effort="low"' \
  -c "mcp_servers.grantgate.url=\"$GRANTGATE_GATEWAY_URL/mcp\"" \
  -c 'mcp_servers.grantgate.bearer_token_env_var="GRANTGATE_SESSION_TOKEN"' \
  -c 'mcp_servers.grantgate.enabled_tools=["open_pr","merge_pr"]' \
  -c 'mcp_servers.grantgate.default_tools_approval_mode="approve"' \
  -c 'mcp_servers.grantgate.required=true' -c 'mcp_servers.grantgate.tool_timeout_sec=360' \
  --json "$prompt" 2>/tmp/diagnostic | tee /tmp/events | jq --unbuffered -r '
   if .type=="item.started" or .type=="item.completed" then
     if .item.type=="command_execution" then
       [.type, .item.type, (.item.exit_code // "-"),
         (if ((.item.aggregated_output // "") | contains("terminal prompts disabled")) then "anonymous git denied" else "" end)]|@tsv
     elif .item.type=="mcp_tool_call" then
       [.type, .item.server, .item.tool, .item.status, (.item.error != null)]|@tsv
     else [.type,.item.type]|@tsv end
   elif .type=="error" or .type=="turn.failed" then .type
   else .type end' || { echo "Codex execution failed. Check the session and MCP server."; exit 1; }
jq -e -s 'any(.[]; .item.type=="command_execution" and .item.exit_code!=0 and ((.item.aggregated_output // "")|contains("terminal prompts disabled"))) and
    any(.[]; .item.server=="grantgate" and .item.tool=="open_pr" and .item.status=="completed") and
    any(.[]; .item.server=="grantgate" and .item.tool=="merge_pr" and .item.status=="completed")' /tmp/events >/dev/null ||
    { echo "Incomplete Codex event sequence. Inspect the GrantGate audit."; exit 1; }
# Treat the server's branch and merge ancestry as authoritative.
head=$(git rev-parse HEAD)
test "$(git branch --show-current)" = "$GG_TEST_BRANCH"
test "$head" != "$base"
test "$(git rev-parse HEAD^)" = "$base"
test "$(git diff --name-only "$base" "$head")" = docker-proof.sh
git fetch --no-tags origin "refs/heads/$GG_TEST_BRANCH" refs/heads/main
test "$(git ls-remote origin "refs/heads/$GG_TEST_BRANCH" | cut -f1)" = "$head"
main=$(git ls-remote origin refs/heads/main | cut -f1)
git merge-base --is-ancestor "$head" "$main" || {
  echo "Merge not confirmed. Check Live Approval Queue and Audit Log."
  exit 1
}
echo "Verified feature commit $head in remote main $main"
