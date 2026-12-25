#!/usr/bin/env bash
set -euo pipefail

# Host ortamından kazara sızabilecek tüm GitHub/SSH kimlik değişkenlerini temizle.
unset GITHUB_TOKEN GH_TOKEN GITHUB_PAT GH_ENTERPRISE_TOKEN SSH_AUTH_SOCK SSH_AGENT_PID

GATEWAY_URL="${AGENTGATE_GATEWAY_URL:-http://host.docker.internal:18420}"
GATEWAY_URL="${GATEWAY_URL%/}"
SESSION_TOKEN="${AGENTGATE_SESSION_TOKEN:-}"

# Fail-closed: Gerçek bir GitHub PAT veya IAT verilirse konteyneri başlatmayı reddet.
if [[ -n "$SESSION_TOKEN" ]]; then
  case "$SESSION_TOKEN" in
    ghp_*|gho_*|ghs_*|ghu_*|github_pat_*)
      echo "HATA: AGENTGATE_SESSION_TOKEN bir GitHub token'ı olamaz. Yalnızca AgentGate oturum token'ı (ag_...) verin." >&2
      exit 1
      ;;
  esac
fi

GITCONFIG_PATH="${HOME}/.gitconfig"
{
  printf '[user]\n'
  printf '    name = AgentGate Sandbox Agent\n'
  printf '    email = sandbox@agentgate.local\n'
  printf '[credential]\n'
  printf '    helper =\n'
  printf '[core]\n'
  printf '    sshCommand = false\n'
  printf '[url "%s/git/"]\n' "$GATEWAY_URL"
  printf '    insteadOf = https://github.com/\n'
  printf '    insteadOf = git@github.com:\n'
  if [[ -n "$SESSION_TOKEN" ]]; then
    printf '[http "%s/"]\n' "$GATEWAY_URL"
    printf '    extraHeader = Authorization: Bearer %s\n' "$SESSION_TOKEN"
  fi
} > "$GITCONFIG_PATH"
chmod 0600 "$GITCONFIG_PATH"

export AGENTGATE_GATEWAY_URL="$GATEWAY_URL"
exec "$@"
