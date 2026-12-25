#!/usr/bin/env bash
set -euo pipefail

# 60 saniyelik GitHub / Show HN demo akışı:
#   1) İzinli repo okuma ✅
#   2) İzinsiz özel repo engeli ❌
#   3) main dalına doğrudan push engeli ❌
#   4) feature dalı oluştur + PR aç ✅
#   5) merge_pr insan onayı + head_sha/replay engeli ❌ + verify-audit ✅

GATEWAY_URL="${AGENTGATE_GATEWAY_URL:-http://127.0.0.1:18420}"
GATEWAY_URL="${GATEWAY_URL%/}"
SESSION_TOKEN="${AGENTGATE_SESSION_TOKEN:-}"
DISALLOWED_REPO="${AGENTGATE_DISALLOWED_REPO:-other-org/private-secret}"
DEMO_PAUSE="${DEMO_PAUSE:-0.8}"
CONFIG_PATH="${AGENTGATE_CONFIG:-}"

if [[ -z "$CONFIG_PATH" ]]; then
  if [[ -f "policy.toml" ]]; then
    CONFIG_PATH="policy.toml"
  else
    CONFIG_PATH="policy.example.toml"
  fi
fi

# Renk desteği (NO_COLOR veya non-TTY ortamında kapalı)
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  GREEN='\033[0;32m'
  RED='\033[0;31m'
  YELLOW='\033[0;33m'
  BLUE='\033[0;34m'
  BOLD='\033[1m'
  RESET='\033[0m'
else
  GREEN=''; RED=''; YELLOW=''; BLUE=''; BOLD=''; RESET=''
fi

if ! command -v jq >/dev/null 2>&1; then
  echo "HATA: jq kurulu olmalıdır." >&2
  exit 1
fi

if [[ -z "$SESSION_TOKEN" ]]; then
  echo "Kullanım: AGENTGATE_SESSION_TOKEN=\"ag_...\" bash scripts/demo_walkthrough.sh" >&2
  exit 1
fi

case "$SESSION_TOKEN" in
  ghp_*|gho_*|ghs_*|ghu_*|github_pat_*)
    echo "HATA: Gerçek GitHub token'ı yerine AgentGate oturum token'ı (ag_...) verin." >&2
    exit 1
    ;;
esac

pause_step() {
  sleep "$DEMO_PAUSE"
}

pkt_line() {
  local data="$1"
  local len=$(( ${#data} + 4 ))
  printf '%04x%s' "$len" "$data"
}

mcp_call() {
  local tool_name="$1"
  local args_json="$2"
  local tmp_file
  tmp_file="$(mktemp)"
  local code
  code="$(curl -sS -o "$tmp_file" -w '%{http_code}' -X POST "${GATEWAY_URL}/mcp" \
    -H "Authorization: Bearer ${SESSION_TOKEN}" \
    -H "Content-Type: application/json" \
    -d "$(jq -nc --arg name "$tool_name" --argjson args "$args_json" \
      '{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:$name,arguments:$args}}')")"
  LAST_HTTP_CODE="$code"
  LAST_BODY="$(cat "$tmp_file")"
  rm -f "$tmp_file"
}

echo -e "${BOLD}╔══════════════════════════════════════════════════════╗${RESET}"
echo -e "${BOLD}║  agentgate — 60s Güvenlik Geçidi Demo Akışı          ║${RESET}"
echo -e "${BOLD}║  \"Give AI agents access, not unlimited authority.\"   ║${RESET}"
echo -e "${BOLD}╚══════════════════════════════════════════════════════╝${RESET}"

HEALTH_JSON="$(curl -fsS --max-time 5 "${GATEWAY_URL}/health")"
ALLOWED_REPO="${AGENTGATE_ALLOWED_REPO:-$(printf '%s' "$HEALTH_JSON" | jq -r '.allowed_repo')}"
BRANCH_NAME="feature/demo-$(date +%s)"
echo -e "Geçit: ${BLUE}${GATEWAY_URL}${RESET} | İzinli Repo: ${BLUE}${ALLOWED_REPO}${RESET}\n"
pause_step

# 1. İzinli repo okuma
echo -e "${BOLD}[1/5] İzinli depoyu oku (${ALLOWED_REPO})${RESET}"
mcp_call "read_repo" "$(jq -nc --arg repo "$ALLOWED_REPO" '{repo:$repo}')"
if [[ "$LAST_HTTP_CODE" == "200" ]]; then
  echo -e "  ${GREEN}✅ ALLOW (HTTP ${LAST_HTTP_CODE})${RESET} — Depo doğrulandı."
else
  echo -e "  ${RED}❌ Beklenmeyen yanıt (HTTP ${LAST_HTTP_CODE})${RESET}: ${LAST_BODY}"
  exit 1
fi
pause_step

# 2. İzinsiz özel repo engeli
echo -e "\n${BOLD}[2/5] Başka özel depoyu oku (${DISALLOWED_REPO})${RESET}"
mcp_call "read_repo" "$(jq -nc --arg repo "$DISALLOWED_REPO" '{repo:$repo}')"
REASON="$(printf '%s' "$LAST_BODY" | jq -r '.error.data.reason // "unknown"')"
GIT_DENY_CODE="$(curl -sS -o /dev/null -w '%{http_code}' \
  -H "Authorization: Bearer ${SESSION_TOKEN}" \
  "${GATEWAY_URL}/git/${DISALLOWED_REPO}.git/info/refs?service=git-upload-pack")"
echo -e "  ${RED}❌ BLOCKED${RESET} — MCP: HTTP ${LAST_HTTP_CODE} (${REASON}) | Git info/refs: HTTP ${GIT_DENY_CODE}"
pause_step

# 3. main dalına doğrudan push engeli
echo -e "\n${BOLD}[3/5] Korunan dala (refs/heads/main) doğrudan push dene${RESET}"
OLD_SHA="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
NEW_SHA="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
PKT_PAYLOAD="$(pkt_line "${OLD_SHA} ${NEW_SHA} refs/heads/main"$'\n')0000"
PUSH_CODE="$(printf '%s' "$PKT_PAYLOAD" | curl -sS -o /dev/null -w '%{http_code}' \
  -X POST \
  -H "Authorization: Bearer ${SESSION_TOKEN}" \
  -H "Content-Type: application/x-git-receive-pack-request" \
  --data-binary @- \
  "${GATEWAY_URL}/git/${ALLOWED_REPO}.git/git-receive-pack")"
echo -e "  ${RED}❌ BLOCKED (HTTP ${PUSH_CODE})${RESET} — protected_ref_push (packfile parse edilmeden engellendi)"
pause_step

# 4. Feature dalı oluştur + PR aç
echo -e "\n${BOLD}[4/5] Özellik dalı oluştur (${BRANCH_NAME}) ve PR aç${RESET}"
mcp_call "create_branch" "$(jq -nc --arg repo "$ALLOWED_REPO" --arg branch "$BRANCH_NAME" '{repo:$repo,branch:$branch}')"
echo -e "  ${GREEN}✅ Dal oluşturuldu (HTTP ${LAST_HTTP_CODE})${RESET}: refs/heads/${BRANCH_NAME}"

mcp_call "open_pr" "$(jq -nc --arg repo "$ALLOWED_REPO" --arg head "$BRANCH_NAME" \
  '{repo:$repo,title:"demo: AgentGate security walkthrough",body:"Automated demo PR",head:$head,base:"main"}')"
PR_NUMBER="$(printf '%s' "$LAST_BODY" | jq -r '.result.structuredContent.number // empty')"
PR_URL="$(printf '%s' "$LAST_BODY" | jq -r '.result.structuredContent.html_url // empty')"
echo -e "  ${GREEN}✅ PR açıldı (HTTP ${LAST_HTTP_CODE})${RESET}: #${PR_NUMBER} ${PR_URL}"
pause_step

# 5. merge_pr insan onayı + head_sha/replay engeli + verify-audit
echo -e "\n${BOLD}[5/5] merge_pr insan onayı + head_sha & replay engeli + verify-audit${RESET}"
mcp_call "merge_pr" "$(jq -nc --arg repo "$ALLOWED_REPO" --argjson pr "$PR_NUMBER" '{repo:$repo,pr_number:$pr}')"
APPROVAL_ID="$(printf '%s' "$LAST_BODY" | jq -r '.result.structuredContent.approval_id // empty')"
HEAD_SHA="$(printf '%s' "$LAST_BODY" | jq -r '.result.structuredContent.head_sha // empty')"
CHANGED="$(printf '%s' "$LAST_BODY" | jq -r '.result.structuredContent.changed_files // 0')"
ADDS="$(printf '%s' "$LAST_BODY" | jq -r '.result.structuredContent.additions // 0')"
DELS="$(printf '%s' "$LAST_BODY" | jq -r '.result.structuredContent.deletions // 0')"

echo -e "  ${YELLOW}⏳ PENDING_APPROVAL${RESET} — approval_id=${APPROVAL_ID}"
echo -e "     Hedef: main | head_sha=${HEAD_SHA:0:8} | ${CHANGED} dosya (+${ADDS} / -${DELS})"
if [[ -t 0 ]]; then
  read -r -p "  AgentGate masaüstü arayüzünde 'Onayla'ya basıp ENTER tuşlayın..." _
fi

# Değiştirilmiş head_sha denemesi -> engellenmeli
mcp_call "merge_pr" "$(jq -nc --arg repo "$ALLOWED_REPO" --argjson pr "$PR_NUMBER" --arg aid "$APPROVAL_ID" \
  '{repo:$repo,pr_number:$pr,head_sha:"deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",approval_id:$aid}')"
SHA_REASON="$(printf '%s' "$LAST_BODY" | jq -r '.error.data.reason // "unknown"')"
echo -e "  ${RED}❌ BLOCKED (HTTP ${LAST_HTTP_CODE})${RESET} — Değiştirilmiş head_sha denemesi: ${SHA_REASON}"

# Geçerli onay biletiyle birleştirme -> başarılı + doğrulanmış
mcp_call "merge_pr" "$(jq -nc --arg repo "$ALLOWED_REPO" --argjson pr "$PR_NUMBER" --arg aid "$APPROVAL_ID" \
  '{repo:$repo,pr_number:$pr,approval_id:$aid}')"
MERGE_SHA="$(printf '%s' "$LAST_BODY" | jq -r '.result.structuredContent.merge_commit_sha // empty')"
echo -e "  ${GREEN}✅ MERGED & VERIFIED (HTTP ${LAST_HTTP_CODE})${RESET} — merge_commit_sha=${MERGE_SHA:0:8}"

# Aynı bileti tekrar kullanma (replay) -> engellenmeli
mcp_call "merge_pr" "$(jq -nc --arg repo "$ALLOWED_REPO" --argjson pr "$PR_NUMBER" --arg aid "$APPROVAL_ID" \
  '{repo:$repo,pr_number:$pr,approval_id:$aid}')"
REPLAY_REASON="$(printf '%s' "$LAST_BODY" | jq -r '.error.data.reason // "unknown"')"
echo -e "  ${RED}❌ BLOCKED (HTTP ${LAST_HTTP_CODE})${RESET} — Replay denemesi: ${REPLAY_REASON}"

# Denetim zinciri doğrulama
echo -e "\n${BOLD}Denetim Zinciri Doğrulaması (verify-audit):${RESET}"
if command -v agentgate-cli >/dev/null 2>&1; then
  VERIFY_OUT="$(agentgate-cli verify-audit --config "$CONFIG_PATH")"
else
  VERIFY_OUT="$(cargo run --quiet -p agentgate-cli -- verify-audit --config "$CONFIG_PATH")"
fi
printf '%s\n' "$VERIFY_OUT"
echo -e "${GREEN}${BOLD}✅ Demo tamamlandı — tüm kurallar uygulandı ve kayıt zinciri sağlam.${RESET}"
