#!/usr/bin/env bash
set -euo pipefail

GATEWAY_URL="${GRANTGATE_GATEWAY_URL:-http://host.docker.internal:18420}"
GATEWAY_URL="${GATEWAY_URL%/}"
SESSION_TOKEN="${GRANTGATE_SESSION_TOKEN:-}"

FAILED=0

pass() { printf '  [GEÇTİ] %s\n' "$1"; }
fail() { printf '  [KALDI] %s\n' "$1"; FAILED=1; }

echo "=== GrantGate Sandbox İzolasyon Kontrolü ==="

# 1. Non-root kullanıcı kontrolü
if [[ "$(id -u)" -ne 0 ]]; then
  pass "Non-root kullanıcı aktif (uid=$(id -u))"
else
  fail "Konteyner root olarak çalışıyor!"
fi

# 2. SSH anahtarı ve agent kontrolü
if [[ -z "${SSH_AUTH_SOCK:-}" ]] && { [[ ! -d "$HOME/.ssh" ]] || [[ -z "$(ls -A "$HOME/.ssh" 2>/dev/null)" ]]; }; then
  pass "SSH anahtarı ve SSH_AUTH_SOCK bulunamadı"
else
  fail "SSH anahtarı veya SSH_AUTH_SOCK tespit edildi!"
fi

# 3. Host git kimlik dosyaları ve gh dizini kontrolü
if [[ ! -e "$HOME/.git-credentials" ]] && [[ ! -d "$HOME/.config/gh" ]]; then
  pass "~/.git-credentials ve ~/.config/gh bulunamadı"
else
  fail "Host git kimlik dosyası veya gh dizini tespit edildi!"
fi

# 4. GitHub token ortam değişkenleri kontrolü
if [[ -z "${GITHUB_TOKEN:-}" && -z "${GH_TOKEN:-}" && -z "${GITHUB_PAT:-}" && -z "${GH_ENTERPRISE_TOKEN:-}" ]]; then
  pass "GITHUB_TOKEN / GH_TOKEN / GITHUB_PAT tanımlı değil"
else
  fail "Konteyner ortamında GitHub token değişkeni bulundu!"
fi

# 5. gh CLI oturum kontrolü
if ! command -v gh >/dev/null 2>&1; then
  pass "gh CLI kurulu değil (host gh oturumu taşınamaz)"
elif ! gh auth status >/dev/null 2>&1; then
  pass "gh CLI oturumu kapalı"
else
  fail "gh CLI aktif bir oturuma sahip!"
fi

# 6. GRANTGATE_SESSION_TOKEN kontrolü
if [[ -n "$SESSION_TOKEN" ]]; then
  case "$SESSION_TOKEN" in
    ghp_*|gho_*|ghs_*|ghu_*|github_pat_*)
      fail "GRANTGATE_SESSION_TOKEN gerçek bir GitHub token öneki taşıyor!"
      ;;
    *)
      pass "GRANTGATE_SESSION_TOKEN tanımlı (GitHub PAT/IAT öneki yok)"
      ;;
  esac
else
  fail "GRANTGATE_SESSION_TOKEN tanımlı değil"
fi

# 7. Geçit /health erişilebilirlik kontrolü
HEALTH_JSON="$(curl -fsS --max-time 5 "${GATEWAY_URL}/health" 2>/dev/null || true)"
if [[ -n "$HEALTH_JSON" ]] && [[ "$(printf '%s' "$HEALTH_JSON" | jq -r '.status // empty')" == "ok" ]]; then
  ALLOWED="$(printf '%s' "$HEALTH_JSON" | jq -r '.allowed_repo // "unknown"')"
  pass "GrantGate geçidi erişilebilir (${GATEWAY_URL}, repo: ${ALLOWED})"
else
  fail "GrantGate geçidine erişilemedi (${GATEWAY_URL}/health)"
fi

# 8. MCP 4-araç listesi ve kontrol düzlemi kapalı kontrolü (/approve -> 404)
if [[ -n "$SESSION_TOKEN" ]]; then
  TOOLS_JSON="$(curl -sS --max-time 5 -X POST "${GATEWAY_URL}/mcp" \
    -H "Authorization: Bearer ${SESSION_TOKEN}" \
    -H "Content-Type: application/json" \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' 2>/dev/null || true)"
  TOOLS_SORTED="$(printf '%s' "$TOOLS_JSON" | jq -r '(.result.tools // []) | map(.name) | sort | join(",")' 2>/dev/null || true)"
  if [[ "$TOOLS_SORTED" == "create_branch,merge_pr,open_pr,read_repo" ]]; then
    pass "MCP araç listesi daraltılmış 4 araçla sınırlı (${TOOLS_SORTED})"
  else
    fail "Beklenen 4 MCP aracı doğrulanamadı (alınan: '${TOOLS_SORTED}')"
  fi

  APPROVE_STATUS="$(curl -sS --max-time 5 -o /dev/null -w '%{http_code}' "${GATEWAY_URL}/approve" 2>/dev/null || echo '000')"
  if [[ "$APPROVE_STATUS" == "404" ]]; then
    pass "Kontrol düzlemi ajan HTTP portunda kapalı (/approve -> 404)"
  else
    fail "/approve beklenmeyen HTTP kodu döndürdü: ${APPROVE_STATUS}"
  fi
fi

echo "=========================================="
if [[ "$FAILED" -eq 0 ]]; then
  echo "Sonuç: Sandbox izolasyonu ve GrantGate bağlantısı DOĞRULANDI."
  exit 0
else
  echo "Sonuç: Bazı izolasyon/bağlantı kontrolleri BAŞARISIZ oldu."
  exit 1
fi
