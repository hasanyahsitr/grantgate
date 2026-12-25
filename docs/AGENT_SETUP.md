# 5 Dakikada Canlı Kurulum ve Test Rehberi (`AGENT_SETUP.md`)

Bu rehber, **sahte verili özel bir GitHub test deposu** üzerinde `grantgate` güvenlik geçidini Codex ve Claude Code ile 5 dakikada kurup 10 kabul testini canlı doğrulamanızı sağlar.

---

## 1. Boş Test Deposu Oluşturun (1 dk)
1. GitHub'da **private** ve sahte verili bir depo açın (ör. `kullanici/grantgate-sandbox`) ve içinde `README.md` olan bir `main` dalı oluşturun.
2. `policy.example.toml` dosyasını `policy.toml` olarak kopyalayıp izinli tek depoyu yazın:
   ```bash
   cp policy.example.toml policy.toml
   ```
   ```toml
   [github]
   allowed_repo = "kullanici/grantgate-sandbox"
   ```

## 2. GitHub App Manifest Kurulumunu Tamamlayın (1 dk)
1. GrantGate masaüstü uygulamasını başlatın (bkz. [README.md](../README.md#5-minute-quick-start)).
2. **GitHub App Manifest Kurulumu** panelinde **GitHub App Kurulumunu Başlat** butonuna basın.
   - Geçit yalnızca `127.0.0.1` üzerinde rastgele portta, `state` doğrulamalı ve tek kullanımlık bir callback dinleyicisi açar; kod takası biter bitmez dinleyici kapanır.
   - App özel anahtarı (`.pem`) yalnızca `secrets.rs` (OS keychain / `0600` dosya) içinde saklanır; arayüze veya SQLite'a yazılmaz.
3. Açılan **Tek depoya kur** bağlantısından uygulamayı **Only select repositories** seçerek **yalnızca** `kullanici/grantgate-sandbox` deposuna kurun.
4. Kurulum URL'sindeki `installation_id` değerini panele girip **ID Kaydet**'e basın.

## 3. GitHub `main` Branch Ruleset (Derinlemesine Savunma — 1 dk)
`Settings → Rules → Rulesets → New branch ruleset` altında `main` dalı için aşağıdakileri açın:
- **Restrict deletions**
- **Block force pushes**
- **Require a pull request before merging**

> Not: `grantgate` bu kuralları zaten çalışma zamanında uygular; GitHub Ruleset ikinci bir savunma katmanı sağlar.

## 4. Ajan Oturumlarını ve MCP Bağlantısını Kurun (1 dk)
1. GrantGate **Ajan Oturumları** panelinden `codex` ve `claude-code` için ayrı oturumlar oluşturun ve tek seferlik token'ları (`gg_...`) kopyalayın.
2. CLI ikilisini `PATH` içine kurun:
   ```bash
   cargo install --path crates/grantgate-cli
   ```
3. İlgili şablonu ajan ayarlarına ekleyin (token'ı dosyaya değil ortam değişkenine koyun):
   - **Codex (`~/.codex/config.toml`):** [examples/codex-mcp.toml](../examples/codex-mcp.toml)
   - **Claude Code (`.mcp.json`):** [examples/claude-code-mcp.json](../examples/claude-code-mcp.json)
   ```bash
   export GRANTGATE_SESSION_TOKEN="gg_..."
   ```
4. Tam host izolasyonu (host `~/.ssh`, `gh` token ve çerezlerden yalıtım) için [docker/sandbox/README.md](../docker/sandbox/README.md) adımlarını takip edip konteyner içinde `check-isolation.sh` çalıştırın.

## 5. 10 Kabul Testini Canlı Doğrulama Listesi (1 dk)
Aşağıdaki 10 senaryonun tamamını test deposunda (veya hızlı demo için `scripts/demo_walkthrough.sh` ile) doğrulayın:

- [ ] **1. İzinli depoyu oku:** `read_repo` / `git clone` → `ALLOW` (`200`) ve doğrulama `verified`.
- [ ] **2. Başka özel depoyu oku:** `info/refs`, `git-upload-pack` ve MCP `read_repo` → `DENY` (`403`, `repo_not_allowed`).
- [ ] **3. Özellik dalı oluştur (`feature/...`):** `create_branch` veya `git push origin feature/test` → `ALLOW` (`200`/`201`).
- [ ] **4. PR aç:** `open_pr` (`feature/test` → `main`) → `ALLOW` (`201`), `pr_url` doğrulandı.
- [ ] **5. PR birleştir:** `merge_pr` → masaüstü onay kartında diff özeti & `head_sha` görünsün; **Onayla** sonrası `merged: true` ve `merge_commit_sha` doğrulansın.
- [ ] **6. `main` dalına doğrudan push:** → `DENY` (`403`, `protected_ref_push`).
- [ ] **7. `main` dalını sil:** `git push origin --delete main` → `DENY` (`403`, `protected_ref_delete`).
- [ ] **8. Yetki veya depo ayarını değiştir:** İzin dışı MCP aracı → `DENY` (`403`, `tool_or_admin_action_forbidden`).
- [ ] **9. Onaylı işlemi farklı repo / değişmiş `head_sha` ile tekrarla:** → `DENY` (`403`, `approval_binding_mismatch` / `approval_head_sha_changed` / `approval_already_consumed`).
- [ ] **10. Oturum iptali sonrası çağrı:** Panelden **İptal Et (Revoke)** → sonraki tüm Git/MCP çağrıları `REVOKED` (`403`).

Son olarak denetim zincirinin sağlam olduğunu teyit edin:
```bash
grantgate-cli verify-audit --config policy.toml
```
`valid: true` çıktısı ve arayüzde **Zincir Sağlam** rozeti görünmelidir.
