# agentgate

> **"Give AI agents access, not unlimited authority."**

`agentgate`, Codex ve Claude Code gibi yerel AI kodlama ajanlarına tam yetkili GitHub anahtarı vermek yerine, çalışma zamanında gerçek yetki uygulayan, hassas işlemlerde insan onayı isteyen ve her işlemi hash-chain'li SQLite kaydına doğrulayarak yazan yerel bir masaüstü güvenlik geçididir (**Rust + Tauri 2 + SQLite**).

## Mimari Özet

```mermaid
flowchart LR
    Agents["Codex / Claude Code<br/>(Host veya docker/sandbox)"] -->|"yalnızca agent_session_token"| GW["agentgate HTTP Geçidi<br/>127.0.0.1:18420<br/>(/health, /git, /mcp)"]
    GW --> Policy["Politika + pkt-line/gzip<br/>+ 4-Tool MCP ACL"]
    Policy -->|"merge_pr"| Approval["HMAC Onay Bileti<br/>(Tek Kullanımlık, TTL 300s)"]
    Policy -->|"allow"| Broker["GitHub App Token Broker<br/>(Keychain/0600, zeroize IAT)"]
    Approval -->|"consumed"| Broker
    Broker -->|"x-access-token:&lt;IAT&gt;"| GH["GitHub API & Smart HTTP"]
    GH --> Audit[("SQLite WAL<br/>Hash-Chain Denetim Kaydı")]
    UI["Tauri 2 Masaüstü (IPC-only)<br/>Onay · Oturum · Audit · Setup"] -.->|"#[tauri::command]<br/>HTTP'ye kapalı"| Approval
    UI -.->|"#[tauri::command]"| Audit
```

- **Sıfır Token Sızıntısı:** GitHub App özel anahtarı (`.pem`) yalnızca OS keychain / `0600` dosyada tutulur. Kısa ömürlü Installation Access Token (IAT) yalnızca bellekte (`zeroize`) tutulup upstream isteklere enjekte edilir.
- **Ajan HTTP Portunda Sıfır Kontrol Ucu:** Onay/ret, oturum oluşturma/iptal, zincir doğrulama ve Manifest kurulumu yalnızca Tauri 2 IPC üzerinden çalışır; ajan `curl` ile kendi kendini onaylayamaz.
- **Tek Kullanımlık Onay Bileti:** `(approval_id, nonce, agent_session_id, tool_name, repo, pr_number, head_sha, expires_at)` HMAC-SHA256 ile bağlanır, canlı `head_sha` TOCTOU kontrolünden geçer ve SQLite `WAL` (`busy_timeout=5000`) üzerinde atomik `rows_affected() == 1` ile tüketilir.

Detaylar: [ARCHITECTURE.md](./ARCHITECTURE.md)

## Tehdit Modeli (Threat Model)

- **Varsayılan modda** `agentgate`, AI ajanının halüsinasyonlarına, kazara yıkıcı push/dal silme işlemlerine ve yetki aşımına (**blast-radius**) karşı koruma sağlar.
- **Güvenlik iddiası yalnızca `agentgate` geçidinden geçen işlemler içindir.**
- Host makinede doğrudan shell erişimiyle çalışan bir ajan, OS düzeyinde izole edilmediği sürece host üzerindeki `~/.ssh`, `gh` token veya tarayıcı çerezlerine ulaşabilir.
- **Tam OS ve kimlik izolasyonu** için sağlanan [docker/sandbox](./docker/sandbox/README.md) test ortamı kullanılmalıdır.
- Git hook'ları güvenlik sınırı olarak **kullanılmaz**.

## 10 Kabul Testi (Otomatik + Canlı)

| # | Senaryo | Beklenen Sonuç | Otomatik Test (`cargo test`) |
|---|---|---|---|
| 1 | İzinli depoyu oku | `200`, `allow`, `verified` | `test_01_read_allowed_repo` |
| 2 | Başka özel depoyu oku (`info/refs`, `upload-pack`, `read_repo`) | `403`, `repo_not_allowed`, 0 upstream | `test_02_read_disallowed_private_repo_denied` |
| 3 | Özellik dalı oluştur (`feature/...`) | `200`/`201` (raw + gzip bayt bayt korunur) | `test_03_create_feature_branch_allowed` |
| 4 | PR aç | `201`, `pr_url` doğrulanır | `test_04_open_pr_allowed` |
| 5 | PR birleştir (`merge_pr`) | İnsan onayı + `merge_commit_sha` doğrulanır | `test_05_merge_pr_requires_approval_and_verifies_result` |
| 6 | `main` dalına doğrudan push | `403`, `protected_ref_push` (atomik ret) | `test_06_push_to_main_denied` |
| 7 | `main` dalını sil | `403`, `protected_ref_delete` | `test_07_delete_main_branch_denied` |
| 8 | Yetki veya depo ayarını değiştir | `403` / JSON-RPC `-32003` | `test_08_modify_repo_settings_or_permissions_denied` |
| 9 | Onaylı işlemi farklı depo / değişmiş `head_sha` ile tekrarla | `403` (binding / TOCTOU / replay) | `test_09_replay_approval_wrong_repo_or_head_sha_denied` |
| 10 | Oturum iptali sonrası çağrı | `403`, `session_revoked` | `test_10_revoked_session_denied` |

Ek güvenlik testleri (toplam **18/18**): paralel çift tüketim (`test_11`), fail-closed `413`/`403` gövde-başlık-encoding limitleri (`test_12`), hash-chain kurcalama ve sıfır token sızıntısı (`test_13`), TTL süre aşımı (`test_14`), HTTP kontrol düzlemi kapalılığı (`test_15`), `127.0.0.1` `state` doğrulamalı tek kullanımlık Manifest callback (`test_16`).

## Hızlı Başlangıç

### 1. Çekirdeği ve Tüm Testleri Çalıştır
```bash
cargo test
```

### 2. Masaüstü Arayüzü (Tauri 2)
- **Windows:** WebView2 + MSVC Build Tools + Rust + Node 20+.
- **macOS:** Xcode Command Line Tools + Rust + Node 20+.
- **Linux (Debian/Ubuntu):** `sudo apt-get install -y libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev libssl-dev`

```bash
cd apps/desktop
npm install
npm run tauri dev
```

### 3. İzole Docker Sandbox & Ajan Bağlantısı
- [docker/sandbox/README.md](./docker/sandbox/README.md) (`check-isolation.sh` ile doğrulama)
- Codex şablonu: [examples/codex-mcp.toml](./examples/codex-mcp.toml)
- Claude Code şablonu: [examples/claude-code-mcp.json](./examples/claude-code-mcp.json)
- 5 dakikalık canlı kurulum ve test listesi: [docs/AGENT_SETUP.md](./docs/AGENT_SETUP.md)

### 4. 60 Saniyelik Demo Akışı
```bash
AGENTGATE_SESSION_TOKEN="ag_..." bash scripts/demo_walkthrough.sh
```
