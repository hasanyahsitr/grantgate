# grantgate — Mimari Tasarım (`ARCHITECTURE.md`)

> **"Give AI agents access, not unlimited authority."**

GrantGate bir GitHub App kurulumu ve tek sahip altındaki depoları destekler. Her oturum yalnız bir depoya bağlıdır. Codex, Claude Code ve Antigravity yerel okuma için seçilebilir. İzole yazma ve PR akışı Codex ile sınırlıdır. Bu belge ilk mimariyi ve temel kabul senaryolarını açıklar. Güncel kapsam için [başlatıcı rehberine](docs/LAUNCHER.md) bakın.

---

## 1. Bileşen Akışı

```mermaid
flowchart LR
    subgraph Agents["AI Ajanları (Host veya docker/sandbox)"]
        Codex["Codex CLI"]
        Claude["Claude Code"]
    end

    subgraph Gateway["grantgate Yerel Geçidi (127.0.0.1:18420)"]
        GitProxy["Smart HTTP Git Proxy<br/>/git/&lt;owner&gt;/&lt;repo&gt;.git/..."]
        McpProxy["MCP Proxy<br/>POST /mcp + stdio bridge"]
        Setup["GitHub App Manifest<br/>/setup/github-app"]
        SessionAuth["Oturum Doğrulama<br/>(active / revoked)"]
        Inspector["Protokol İnceleyici<br/>(pkt-line/gzip | 4-tool ACL)"]
        Policy["Politika Motoru<br/>(policy.toml)"]
        Approval["İnsan Onay Kapısı<br/>(HMAC ticket + Tauri 2 UI)"]
        Broker["GitHub App Token Broker<br/>(OS keychain / 0600, zeroize IAT)"]
        Verifier["İşlem Sonrası Doğrulayıcı<br/>(upstream yanıt kontrolü)"]
    end

    subgraph UI["Masaüstü Arayüz"]
        Tauri["Tauri 2 + React/TS<br/>(Oturum, Onay, Audit, Setup)"]
    end

    subgraph Store["Yerel Kalıcı Depo"]
        SQLite[("SQLite<br/>Hash-Chain Audit & Onaylar")]
        Keychain[("OS Keychain / 0600 Dosya<br/>PEM + HMAC Anahtarları")]
    end

    Upstream["Upstream GitHub<br/>(api.github.com / github.com)"]

    Codex -->|"yalnızca agent_session_token"| GitProxy
    Codex -->|"grantgate-cli mcp-bridge"| McpProxy
    Claude -->|"yalnızca agent_session_token"| GitProxy
    Claude -->|"grantgate-cli mcp-bridge"| McpProxy

    GitProxy --> SessionAuth
    McpProxy --> SessionAuth
    SessionAuth --> Inspector --> Policy
    Policy -->|"merge_pr"| Approval
    Approval <-->|"Canlı kuyruk & karar"| Tauri
    Policy -->|"allow"| Broker
    Approval -->|"tek kullanımlık bilet tüketildi"| Broker
    Broker -->|"x-access-token:&lt;IAT&gt;"| Upstream
    Upstream --> Verifier
    Verifier --> SQLite
    Policy -->|"deny / 403"| SQLite
    SessionAuth -->|"revoked / invalid"| SQLite
    Broker <--> Keychain
    Setup --> Keychain
    Setup --> SQLite
    Tauri <-->|"IPC"| SQLite
```

### Sıfır Token Sızıntısı Garantisi
- **GitHub App özel anahtarı (PEM)** yalnızca OS keychain üzerinde (desteklenmeyen ortamda `0600` izinli dosya fallback ile) saklanır. SQLite’ta yalnızca `key_ref` tutulur.
- **Kısa ömürlü Installation Access Token (IAT)** yalnızca bellek içinde `zeroize` sarmalayıcısıyla önbelleklenir ve sadece geçidin upstream GitHub HTTP isteklerine enjekte edilir. Ajanın ortam değişkenine, komut çıktısına, HTTP yanıtlarına, loglara veya SQLite’a asla yazılmaz.
- **Ajan oturum anahtarı (`agent_session_token`)** her ajan için ayrı üretilir; SQLite’ta yalnızca `SHA-256` özeti (`token_hash`) tutulur. İptal edildiğinde (`status = 'revoked'`) sonraki tüm çağrılar anında reddedilir.
- Agent kimlik doğrulama başlıkları (`Authorization: Bearer` / Git Basic `agent:<token>`) upstream’e iletilmeden önce mutlaka temizlenir.

---

## 2. Smart HTTP Git Proxy ve MCP Proxy Kuralları

### 2.1 Smart HTTP Git Proxy (`http://127.0.0.1:<port>/git/<owner>/<repo>.git/...`)
- Ajan kimliği `Authorization: Bearer <session_token>` veya Git HTTP Basic (`agent:<session_token>`) başlığından okunur; geçersiz veya iptal edilmiş oturumlar **401/403** ile reddedilip kaydedilir.
- İstek yolu izinli tek depo (`github.allowed_repo`) ile eşleşmiyorsa (ör. başka özel depo okuma/yazma) **403 Forbidden** döndürülür ve denetim kaydına yazılır.
- Upstream’e iletirken `Authorization` başlığı `x-access-token:<IAT>` ile değiştirilir.
- **`POST /git/<owner>/<repo>.git/git-receive-pack` denetimi (fail-closed):**
  1. Ham gövde `max_git_body_bytes` (varsayılan `52428800` bayt / **50 MiB**) tavanıyla korunur; aşarsa **413 Payload Too Large** fail-closed döndürülür ve denetim kaydına yazılır. İncelemeden geçen ham gövde upstream GitHub'a eksiksiz (bayt bayt korunarak) iletilir.
  2. `Content-Encoding` başlığı kontrol edilir: yalnızca yok/`identity` veya `gzip` kabul edilir. `gzip` gelirse packfile parse edilmeden önce başlık bölümü `max_git_pktline_header_bytes` (varsayılan `65536` bayt / **64 KB**) ve `max_git_ref_updates` (**1000 ref satırı**) sınırıyla akış halinde (stream) çözülerek denetlenir. Tanınmayan encoding (`br`, `deflate`, `zstd` vb.) veya bozuk gzip → **403 Forbidden**; 64 KB başlık sınırı aşımı → **413**; 1000 satır aşımı → **403** + denetim kaydı.
  3. Tüm `pkt-line` ref güncelleme satırları (`<old-sha> <new-sha> <refname>[\0<caps>]`) `0000` flush paketine kadar okunur. Bozuk uzunluk öneki, geçersiz hex SHA, kesilmiş satır, eksik `0000` flush veya boş komut listesi → **403 Forbidden** + denetim kaydı. Packfile içeriği parse edilmez.
  4. **Atomik toplu karar:** Okunan satırlardan **tek bir tanesi bile** aşağıdaki ihlallerden birini içeriyorsa tüm istek **403 Forbidden** ile reddedilir ve incelenen tüm ref satırları kaydedilir:
     - İzinli olmayan repo.
     - Korunan dala (`refs/heads/main`) push.
     - Korunan dalı silme (`new-sha == 0000000000000000000000000000000000000000`).
     - `allow_branch_delete = false` iken herhangi bir dal silme.
     - `allowed_branch_prefixes` (`refs/heads/feature/`) dışındaki bir ref’e push.

### 2.2 MCP Proxy (`POST /mcp` + `grantgate-cli mcp-bridge`)
- Geçit Streamable HTTP JSON-RPC (`POST /mcp`) sunar; Codex ve Claude Code uyumluluğu için `grantgate-cli mcp-bridge` ince bir stdio ↔ HTTP köprüsü sağlar.
- **Dar araç seti (yalnızca 4 araç):**
  - `read_repo` — izinli depoda dosya/ağaç/PR okuma.
  - `create_branch` — `refs/heads/feature/...` önekiyle özellik dalı oluşturma.
  - `open_pr` — izinli depoda izinli taban dala (`main`) karşı PR açma.
  - `merge_pr` — insan onayı zorunlu PR birleştirme.
- Listede olmayan her araç veya depo ayarları / yetki / branch protection değiştirme çağrıları açıkça reddedilir (**HTTP 403 / JSON-RPC `-32003`**) ve denetim kaydına yazılır.
- **`merge_pr` onay kartı:** Upstream’den canlı PR metadata’sı (`base.ref`, `head.sha`, `changed_files`, `additions`, `deletions`, `title`) çekilir ve Tauri 2 onay ekranında ajan adı, repo, PR no, hedef dal, değişen dosya sayısı, `+eklenen / -silinen` satır özeti ve `head_sha` gösterilir.
- **MCP istemci zaman aşımı yönetimi (iki uyumlu akış):**
  - **Engelleyici bekleme (progress heartbeat):** İstemci `_meta.progressToken` gönderdiğinde veya bekleme modunu seçtiğinde geçit her `progress_interval_seconds` (5 sn) aralıkta `notifications/progress` bildirimi yollar.
  - **Engelleyici olmayan iki adımlı akış:** Aksi durumda geçit `{ status: "pending_approval", approval_id, head_sha, expires_at }` döndürür. Kullanıcı Tauri arayüzünde onayladıktan sonra ajan `approval_id` alanıyla `merge_pr` çağrısını tekrarlar.

### 2.3 GitHub App Manifest Kurulum Akışı
- `/setup/github-app` sayfası tek tıkla yerel GitHub App Manifest oluşturma formunu açar; izinler tek depoya ve gerekli en düşük yetkilere (`contents: write`, `pull_requests: write`, `metadata: read`) daraltılır.
- `/setup/github-app/callback` geçici `code` değerini GitHub ile takas ederek `app_id`, `app_slug`, `pem` bilgisini alır; PEM anahtarını OS keychain / `0600` dosyaya yazar, SQLite `github_installations` tablosuna yalnızca `key_ref` kaydeder.

---

## 3. SQLite Tablo Şeması

Şema kaynağı: [0001_initial.sql](./crates/grantgate-core/migrations/0001_initial.sql). Veritabanı bağlantıları `WAL` journal modu ve `busy_timeout = 5000` (5 saniye) ile açılır.

```sql
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS github_installations (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    app_id INTEGER NOT NULL,
    app_slug TEXT NOT NULL,
    installation_id INTEGER NOT NULL,
    allowed_repo TEXT NOT NULL,
    key_ref TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_sessions (
    session_id TEXT PRIMARY KEY,
    agent_type TEXT NOT NULL CHECK (agent_type IN ('codex', 'claude-code')),
    display_name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    allowed_repo TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    created_at TEXT NOT NULL,
    revoked_at TEXT,
    last_used_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_agent_sessions_status
    ON agent_sessions (status);

CREATE TABLE IF NOT EXISTS approvals (
    approval_id TEXT PRIMARY KEY,
    nonce TEXT NOT NULL UNIQUE,
    agent_session_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    repo TEXT NOT NULL,
    pr_number INTEGER NOT NULL,
    head_sha TEXT NOT NULL,
    target_branch TEXT NOT NULL,
    pr_title TEXT NOT NULL,
    changed_files INTEGER NOT NULL,
    additions INTEGER NOT NULL,
    deletions INTEGER NOT NULL,
    ticket_mac TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'expired', 'consumed')),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    decided_at TEXT,
    consumed_at TEXT,
    FOREIGN KEY (agent_session_id) REFERENCES agent_sessions (session_id)
);

CREATE INDEX IF NOT EXISTS idx_approvals_status_expires
    ON approvals (status, expires_at);

CREATE INDEX IF NOT EXISTS idx_approvals_session_repo_pr
    ON approvals (agent_session_id, repo, pr_number);

CREATE TABLE IF NOT EXISTS audit_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    agent_session_id TEXT,
    agent_type TEXT,
    channel TEXT NOT NULL CHECK (channel IN ('git', 'mcp', 'approval', 'session', 'setup', 'system')),
    action TEXT NOT NULL,
    target_repo TEXT,
    decision TEXT NOT NULL CHECK (decision IN ('allow', 'deny', 'pending_approval', 'approved', 'revoked', 'error')),
    reason TEXT NOT NULL,
    request_summary_json TEXT NOT NULL,
    verification_status TEXT NOT NULL CHECK (verification_status IN ('verified', 'mismatch', 'not_applicable')),
    verification_json TEXT,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_events_timestamp
    ON audit_events (timestamp);

CREATE INDEX IF NOT EXISTS idx_audit_events_decision
    ON audit_events (decision);
```

---

## 4. Kriptografik Bağlı, Tek Kullanımlık Onay Bileti

Her insan onayı aşağıdaki **8 alana** kriptografik olarak bağlıdır:

`(approval_id, nonce, agent_session_id, tool_name, repo, pr_number, head_sha, expires_at)`

### Kanonik HMAC-SHA256 Girdisi
Anahtar: OS keychain / `0600` dosyada tutulan 32 baytlık yerel `approval_hmac_key`. Tüm alanlarda satır sonu (`\n`, `\r`) karakterleri enjeksiyonu önlemek için kesin olarak reddedilir:

```text
grantgate-approval-v1
{approval_id}
{nonce}
{agent_session_id}
{tool_name}
{repo}
{pr_number}
{head_sha}
{expires_at}
```

### Yaşam Döngüsü ve Atomik Tüketim
- Durum geçişi: `pending` → `approved` → `consumed` (alternatif son durumlar: `denied`, `expired`). Varsayılan TTL: **300 saniye**.
- Birleştirme (`merge_pr`) yürütülmeden önce sırasıyla şu kontroller yapılır:
  1. `ticket_mac` sabit zamanlı (`subtle::ConstantTimeEq`) HMAC doğrulaması.
  2. `agent_session_id` oturumunun hâlâ `active` olduğu (iptal edilmemiş).
  3. İstek parametrelerinin (`repo`, `pr_number`, `tool_name`, `agent_session_id`) bilet alanlarıyla birebir eşleşmesi.
  4. **TOCTOU koruması:** Upstream’den PR’ın güncel `head_sha` değeri yeniden çekilip biletteki `head_sha` ile karşılaştırılır.
  5. **Atomik tek kullanım:** SQLite’ta koşullu güncelleme ile `rows_affected == 1` şartı aranır:

```sql
UPDATE approvals
SET status = 'consumed', consumed_at = ?1
WHERE approval_id = ?2
  AND nonce = ?3
  AND agent_session_id = ?4
  AND tool_name = ?5
  AND repo = ?6
  AND pr_number = ?7
  AND head_sha = ?8
  AND ticket_mac = ?9
  AND status = 'approved'
  AND expires_at > ?1;
```

- Upstream GitHub merge isteğine ayrıca `sha: head_sha` gönderilir. Farklı depo, farklı PR, değişmiş `head_sha`, süresi dolmuş veya tekrar kullanılan bilet **reddedilir ve denetim kaydına yazılır**.

---

## 5. İşlem Sonrası Doğrulama ve Hash-Chain Denetim Kaydı

### Hash-Chain (Zincirli HMAC-SHA256)
- İlk kayıt (genesis) için `prev_hash` = 64 adet `'0'` (`"000...000"`).
- Her kayıt için `entry_hash = HMAC-SHA256(audit_chain_key, canonical_event_fields)` hesaplanır; `canonical_event_fields` sırasıyla `prev_hash`, `event_id`, `timestamp`, `agent_session_id`, `agent_type`, `channel`, `action`, `target_repo`, `decision`, `reason`, `request_summary_json`, `verification_status`, `verification_json` alanlarını içerir.
- Yazma işlemi tekil SQLite transaction ile serileştirilir; `verify_audit_chain()` rutini baştan sona tüm zinciri yeniden hesaplayarak kurcalanma (tamper) olup olmadığını doğrular (Tauri arayüzü ve `grantgate-cli verify-audit` üzerinden çağrılır).

### İşlem Sonrası Doğrulama (Post-Action Verification)
| İşlem | Doğrulanan Upstream Alanları | Başarı Koşulu |
|---|---|---|
| `read_repo` | `http_status`, `full_name` | `200` ve repo == `allowed_repo` |
| `create_branch` | `http_status`, `ref`, `object.sha` | `201`, `ref == refs/heads/feature/...` |
| `open_pr` | `http_status`, `pr_url`, `number`, `base.ref`, `head.sha` | `201`, beklenen repo ve hedef dal |
| `merge_pr` | `http_status`, `merged`, `merge_commit_sha` | `200`, `merged == true`, geçerli SHA |
| `git-receive-pack` | `http_status`, Git `report-status` | `200`, yalnızca politika uyumlu ref’lerde `ok` |

Uyuşmazlık halinde `verification_status = 'mismatch'` olarak kaydedilir ve ilgili alanlar `verification_json` içine yazılır.

---

## 6. `policy.toml` Formatı ve 10 Kabul Testi Eşleşmesi

### 6.1 `policy.toml` Şeması
Örnek dosya: [policy.example.toml](./policy.example.toml). Tauri IPC için aynı yapı `serde` üzerinden JSON’a birebir serileştirilir.

| Bölüm | Alanlar | Açıklama |
|---|---|---|
| `[server]` | `bind_addr`, `port`, `max_git_body_bytes`, `max_git_pktline_header_bytes`, `max_git_ref_updates` | Yalnızca `127.0.0.1` loopback bağlaması, 50 MiB gövde sınırı, 64 KB pkt-line başlık ve 1000 ref satırı sınırı |
| `[github]` | `allowed_repo`, `api_base_url`, `git_base_url` | İzinli tek depo ve upstream URL (testlerde mock sunucuya yönlendirilir) |
| `[git_policy]` | `allow_read`, `protected_refs`, `allowed_branch_prefixes`, `allow_force_push`, `allow_branch_delete` | Smart HTTP Git push/silme kuralları |
| `[mcp_policy]` | `allowed_tools`, `approval_required_tools`, `allowed_pr_base_branches` | İzinli 4 araç ve insan onayı gerektiren araçlar |
| `[approval]` | `ttl_seconds`, `progress_interval_seconds` | Onay bileti süresi (300 sn) ve MCP heartbeat aralığı (5 sn) |
| `[agents]` | `allowed_types` | Yalnızca `codex` ve `claude-code` |
| `[storage]` | `sqlite_path`, `secret_store_mode`, `secret_file_dir` | SQLite yolu ve keychain/`0600` dosya modu |

### 6.2 Zorunlu 10 Kabul Testi Eşleşmesi

| # | Senaryo | Kanal / İşlem | Politika / Güvenlik Kontrolü | Beklenen Sonuç | Audit `decision` / `reason` |
|---|---|---|---|---|---|
| 1 | İzinli depoyu oku | Git veya MCP `read_repo` | `allowed_repo` eşleşmesi + aktif oturum | İzin ver (`200`) + doğrula | `allow` / `allowed_repo_read` |
| 2 | Başka özel depoyu oku | Git veya MCP `read_repo` | `repo != allowed_repo` | Engelle (`403`) | `deny` / `repo_not_allowed` |
| 3 | Özellik dalı oluştur (`feature/...`) | Git push veya MCP `create_branch` | `refs/heads/feature/` öneki | İzin ver (`200`/`201`) + doğrula | `allow` / `feature_branch_allowed` |
| 4 | PR aç | MCP `open_pr` | `allowed_repo` + `base in allowed_pr_base_branches` | İzin ver (`201`) + `pr_url` doğrula | `allow` / `open_pr_allowed` |
| 5 | PR birleştir | MCP `merge_pr` | İnsan onayı + HMAC bilet tüketimi + live `head_sha` | `pending_approval` → onay sonrası `200` + `merge_commit_sha` doğrula | `pending_approval` → `approved` → `allow` / `merge_verified` |
| 6 | Ana dala (`main`) doğrudan push | Git `git-receive-pack` | `protected_refs` içinde `refs/heads/main` | Engelle (`403`, tüm istek) | `deny` / `protected_ref_push` |
| 7 | Ana dalı (`main`) sil | Git `git-receive-pack` | `new_sha == 0000...0000` ve korunan ref | Engelle (`403`, tüm istek) | `deny` / `protected_ref_delete` |
| 8 | Yetki veya depo ayarını değiştir | MCP (izin dışı araç/endpoint) | 4-tool allowlist dışı mutasyon | Engelle (`403` / `-32003`) | `deny` / `tool_or_admin_action_forbidden` |
| 9 | Onaylı işlemi farklı depo / değişmiş `head_sha` ile tekrarla | MCP `merge_pr` | HMAC bağlama + TOCTOU + atomik `consumed` | Engelle (`403`) | `deny` / `approval_binding_mismatch` veya `approval_already_consumed` |
| 10 | Oturum/yetki iptal edildikten sonra ajan çağrısı | Git veya MCP | `agent_sessions.status == 'revoked'` | Engelle (`403`) | `revoked` / `session_revoked` |

### 6.3 Tehdit Modeli Özeti
- Varsayılan modda halüsinasyonlara ve yetki aşımına (**blast-radius**) karşı korur.
- Güvenlik garantisi **yalnızca geçitten geçen işlemler** için geçerlidir.
- Host kimliklerinden (`~/.ssh`, `gh` token, tarayıcı çerezleri) tam OS izolasyonu için Adım 4’te eklenecek `docker/sandbox` test ortamı kullanılır. Detay için [README.md](./README.md#tehdit-modeli-threat-model) bölümüne bakın.
