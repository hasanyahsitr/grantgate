# `docker/sandbox` — İzole Test Ortamı

Bu dizin, host makinedeki `~/.ssh`, `~/.gitconfig`, `~/.config/gh`, `~/.git-credentials` ve `GITHUB_TOKEN`/`GH_TOKEN` kimliklerinden arındırılmış, **non-root** (`uid=1000`) yalın bir Docker test ortamı sağlar.

## Kullanım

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

## Linux Docker Köprüsü Notu
Docker Desktop (macOS/Windows) üzerinde `host.docker.internal` doğrudan host loopback adresine bağlanır. Saf Linux Docker Engine'de konteynerden host geçidine ulaşmak için `policy.toml` içinde `bind_addr = "172.17.0.1"` ve `allow_non_loopback_bind = true` ayarlanarak erişim yalnızca `docker0` köprüsüne açılabilir; konteyner tarafında `GRANTGATE_GATEWAY_URL="http://172.17.0.1:18420"` verin.
