# GrantGate kurulum ve test rehberi

İlk denemeyi yalnızca örnek dosyalar içeren özel bir GitHub deposunda yapın. Ana dala ilk commit’i ekleyin. GitHub App’i kişisel projelerinize veya üretim depolarınıza kurmanız gerekmez.

## 1. Depoyu seçin

Windows kurulum paketini kullanıyorsanız GrantGate’i bir kez açıp kapatın. `%APPDATA%\io.grantgate.desktop\policy.toml` dosyasını düzenleyin. Kaynaktan çalıştırıyorsanız [derleme adımlarındaki](../README.md#build-from-source) örnek dosyayı önce kopyalayın ve `GRANTGATE_CONFIG` değişkenini bu dosyanın tam yoluna ayarlayın. Depolama için kendi yapılandırmanızda mutlak yollar kullanın.

Mevcut `[github]` bölümünde `allowed_repo` değerini örneğin `"kullanici/grantgate-sandbox"` yapın. Antigravity için `[agents]` bölümündeki listeye `"antigravity"` ekleyin. Uygulamayı yeniden başlatın.

## 2. GitHub App’i bağlayın

1. **GitHub setup** panelinden kaydı başlatın. Açılan GitHub ekranında uygulama adını ve izinleri inceleyin.
2. **Only select repositories** ile yalnızca test deponuzu seçin. Kurulum kimliğini kaydedin.
3. **Launch agent** panelinde seçili depoyu ve CLI durumunu kontrol edin. Aynı hesap altındaki ek depolar için önce GitHub App izni, ardından **Repositories** listesindeki kayıt gerekir.
4. **Local** seçeneğiyle tek bir okuma isteği çalıştırın ve **Audit log** bölümündeki sonucu inceleyin. Model aboneliğinizden kullanım düşebilir.

Otomatik yerel oturumlar geçit üzerinden yalnızca okuma yapabilir. Ajanın bilgisayarınızda başka erişimleri olabilir. İzole Codex yazma akışı için [Docker hazırlığına](LAUNCHER.md#prepare-docker-for-codex) bakın. Konteyner, geçici Codex oturum kopyasını okuyabilir. Claude Code için bu sürümde yalnızca sahte verilerle test yapıldı.

## 3. Onay ve doğrulama

**Branch & PR** yalnızca izole Codex çalışmasında seçilebilir. GitHub’da farkı inceleyin. GrantGate kartındaki depoyu, hedef dalı ve commit kimliğini karşılaştırın. **Approve once** tek kullanımlık onay verir. Birleşme sonucunu GitHub ve **Audit log** üzerinden ayrıca doğrulayın. **Agent sessions** panelinde gerekirse oturumu iptal edin. GitHub’ın kendi koruma kurallarını etkin tutun.

## 4. Gerçek depoyu değiştirmeden deneyin

`cargo test --locked` komutu yerel bir GitHub benzetimi kullanır. [Test tablosundaki](CHECKS.md#automated-checks) senaryolar başka depoya erişim, korunan dala yazma, dal silme, değişen commit, tekrar kullanılan onay ve iptal edilmiş oturum gibi durumları kapsar. Bu olumsuz senaryoları canlı deponuzda denemeniz gerekmez.
