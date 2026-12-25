import { useCallback, useEffect, useState, type FormEvent } from "react";
import { formatIpcError, ipc } from "../ipc";
import type { GitHubSetupStatus, ManifestFlowStart } from "../types";

interface Props {
  onMutated: () => void;
}

export function GitHubSetupPanel({ onMutated }: Props) {
  const [status, setStatus] = useState<GitHubSetupStatus | null>(null);
  const [flow, setFlow] = useState<ManifestFlowStart | null>(null);
  const [installationInput, setInstallationInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const s = await ipc.getGitHubSetupStatus();
      setStatus(s);
      if (s.installation_id) {
        setInstallationInput(String(s.installation_id));
      }
      setError(null);
    } catch (err) {
      setError(formatIpcError(err));
    }
  }, []);

  useEffect(() => {
    void load();
    let unlisten: (() => void) | undefined;
    void ipc
      .onSetupUpdated((ev) => {
        if (ev.setup) setStatus(ev.setup);
        if (ev.error) setError(ev.error);
        if (ev.status === "completed" || ev.status === "closed") {
          setFlow(null);
          onMutated();
        }
      })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});

    return () => {
      unlisten?.();
    };
  }, [load, onMutated]);

  const handleStartManifest = async () => {
    setBusy(true);
    setError(null);
    try {
      const started = await ipc.startGitHubAppManifest();
      setFlow(started);
      await load();
    } catch (err) {
      setError(formatIpcError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSaveInstallationId = async (e: FormEvent) => {
    e.preventDefault();
    const parsed = Number(installationInput.trim());
    if (!Number.isInteger(parsed) || parsed <= 0) {
      setError("Installation ID pozitif bir tam sayı olmalıdır.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const updated = await ipc.setGitHubInstallationId(parsed);
      setStatus(updated);
      onMutated();
    } catch (err) {
      setError(formatIpcError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="panel panel-wide">
      <div className="panel-header">
        <h2>GitHub App Manifest Kurulumu</h2>
        <span
          className={`status-badge ${
            status?.configured ? "badge-allow" : "badge-pending"
          }`}
        >
          {status?.configured ? "YAPILANDIRILDI" : "KURULUM GEREKLİ"}
        </span>
      </div>

      {error && <div className="error-box">{error}</div>}

      <div className="setup-grid">
        <div className="meta-grid">
          <span>
            İzinli tek depo:{" "}
            <code className="mono">{status?.allowed_repo ?? "—"}</code>
          </span>
          <span>
            App ID: <strong>{status?.app_id ?? "—"}</strong>
          </span>
          <span>
            App Slug: <code>{status?.app_slug ?? "—"}</code>
          </span>
          <span>
            Installation ID:{" "}
            <strong>{status?.installation_id ?? "Atanmadı"}</strong>
          </span>
          <span>
            Özel anahtar konumu:{" "}
            <code>{status?.key_storage_ref ?? "Keychain / 0600 dosya"}</code>
          </span>
        </div>

        <div className="setup-actions">
          <button
            type="button"
            className="btn btn-primary"
            disabled={busy}
            onClick={() => void handleStartManifest()}
          >
            GitHub App Kurulumunu Başlat
          </button>

          {flow && (
            <div className="flow-note">
              <strong>Yerel geri dönüş dinleniyor</strong> (yalnızca{" "}
              <code>127.0.0.1</code>, rastgele <code>state</code> doğrulamalı,
              tek kullanımlık).
              <div className="muted mono">Callback: {flow.callback_url}</div>
              <a
                href={flow.start_url}
                target="_blank"
                rel="noreferrer"
                className="link"
              >
                Tarayıcı açılmadıysa bağlantıyı aç
              </a>
            </div>
          )}

          {status?.configured && (
            <form
              className="inline-form"
              onSubmit={(e) => void handleSaveInstallationId(e)}
            >
              <input
                type="text"
                inputMode="numeric"
                placeholder="Installation ID"
                value={installationInput}
                onChange={(e) => setInstallationInput(e.target.value)}
              />
              <button type="submit" className="btn btn-ghost" disabled={busy}>
                ID Kaydet
              </button>
              {status.install_url && (
                <a
                  href={status.install_url}
                  target="_blank"
                  rel="noreferrer"
                  className="link"
                >
                  Tek depoya kur
                </a>
              )}
            </form>
          )}
        </div>
      </div>

      <p className="security-note">
        Ham <code>.pem</code> özel anahtarı ve kısa ömürlü token hiçbir zaman
        arayüze döndürülmez; yalnızca güvenli depoda tutulur.
      </p>
    </section>
  );
}
