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
    let disposed = false;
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
        if (disposed) fn();
        else unlisten = fn;
      })
      .catch(() => {});

    return () => {
      disposed = true;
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
      setError("Installation ID must be a positive integer.");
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
        <h1>GitHub setup</h1>
        <span
          className={`status-badge ${
            status?.configured ? "badge-allow" : "badge-pending"
          }`}
        >
          {status?.configured ? "Connected" : "Setup Required"}
        </span>
      </div>

      {error && (
        <div role="alert" className="error-box">
          {error}
        </div>
      )}

      <div className="setup-grid">
        <div className="meta-grid">
          <span>
            Allowed repository:{" "}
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
            <strong>{status?.installation_id ?? "Unassigned"}</strong>
          </span>
          <span>
            Private key storage:{" "}
            <code>{status?.key_storage_ref ?? "OS Keychain / 0600 file"}</code>
          </span>
        </div>

        <div className="setup-actions">
          <button
            type="button"
            className="btn btn-primary"
            disabled={busy}
            onClick={() => void handleStartManifest()}
          >
            Start GitHub App Setup
          </button>

          {flow && (
            <div className="flow-note">
              <strong>Listening for local callback</strong> (
              <code>127.0.0.1</code> only, random <code>state</code> verified,
              one-shot).
              <div className="muted mono">Callback: {flow.callback_url}</div>
              <a
                href={flow.start_url}
                target="_blank"
                rel="noreferrer"
                className="link"
              >
                Open in browser manually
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
                aria-label="Installation ID"
                placeholder="Installation ID"
                value={installationInput}
                onChange={(e) => setInstallationInput(e.target.value)}
              />
              <button type="submit" className="btn btn-ghost" disabled={busy}>
                Save ID
              </button>
              {status.install_url && (
                <a
                  href={status.install_url}
                  target="_blank"
                  rel="noreferrer"
                  className="link"
                >
                  Install on allowed repo
                </a>
              )}
            </form>
          )}
        </div>
      </div>

      <p className="security-note">
        Raw <code>.pem</code> private keys and short-lived tokens are never
        returned to the UI; they remain in secure local storage.
      </p>
    </section>
  );
}
