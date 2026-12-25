import { useCallback, useEffect, useState, type FormEvent } from "react";
import { formatIpcError, ipc } from "../ipc";
import type { SessionSummary } from "../types";

interface Props {
  onMutated: () => void;
}

export function SessionsPanel({ onMutated }: Props) {
  const [sessions, setSessions] = useState<SessionSummary[]>([]);
  const [agentType, setAgentType] = useState<"codex" | "claude-code">("codex");
  const [displayName, setDisplayName] = useState("");
  const [oneTimeToken, setOneTimeToken] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const items = await ipc.listSessions();
      setSessions(items);
      setError(null);
    } catch (err) {
      setError(formatIpcError(err));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setCopied(false);
    try {
      const created = await ipc.createSession(agentType, displayName);
      setOneTimeToken(created.one_time_token);
      setDisplayName("");
      await load();
      onMutated();
    } catch (err) {
      setError(formatIpcError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleRevoke = async (sessionId: string) => {
    setError(null);
    try {
      await ipc.revokeSession(sessionId);
      await load();
      onMutated();
    } catch (err) {
      setError(formatIpcError(err));
    }
  };

  const handleCopy = async () => {
    if (!oneTimeToken) return;
    try {
      await navigator.clipboard.writeText(oneTimeToken);
      setCopied(true);
    } catch {
      setError("Panoya kopyalanamadı; token'ı elle seçip kopyalayın.");
    }
  };

  return (
    <section className="panel">
      <div className="panel-header">
        <h2>Ajan Oturumları</h2>
        <span className="pill">
          {sessions.filter((s) => s.status === "active").length} aktif
        </span>
      </div>

      <form className="inline-form" onSubmit={(e) => void handleCreate(e)}>
        <select
          aria-label="Ajan türü"
          value={agentType}
          onChange={(e) => setAgentType(e.target.value as "codex" | "claude-code")}
        >
          <option value="codex">codex</option>
          <option value="claude-code">claude-code</option>
        </select>
        <input
          type="text"
          placeholder="Oturum adı (isteğe bağlı)"
          value={displayName}
          onChange={(e) => setDisplayName(e.target.value)}
        />
        <button type="submit" className="btn btn-primary" disabled={busy}>
          Oturum Oluştur
        </button>
      </form>

      {error && <div className="error-box">{error}</div>}

      {oneTimeToken && (
        <div className="token-box">
          <div className="token-box-header">
            <strong>Tek seferlik oturum token’ı</strong>
            <span>Kapatıldıktan sonra tekrar gösterilmez.</span>
          </div>
          <code className="token-value">{oneTimeToken}</code>
          <div className="button-row">
            <button type="button" className="btn btn-primary" onClick={() => void handleCopy()}>
              {copied ? "Kopyalandı" : "Kopyala"}
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              onClick={() => {
                setOneTimeToken(null);
                setCopied(false);
              }}
            >
              Kapat
            </button>
          </div>
        </div>
      )}

      {sessions.length === 0 ? (
        <p className="empty-state">Henüz oturum oluşturulmadı.</p>
      ) : (
        <div className="stack">
          {sessions.map((s) => (
            <div key={s.session_id} className="session-row">
              <div className="session-info">
                <div className="session-title">
                  <strong>{s.display_name}</strong>
                  <span className="pill">{s.agent_type}</span>
                  <span
                    className={`status-badge ${
                      s.status === "active" ? "badge-allow" : "badge-revoked"
                    }`}
                  >
                    {s.status === "active" ? "AKTİF" : "İPTAL EDİLDİ"}
                  </span>
                </div>
                <div className="muted mono">
                  {s.allowed_repo} · {s.session_id.slice(0, 8)}
                </div>
              </div>
              {s.status === "active" && (
                <button
                  type="button"
                  className="btn btn-deny"
                  onClick={() => void handleRevoke(s.session_id)}
                >
                  İptal Et (Revoke)
                </button>
              )}
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
