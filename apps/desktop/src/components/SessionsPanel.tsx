import { useCallback, useEffect, useState, type FormEvent } from "react";
import { formatIpcError, ipc } from "../ipc";
import type { SessionSummary } from "../types";

interface Props {
  onMutated: () => void;
  repo: string;
  refresh: number;
  visible: boolean;
}

export function SessionsPanel({ onMutated, repo, refresh, visible }: Props) {
  const [sessions, setSessions] = useState<SessionSummary[]>([]);
  const [agentType, setAgentType] = useState<
    "codex" | "claude-code" | "antigravity"
  >("codex");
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
    if (visible) {
      const t = setInterval(() => void load(), 4000);
      return () => clearInterval(t);
    }
  }, [load, refresh, visible]);

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setCopied(false);
    try {
      const created = await ipc.createSession(agentType, displayName, repo);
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
      setError(
        "Could not copy to clipboard; select and copy the token manually.",
      );
    }
  };

  return (
    <section className="panel">
      <div className="panel-header">
        <h1>Agent sessions</h1>
        <span className="pill">
          {sessions.filter((s) => s.status === "active").length} active
        </span>
      </div>

      <p className="muted">
        Manual credentials for {repo}. History includes all repositories.
      </p>
      <form className="inline-form" onSubmit={(e) => void handleCreate(e)}>
        <select
          aria-label="Agent type"
          value={agentType}
          onChange={(e) =>
            setAgentType(
              e.target.value as "codex" | "claude-code" | "antigravity",
            )
          }
        >
          <option value="codex">codex</option>
          <option value="claude-code">claude-code</option>
          <option value="antigravity">antigravity</option>
        </select>
        <input
          type="text"
          aria-label="Session name"
          placeholder="Session name (optional)"
          value={displayName}
          onChange={(e) => setDisplayName(e.target.value)}
        />
        <button
          type="submit"
          className="btn btn-primary"
          disabled={busy || !!oneTimeToken || !repo}
        >
          Create session
        </button>
      </form>

      {error && (
        <div role="alert" className="error-box">
          {error}
        </div>
      )}

      {oneTimeToken && (
        <div role="status" className="token-box">
          <div className="token-box-header">
            <strong>One-time session token</strong>
            <span>Shown once — cannot be viewed again after closing.</span>
          </div>
          <code className="token-value">{oneTimeToken}</code>
          <div className="button-row">
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void handleCopy()}
            >
              {copied ? "Copied" : "Copy"}
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              onClick={() => {
                setOneTimeToken(null);
                setCopied(false);
              }}
            >
              Dismiss
            </button>
          </div>
        </div>
      )}

      {sessions.length === 0 ? (
        <p className="empty-state">No agent sessions yet.</p>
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
                    {s.status === "active" ? "ACTIVE" : "REVOKED"}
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
                  Revoke
                </button>
              )}
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
