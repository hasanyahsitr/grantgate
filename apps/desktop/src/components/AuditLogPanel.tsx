import { useCallback, useEffect, useState } from "react";
import { formatIpcError, ipc } from "../ipc";
import type { AuditEventItem, ChainVerification } from "../types";

interface Props {
  refreshSignal: number;
}

function decisionBadgeClass(decision: string): string {
  switch (decision.toLowerCase()) {
    case "allow":
      return "badge-allow";
    case "deny":
    case "error":
      return "badge-deny";
    case "approved":
      return "badge-approved";
    case "revoked":
      return "badge-revoked";
    case "pending_approval":
      return "badge-pending";
    default:
      return "badge-revoked";
  }
}

function formatShortTime(ts: string): string {
  const dt = new Date(ts);
  if (Number.isNaN(dt.getTime())) return ts;
  return dt.toLocaleTimeString("tr-TR", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function AuditLogPanel({ refreshSignal }: Props) {
  const [events, setEvents] = useState<AuditEventItem[]>([]);
  const [chain, setChain] = useState<ChainVerification | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const rows = await ipc.listAuditEvents(80);
      setEvents(rows);
      setError(null);
    } catch (err) {
      setError(formatIpcError(err));
    }
  }, []);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => {
      void load();
    }, 5000);
    return () => window.clearInterval(timer);
  }, [load, refreshSignal]);

  const handleVerify = async () => {
    setVerifying(true);
    setError(null);
    try {
      const res = await ipc.verifyAuditChain();
      setChain(res);
    } catch (err) {
      setError(formatIpcError(err));
    } finally {
      setVerifying(false);
    }
  };

  return (
    <section className="panel panel-wide">
      <div className="panel-header">
        <h2>Denetim Kaydı (Audit Log)</h2>
        <div className="header-actions">
          {chain && (
            <span
              className={`status-badge ${
                chain.valid ? "badge-allow" : "badge-deny"
              }`}
            >
              {chain.valid
                ? `Zincir Sağlam (${chain.checked_events} kayıt)`
                : `Kurcalama Tespit Edildi (seq ${chain.first_broken_seq ?? "?"})`}
            </span>
          )}
          <button
            type="button"
            className="btn btn-primary"
            disabled={verifying}
            onClick={() => void handleVerify()}
          >
            {verifying ? "Doğrulanıyor…" : "Zinciri Doğrula"}
          </button>
        </div>
      </div>

      {error && <div className="error-box">{error}</div>}

      {events.length === 0 ? (
        <p className="empty-state">Henüz denetim kaydı yok.</p>
      ) : (
        <div className="table-wrap">
          <table className="audit-table">
            <thead>
              <tr>
                <th>#</th>
                <th>Zaman</th>
                <th>Ajan</th>
                <th>İşlem</th>
                <th>Karar</th>
                <th>Doğrulama</th>
                <th>Neden</th>
              </tr>
            </thead>
            <tbody>
              {events.map((ev) => (
                <tr key={ev.event_id}>
                  <td className="mono">{ev.seq}</td>
                  <td className="mono">{formatShortTime(ev.timestamp)}</td>
                  <td>{ev.agent_type || "system"}</td>
                  <td className="mono">
                    {ev.action}
                    {ev.target_repo ? (
                      <span className="muted"> ({ev.target_repo})</span>
                    ) : null}
                  </td>
                  <td>
                    <span className={`status-badge ${decisionBadgeClass(ev.decision)}`}>
                      {ev.decision.toUpperCase()}
                    </span>
                  </td>
                  <td className="mono">{ev.verification_status}</td>
                  <td className="muted mono">{ev.reason}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
