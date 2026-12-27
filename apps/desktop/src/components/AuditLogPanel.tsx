import { Icon } from "../Icons";
import { useCallback, useEffect, useState } from "react";
import { formatIpcError, ipc } from "../ipc";
import type { AuditEventItem, ChainVerification } from "../types";

const labels: Record<string, string> = {
  approval_requested: "Merge requested",
  approval_granted: "Approval granted",
  open_pr: "Open pull request",
  merge_pr: "Merge pull request",
  git_receive_pack: "Push changes",
  git_upload_pack: "Fetch repository",
  git_info_refs: "Read references",
  session_revoked: "Session revoked",
  session_created: "Session created",
};

interface Props {
  compact: boolean;
  onView: () => void;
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
  return dt.toLocaleTimeString("en-US", {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function AuditLogPanel({ refreshSignal, compact, onView }: Props) {
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(true);
  const [events, setEvents] = useState<AuditEventItem[]>([]);
  const [chain, setChain] = useState<ChainVerification | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const rows = await ipc.listAuditEvents(80);
      setEvents(rows);
      setChain((c) => (c && rows[0]?.seq > c.checked_events ? null : c));
      setError(null);
    } catch (err) {
      setError(formatIpcError(err));
    } finally {
      setLoading(false);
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
      setChain(null);
      setError(formatIpcError(err));
    } finally {
      setVerifying(false);
    }
  };

  const rows = compact
    ? events.slice(0, 5)
    : events.filter((ev) =>
        [
          ev.action,
          ev.agent_type,
          ev.decision,
          ev.reason,
          ev.target_repo,
          ev.seq,
          ev.verification_status,
        ]
          .concat(labels[ev.action] ?? "")
          .join(" ")
          .replaceAll("_", " ")
          .toLowerCase()
          .includes(query.toLowerCase().trim().replaceAll("_", " ")),
      );
  return (
    <section className={compact ? "recent" : "log"}>
      <header className="panel-header">
        {compact ? (
          <>
            <h2>Recent activity</h2>
            <button className="link" onClick={onView}>
              View audit log <Icon name="arrow" size={15} />
            </button>
          </>
        ) : (
          <>
            <h1>Audit log</h1>
            <button
              className="btn"
              disabled={verifying}
              onClick={() => void handleVerify()}
            >
              <Icon name="check" />
              {verifying ? "Verifying…" : "Verify chain"}
            </button>
          </>
        )}
      </header>
      {!compact && (
        <div className="tools">
          <input
            type="search"
            aria-label="Filter recent events"
            placeholder="Filter recent events…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <span
            role="status"
            className={
              chain?.valid ? "badge-allow" : chain ? "badge-deny" : "muted"
            }
          >
            {chain
              ? chain.valid
                ? `Chain verified · ${chain.checked_events} events`
                : `Verification failed at #${chain.first_broken_seq ?? "?"}`
              : `${rows.length} of ${events.length} recent events`}
          </span>
        </div>
      )}
      {error && (
        <div role="alert" className="error-box">
          {error}
        </div>
      )}
      {!rows.length ? (
        <p className="empty-state">
          {loading
            ? "Reading events…"
            : events.length
              ? "No matching events."
              : "No events recorded yet."}
        </p>
      ) : (
        <div
          className="table-wrap"
          role="region"
          aria-label="Activity records"
          tabIndex={0}
        >
          <table className="audit-table">
            <thead>
              <tr>
                {!compact && <th>Seq</th>}
                <th>Time</th>
                <th>Action</th>
                <th>Agent</th>
                <th>Decision</th>
                {!compact && <th>Verification</th>}
              </tr>
            </thead>
            <tbody>
              {rows.map((ev) => (
                <tr key={ev.event_id}>
                  {!compact && (
                    <td>
                      <code>{ev.seq}</code>
                    </td>
                  )}
                  <td>
                    <code>{formatShortTime(ev.timestamp)}</code>
                  </td>
                  <td>
                    <span className="event-name" title={ev.action}>
                      <Icon
                        name={
                          ev.action.includes("session")
                            ? "sessions"
                            : ev.action.includes("approval")
                              ? "approvals"
                              : "merge"
                        }
                        size={16}
                      />
                      {labels[ev.action] ?? ev.action.replaceAll("_", " ")}
                    </span>
                    {!compact && <small>{ev.target_repo}</small>}
                  </td>
                  <td>{ev.agent_type || "system"}</td>
                  <td>
                    <span
                      className={
                        "status-badge " + decisionBadgeClass(ev.decision)
                      }
                    >
                      {ev.decision === "pending_approval"
                        ? "Pending"
                        : ev.decision.replaceAll("_", " ")}
                    </span>
                    {!compact && (
                      <small>{ev.reason.replaceAll("_", " ")}</small>
                    )}
                  </td>
                  {!compact && (
                    <td>{ev.verification_status.replaceAll("_", " ")}</td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
