import { useCallback, useEffect, useState } from "react";
import { formatIpcError, ipc } from "../ipc";
import type { ApprovalCard } from "../types";

interface Props {
  onMutated: () => void;
}

export function ApprovalQueuePanel({ onMutated }: Props) {
  const [approvals, setApprovals] = useState<ApprovalCard[]>([]);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const load = useCallback(async () => {
    try {
      const items = await ipc.listPendingApprovals();
      setApprovals(items);
      setError(null);
    } catch (err) {
      setError(formatIpcError(err));
    }
  }, []);

  useEffect(() => {
    void load();
    let unlisten: (() => void) | undefined;
    void ipc
      .onApprovalUpdated(() => {
        void load();
        onMutated();
      })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});

    const syncTimer = window.setInterval(() => {
      void load();
    }, 3000);
    const tickTimer = window.setInterval(() => {
      setNowMs(Date.now());
    }, 1000);

    return () => {
      unlisten?.();
      window.clearInterval(syncTimer);
      window.clearInterval(tickTimer);
    };
  }, [load, onMutated]);

  const handleDecision = async (approvalId: string, approve: boolean) => {
    setBusyId(approvalId);
    setError(null);
    try {
      await ipc.decideApproval(approvalId, approve);
      await load();
      onMutated();
    } catch (err) {
      setError(formatIpcError(err));
      await load();
    } finally {
      setBusyId(null);
    }
  };

  const remainingSeconds = (card: ApprovalCard): number => {
    const expiresMs = Date.parse(card.expires_at);
    if (Number.isNaN(expiresMs)) return card.remaining_seconds;
    return Math.max(0, Math.floor((expiresMs - nowMs) / 1000));
  };

  return (
    <section className="panel">
      <div className="panel-header">
        <h2>Live Approval Queue</h2>
        <span className="pill">{approvals.length} pending</span>
      </div>

      {error && <div className="error-box">{error}</div>}

      {approvals.length === 0 ? (
        <p className="empty-state">
          No pending <code>merge_pr</code> approval requests.
        </p>
      ) : (
        <div className="stack">
          {approvals.map((card) => {
            const ttl = remainingSeconds(card);
            const expired = ttl === 0;
            return (
              <article key={card.approval_id} className="approval-card">
                <div className="approval-top">
                  <div>
                    <strong className="mono">{card.repo}</strong>
                    <span className="pr-badge">PR #{card.pr_number}</span>
                  </div>
                  <span className={`ttl-badge ${ttl <= 30 ? "ttl-low" : ""}`}>
                    {expired ? "Expired" : `TTL: ${ttl}s`}
                  </span>
                </div>

                <div className="approval-title">{card.pr_title || "Pull Request Merge"}</div>

                <div className="meta-grid">
                  <span>
                    Agent: <strong>{card.agent_name}</strong> ({card.agent_type})
                  </span>
                  <span>
                    Target branch: <code>{card.target_branch}</code>
                  </span>
                  <span>
                    Changed files: <strong>{card.changed_files}</strong>
                  </span>
                  <span>
                    Diff:{" "}
                    <span className="diff-add">+{card.additions}</span>{" "}
                    <span className="diff-del">-{card.deletions}</span>
                  </span>
                  <span>
                    <code>head_sha</code>:{" "}
                    <code title={card.head_sha}>{card.head_sha_short}</code>
                  </span>
                </div>

                <div className="button-row">
                  <button
                    type="button"
                    className="btn btn-approve"
                    disabled={busyId === card.approval_id || expired}
                    onClick={() => void handleDecision(card.approval_id, true)}
                  >
                    Approve
                  </button>
                  <button
                    type="button"
                    className="btn btn-deny"
                    disabled={busyId === card.approval_id || expired}
                    onClick={() => void handleDecision(card.approval_id, false)}
                  >
                    Deny
                  </button>
                </div>
              </article>
            );
          })}
        </div>
      )}
    </section>
  );
}
