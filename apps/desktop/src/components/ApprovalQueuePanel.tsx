import { GateTrace, Icon } from "../Icons";
import { useCallback, useEffect, useState } from "react";
import { formatIpcError, ipc } from "../ipc";
import type { ApprovalCard } from "../types";

interface Props {
  onCount: (n: number) => void;
  onMutated: () => void;
}

export function ApprovalQueuePanel({ onMutated, onCount }: Props) {
  const [feedback, setFeedback] = useState("");
  const [loading, setLoading] = useState(true);
  const [approvals, setApprovals] = useState<ApprovalCard[]>([]);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const load = useCallback(async () => {
    try {
      const items = await ipc.listPendingApprovals();
      setApprovals(items);
      onCount(items.length);
      setError(null);
    } catch (err) {
      setError(formatIpcError(err));
    } finally {
      setLoading(false);
    }
  }, [onCount]);

  useEffect(() => {
    void load();
    let disposed = false;
    let unlisten: (() => void) | undefined;
    void ipc
      .onApprovalUpdated(() => {
        void load();
        onMutated();
      })
      .then((fn) => {
        if (disposed) fn();
        else unlisten = fn;
      })
      .catch(() => {});

    const syncTimer = window.setInterval(() => {
      void load();
    }, 3000);
    const tickTimer = window.setInterval(() => {
      setNowMs(Date.now());
    }, 1000);

    return () => {
      disposed = true;
      unlisten?.();
      window.clearInterval(syncTimer);
      window.clearInterval(tickTimer);
    };
  }, [load, onMutated]);

  const handleDecision = async (approvalId: string, approve: boolean) => {
    const pr = approvals.find(
      (item) => item.approval_id === approvalId,
    )?.pr_number;
    setFeedback("");
    setBusyId(approvalId);
    setError(null);
    try {
      await ipc.decideApproval(approvalId, approve);
      setFeedback(
        approve
          ? `Approved PR #${pr}. Check the audit log for the merge result.`
          : `Denied PR #${pr}.`,
      );
      await load();
      onMutated();
    } catch (err) {
      await load();
      setFeedback(formatIpcError(err));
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
    <section className="queue">
      <header className="panel-header">
        <h1>Approvals</h1>
        <span className="queue-count">{approvals.length} pending</span>
      </header>
      {error && (
        <div className="error-box" role="alert">
          {error}
        </div>
      )}
      {feedback && (
        <div className="notice" role="status">
          {feedback}
        </div>
      )}
      {loading ? (
        <p className="empty-state">Checking for requests…</p>
      ) : approvals.length === 0 ? (
        !error && (
          <div className="clear">
            <div>
              <h2>No merges waiting</h2>
              <p>Requests from your agents will appear here.</p>
            </div>
            <GateTrace idle />
          </div>
        )
      ) : (
        <div className="stack">
          {approvals.map((card) => {
            const ttl = remainingSeconds(card);
            const expired = ttl === 0;
            const busy = busyId === card.approval_id;
            return (
              <article key={card.approval_id} className="approval-card">
                <div className="approval-top">
                  <span>
                    <Icon name="merge" /> Merge request{" "}
                    <code>#{card.pr_number}</code>
                  </span>
                  <span className={ttl <= 30 ? "ttl-low" : ""}>
                    <Icon name="clock" size={15} />
                    {expired
                      ? "Expired"
                      : `Expires in ${Math.floor(ttl / 60)}:${String(ttl % 60).padStart(2, "0")}`}
                  </span>
                </div>
                <h2>{card.pr_title || "Pull request"}</h2>
                <div className="who">
                  <strong>{card.agent_name}</strong> ({card.agent_type})
                  <Icon name="arrow" />
                  <code>{card.repo}</code> /{" "}
                  <strong>{card.target_branch}</strong>
                </div>
                <div className="details">
                  <span>
                    <Icon name="commit" />
                    <code title={card.head_sha}>{card.head_sha_short}</code>
                  </span>
                  <span>
                    {card.changed_files}{" "}
                    {card.changed_files === 1 ? "file" : "files"}
                  </span>
                  <code className="diff-add">+{card.additions}</code>
                  <code className="diff-del">−{card.deletions}</code>
                </div>
                <div className="decision">
                  <span>Applies once to this commit</span>
                  <button
                    className="btn btn-deny"
                    disabled={!!busyId || expired}
                    onClick={() => void handleDecision(card.approval_id, false)}
                  >
                    Deny
                  </button>
                  <button
                    className="btn btn-approve"
                    disabled={!!busyId || expired}
                    onClick={() => void handleDecision(card.approval_id, true)}
                  >
                    <Icon name="check" size={17} />
                    {busy ? "Saving…" : "Approve once"}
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
