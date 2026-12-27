import { useState, useEffect, useCallback } from "react";
import { ipc, formatIpcError } from "../ipc";
import { Icon } from "../Icons";

const clients = [
  ["codex", "Codex"],
  ["antigravity", "Antigravity"],
  ["claude-code", "Claude Code"],
] as const;

type Discovery = Awaited<ReturnType<typeof ipc.discover>>;
type Report = Awaited<ReturnType<typeof ipc.launch>>;
type Props = {
  repo: string;
  repos: string[];
  change: (list: string[], repo: string) => void;
  running: boolean;
  setRunning: (running: boolean) => void;
  onMutated: () => void;
  sessions: () => void;
};

export function LaunchPanel({
  repo,
  repos,
  change,
  running,
  setRunning,
  onMutated,
  sessions,
}: Props) {
  const [tools, setTools] = useState<Discovery>();
  const [agent, pick] = useState("codex");
  const [isolated, isolate] = useState(true);
  const [readonly, restrict] = useState(true);
  const [consent, consented] = useState(false);
  const [task, edit] = useState(
    "Check the repository name, visibility and default branch.",
  );
  const [draft, setDraft] = useState("");
  const [manage, showManage] = useState(false);
  const [removing, askRemove] = useState("");
  const [busy, wait] = useState(false);
  const [error, fail] = useState("");
  const [result, finish] = useState<Report>();
  const scan = useCallback(async () => {
    wait(true);
    fail("");
    consented(false);
    try {
      setTools(await ipc.discover());
    } catch (err) {
      setTools(undefined);
      fail(formatIpcError(err));
    } finally {
      wait(false);
    }
  }, []);
  useEffect(() => {
    void scan();
  }, [scan]);
  useEffect(() => {
    consented(false);
    askRemove("");
    restrict(true);
    finish(undefined);
    fail("");
  }, [repo, agent, isolated]);
  const update = async (add: boolean, r: string) => {
    wait(true);
    fail("");
    try {
      const list = await ipc.changeRepo(r, add);
      const active = add
        ? list.find((v) => !repos.includes(v))
        : repo === r
          ? list[0]
          : repo;
      change(list, active ?? list[0]);
      setDraft("");
      askRemove("");
      if (add) showManage(false);
    } catch (err) {
      fail(formatIpcError(err));
    } finally {
      wait(false);
    }
  };
  const installed = tools?.installed.includes(agent);
  const ok =
    !!repo &&
    !!tools?.allowed.includes(agent) &&
    !busy &&
    !running &&
    !!task.trim() &&
    (isolated
      ? agent === "codex" && !!tools.docker.Ok && tools.auth_file && consent
      : installed);
  async function run() {
    if (!ok) return;
    setRunning(true);
    finish(undefined);
    fail("");
    consented(false);
    try {
      finish(
        await ipc.launch(
          agent,
          repo,
          isolated,
          readonly,
          task,
          isolated ? tools?.image_id : null,
        ),
      );
    } catch (err) {
      fail(formatIpcError(err));
    } finally {
      setRunning(false);
      onMutated();
    }
  }
  return (
    <section className="launch-pane">
      <div className="panel-header">
        <h1>Launch agent</h1>
        <button
          className="btn"
          disabled={running || busy}
          aria-expanded={manage}
          onClick={() => showManage(!manage)}
        >
          <Icon name="repo" size={16} />
          Repositories · {repos.length}
        </button>
      </div>
      {manage && (
        <section className="repo-editor">
          <h2>Repository access</h2>
          <p className="muted">
            Use the same GitHub App installation. Grant access on GitHub first.
            Adding a name here only changes your local allowlist.
          </p>
          <form
            className="inline-form"
            onSubmit={(e) => {
              e.preventDefault();
              if (!busy && draft.trim()) void update(true, draft);
            }}
          >
            <input
              aria-label="New repository"
              placeholder={(repos[0]?.split("/")[0] ?? "owner") + "/repository"}
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
            />
            <button className="btn" disabled={running || busy || !draft.trim()}>
              Add repository
            </button>
          </form>
          {repos.map((r, i) => (
            <div className="repo-line" key={r}>
              <code>{r}</code>
              {i === 0 ? (
                <small>Policy default</small>
              ) : removing === r ? (
                <>
                  <span>Revoke all its sessions?</span>
                  <button
                    className="btn btn-deny"
                    disabled={busy || running}
                    onClick={() => void update(false, r)}
                  >
                    Remove and revoke
                  </button>
                  <button className="link" onClick={() => askRemove("")}>
                    Cancel
                  </button>
                </>
              ) : (
                <button
                  className="link"
                  disabled={busy || running}
                  onClick={() => askRemove(r)}
                >
                  Remove
                </button>
              )}
            </div>
          ))}
        </section>
      )}
      {error && (
        <div className="error-box" role="alert">
          {error}
        </div>
      )}
      <div className="run-wrap">
        <div className="run-head">
          <h2>Agent</h2>
          <button
            className="link"
            disabled={busy || running}
            onClick={() => void scan()}
          >
            {busy ? "Checking…" : "Rescan"}
          </button>
        </div>
        <div className="client-picks" role="group" aria-label="Agent">
          {clients.map(([id, name]) => {
            const found = tools?.installed.includes(id);
            const permitted = tools?.allowed.includes(id);
            const available =
              permitted && (found || (id === "codex" && tools?.docker.Ok));
            return (
              <button
                key={id}
                disabled={!available || running || busy}
                aria-pressed={agent === id}
                onClick={() => {
                  pick(id);
                  isolate(id === "codex");
                }}
              >
                <strong>{name}</strong>
                <small>
                  {!tools
                    ? "Checking…"
                    : !permitted
                      ? "Restricted by policy"
                      : found
                        ? "CLI detected"
                        : available
                          ? "Docker only"
                          : "CLI not found"}
                </small>
              </button>
            );
          })}
        </div>
        <div className="run-head">
          <div className="mode-choice" role="group" aria-label="Execution mode">
            <button
              disabled={running || agent !== "codex"}
              aria-pressed={isolated}
              onClick={() => isolate(true)}
            >
              <Icon name="lock" size={15} />
              Isolated
            </button>
            <button
              disabled={running || !installed}
              aria-pressed={!isolated}
              onClick={() => isolate(false)}
            >
              Local
            </button>
          </div>
          {isolated ? (
            <select
              aria-label="Gateway permissions"
              disabled={running}
              value={readonly ? "read" : "policy"}
              onChange={(e) => {
                restrict(e.target.value === "read");
                consented(false);
              }}
            >
              <option value="read">Read only</option>
              <option value="policy">Branch &amp; PR · policy rules</option>
            </select>
          ) : (
            <small>Read only via MCP</small>
          )}
        </div>
        {isolated ? (
          <div className="mode-info">
            {tools?.docker.Ok ? (
              <>
                <span>{tools.docker.Ok}</span> · Temporary checkout, no host
                folders.{" "}
                {readonly
                  ? "Git and MCP writes are blocked."
                  : "Changes must be pushed to an allowed branch before exit."}
              </>
            ) : (
              (tools?.docker.Err ?? "Checking Docker…")
            )}
            {tools?.docker.Ok && !tools.auth_file && (
              <p>Sign in with Codex using file credentials first.</p>
            )}
          </div>
        ) : (
          <p className="mode-info">
            Runs on this computer with your local account. Only GrantGate
            requests are restricted. Other tools and credentials may be
            available.
          </p>
        )}
        <label className="task-input">
          Task
          <textarea
            disabled={running}
            rows={3}
            maxLength={4000}
            value={task}
            onChange={(e) => {
              edit(e.target.value);
              consented(false);
            }}
          />
        </label>
        {isolated && tools?.docker.Ok && tools.auth_file && (
          <label className="confirm-run">
            <input
              type="checkbox"
              checked={consent}
              disabled={running}
              onChange={(e) => consented(e.target.checked)}
            />
            Allow this run to read a temporary copy of my Codex sign-in inside
            the container.
          </label>
        )}
        <div className="run-head">
          <small>One session · {repo} · 14 min limit</small>
          {running ? (
            <button className="btn" onClick={sessions}>
              View or revoke session
            </button>
          ) : (
            <button
              className="btn btn-primary"
              disabled={!ok}
              onClick={() => void run()}
            >
              <Icon name="launch" size={16} />
              {isolated ? "Launch isolated" : "Connect & run"}
            </button>
          )}
        </div>
      </div>
      <div role="status">
        {running && (
          <p className="run-status">
            Running · Follow progress in Audit log and review merge requests in
            Approvals.
          </p>
        )}
        {result && (
          <article className="run-status">
            <strong
              style={{
                color:
                  result.outcome === "Merge verified" ||
                  result.outcome === "Repository read verified"
                    ? "var(--ok)"
                    : "var(--signal)",
              }}
            >
              {result.outcome} · Session closed
            </strong>
            <p className="muted">
              {result.repo} · {result.verified_reads} verified MCP reads ·{" "}
              {result.git_requests} Git requests
            </p>
            <pre>{result.result}</pre>
          </article>
        )}
      </div>
    </section>
  );
}
