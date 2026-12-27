import { useCallback, useEffect, useState } from "react";
import { LaunchPanel } from "./components/LaunchPanel";
import { ApprovalQueuePanel } from "./components/ApprovalQueuePanel";
import { AuditLogPanel } from "./components/AuditLogPanel";
import { GitHubSetupPanel } from "./components/GitHubSetupPanel";
import { SessionsPanel } from "./components/SessionsPanel";
import { Icon } from "./Icons";
import { ipc, formatIpcError } from "./ipc";
import type { GatewayInfo } from "./types";

const routes = [
  ["launch", "Launch agent"],
  ["approvals", "Approvals"],
  ["sessions", "Agent sessions"],
  ["audit", "Audit log"],
  ["setup", "GitHub setup"],
] as const;
type Page = (typeof routes)[number][0];

export default function App() {
  const [page, go] = useState<Page>("launch");
  const [repos, setRepos] = useState<string[]>([]);
  const [repo, setRepo] = useState("");
  const [running, setRunning] = useState(false);
  const [info, setInfo] = useState<GatewayInfo | null>(null);
  const [error, setError] = useState("");
  const [pending, setPending] = useState(0);
  const [refresh, setRefresh] = useState(0);
  const bump = useCallback(() => setRefresh((n) => n + 1), []);
  const connect = useCallback(() => {
    setError("");
    void Promise.all([ipc.getGatewayInfo(), ipc.repositories()])
      .then(([data, list]) => {
        setInfo(data);
        setRepos(list);
        setRepo((r) => (list.includes(r) ? r : list[0] || ""));
      })
      .catch((e) => setError(formatIpcError(e)));
  }, []);
  useEffect(connect, [connect]);
  useEffect(() => {
    document.querySelector("main")?.scrollTo(0, 0);
  }, [page]);
  return (
    <div className="shell">
      <a className="skip" href="#workspace">
        Skip to workspace
      </a>
      <aside>
        <div className="brand">
          <img src="/grantgate.svg" alt="" width="36" height="36" />
          GrantGate
        </div>
        <nav aria-label="Workspace">
          {routes.map(([id, title]) => (
            <button
              key={id}
              aria-current={page === id ? "page" : undefined}
              onClick={() => go(id)}
            >
              <Icon name={id} />
              {title}
              {id === "approvals" && pending > 0 && (
                <b aria-live="polite">{pending}</b>
              )}
            </button>
          ))}
        </nav>
        <div className="local">
          <Icon name="lock" size={16} />
          <div>
            Local gateway
            <small>
              {info?.bind_url.replace(/^https?:\/\//, "") ?? "Unavailable"}
            </small>
          </div>
        </div>
      </aside>
      <main id="workspace" tabIndex={-1}>
        <div className="scope">
          <Icon name="repo" size={17} />
          {page === "launch" || page === "sessions" ? (
            <select
              disabled={running || !repo}
              aria-label="Target repository"
              value={repo}
              onChange={(e) => setRepo(e.target.value)}
            >
              {repos.map((r) => (
                <option key={r}>{r}</option>
              ))}
            </select>
          ) : page === "setup" ? (
            (info?.allowed_repo ?? "Repository unavailable")
          ) : (
            "All repositories"
          )}
          <span>GrantGate / Desktop</span>
        </div>
        <div className="work">
          {info?.allowed_repo === "octo-org/grantgate-sandbox" && (
            <div className="notice" role="status">
              <strong>Choose your first repository.</strong>{" "}
              Set <code>github.allowed_repo</code> in <code>policy.toml</code> to your private test repository, then restart GrantGate.
              The Windows installer uses <code>%APPDATA%\io.grantgate.desktop\policy.toml</code> unless you set <code>GRANTGATE_CONFIG</code>.
            </div>
          )}
          {error && (
            <div className="error-box" role="alert">
              {error}{" "}
              <button className="btn" onClick={connect}>
                Retry
              </button>
            </div>
          )}
          <div hidden={page !== "launch"}>
            <LaunchPanel
              repo={repo}
              repos={repos}
              running={running}
              setRunning={setRunning}
              change={(list, r) => {
                setRepos(list);
                setRepo(r);
                bump();
              }}
              onMutated={bump}
              sessions={() => go("sessions")}
            />
          </div>
          <div hidden={page !== "approvals"}>
            <ApprovalQueuePanel onMutated={bump} onCount={setPending} />
          </div>
          <div hidden={page !== "sessions"}>
            <SessionsPanel
              key={repo}
              onMutated={bump}
              visible={page === "sessions"}
              refresh={refresh}
              repo={repo}
            />
          </div>
          <div hidden={page !== "audit" && page !== "approvals"}>
            <AuditLogPanel
              refreshSignal={refresh}
              compact={page === "approvals"}
              onView={() => go("audit")}
            />
          </div>
          <div hidden={page !== "setup"}>
            <GitHubSetupPanel onMutated={bump} />
          </div>
        </div>
      </main>
    </div>
  );
}
