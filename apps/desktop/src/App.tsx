import { useCallback, useEffect, useState } from "react";
import { ApprovalQueuePanel } from "./components/ApprovalQueuePanel";
import { AuditLogPanel } from "./components/AuditLogPanel";
import { GitHubSetupPanel } from "./components/GitHubSetupPanel";
import { SessionsPanel } from "./components/SessionsPanel";
import { ipc } from "./ipc";
import type { GatewayInfo } from "./types";

function App() {
  const [info, setInfo] = useState<GatewayInfo | null>(null);
  const [auditRefresh, setAuditRefresh] = useState(0);

  const bumpAudit = useCallback(() => {
    setAuditRefresh((n) => n + 1);
  }, []);

  useEffect(() => {
    void ipc
      .getGatewayInfo()
      .then((res) => setInfo(res))
      .catch(() => {});
  }, []);

  return (
    <main className="app">
      <header className="header">
        <div>
          <h1>GrantGate</h1>
          <p className="subtitle">Give AI agents access, not unlimited authority.</p>
        </div>
        <div className="header-meta">
          {info ? (
            <>
              <span className="pill mono">{info.bind_url}</span>
              <span className="pill mono">{info.allowed_repo}</span>
            </>
          ) : (
            <span className="pill">Waiting for Tauri IPC</span>
          )}
        </div>
      </header>

      <div className="grid">
        <ApprovalQueuePanel onMutated={bumpAudit} />
        <SessionsPanel onMutated={bumpAudit} />
        <AuditLogPanel refreshSignal={auditRefresh} />
        <GitHubSetupPanel onMutated={bumpAudit} />
      </div>
    </main>
  );
}

export default App;
