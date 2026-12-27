import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  ApprovalCard,
  AuditEventItem,
  ChainVerification,
  CreatedSession,
  GatewayInfo,
  GitHubSetupStatus,
  ManifestFlowStart,
  SessionSummary,
  SetupUpdatedEvent,
} from "./types";

export function formatIpcError(err: unknown): string {
  if (typeof err === "string") return err;
  if (err instanceof Error) return err.message;
  return String(err);
}

export const ipc = {
  getGatewayInfo: () => invoke<GatewayInfo>("get_gateway_info"),
  listPendingApprovals: () => invoke<ApprovalCard[]>("list_pending_approvals"),
  decideApproval: (approvalId: string, approve: boolean) =>
    invoke<ApprovalCard>("decide_approval", { approvalId, approve }),
  listSessions: () => invoke<SessionSummary[]>("list_sessions"),
  repositories: () => invoke<string[]>("repositories"),
  changeRepo: (repo: string, add: boolean) =>
    invoke<string[]>("change_repository", { repo, add }),
  discover: () =>
    invoke<{
      installed: string[];
      allowed: string[];
      docker: { Ok?: string; Err?: string };
      auth_file: boolean;
      image_id: string | null;
    }>("discover_agents"),
  launch: (
    agent: string,
    repo: string,
    isolated: boolean,
    readOnly: boolean,
    task: string,
    imageId?: string | null,
  ) =>
    invoke<{
      session_id: string;
      repo: string;
      verified_reads: number;
      git_requests: number;
      outcome: string;
      result: string;
    }>("launch_agent", { agent, repo, isolated, readOnly, task, imageId }),
  createSession: (agentType: string, displayName: string, repo: string) =>
    invoke<CreatedSession>("create_session", { agentType, displayName, repo }),
  revokeSession: (sessionId: string) =>
    invoke<boolean>("revoke_session", { sessionId }),
  listAuditEvents: (limit = 100) =>
    invoke<AuditEventItem[]>("list_audit_events", { limit }),
  verifyAuditChain: () => invoke<ChainVerification>("verify_audit_chain"),
  getGitHubSetupStatus: () =>
    invoke<GitHubSetupStatus>("get_github_setup_status"),
  startGitHubAppManifest: (appName?: string) =>
    invoke<ManifestFlowStart>("start_github_app_manifest", {
      appName: appName?.trim() ? appName.trim() : null,
    }),
  setGitHubInstallationId: (installationId: number) =>
    invoke<GitHubSetupStatus>("set_github_installation_id", {
      installationId,
    }),
  onApprovalUpdated: (handler: () => void): Promise<UnlistenFn> =>
    listen("grantgate://approval-updated", () => handler()),
  onSetupUpdated: (
    handler: (ev: SetupUpdatedEvent) => void,
  ): Promise<UnlistenFn> =>
    listen<SetupUpdatedEvent>("grantgate://setup-updated", (event) =>
      handler(event.payload),
    ),
};
