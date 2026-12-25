export interface GatewayInfo {
  bind_url: string;
  allowed_repo: string;
}

export interface ApprovalCard {
  approval_id: string;
  agent_session_id: string;
  agent_name: string;
  agent_type: string;
  repo: string;
  pr_number: number;
  pr_title: string;
  target_branch: string;
  changed_files: number;
  additions: number;
  deletions: number;
  head_sha: string;
  head_sha_short: string;
  status: "pending" | "approved" | "denied" | "expired" | "consumed";
  created_at: string;
  expires_at: string;
  remaining_seconds: number;
}

export interface SessionSummary {
  session_id: string;
  agent_type: string;
  display_name: string;
  allowed_repo: string;
  status: "active" | "revoked";
  created_at: string;
  revoked_at: string | null;
  last_used_at: string | null;
}

export interface CreatedSession {
  session: SessionSummary;
  one_time_token: string;
}

export interface AuditEventItem {
  seq: number;
  event_id: string;
  timestamp: string;
  agent_session_id: string | null;
  agent_type: string | null;
  channel: string;
  action: string;
  target_repo: string | null;
  decision: string;
  reason: string;
  verification_status: string;
  request_summary_json: string;
  verification_json: string | null;
  entry_hash_short: string;
}

export interface ChainVerification {
  valid: boolean;
  checked_events: number;
  first_broken_seq: number | null;
  error_detail: string | null;
}

export interface GitHubSetupStatus {
  configured: boolean;
  allowed_repo: string;
  app_id: number | null;
  app_slug: string | null;
  installation_id: number | null;
  key_storage_ref: string | null;
  updated_at: string | null;
  install_url: string | null;
  manifest_flow_active: boolean;
}

export interface ManifestFlowStart {
  start_url: string;
  callback_url: string;
  allowed_repo: string;
  expires_in_seconds: number;
}

export interface SetupUpdatedEvent {
  status: string;
  setup: GitHubSetupStatus | null;
  error: string | null;
}
