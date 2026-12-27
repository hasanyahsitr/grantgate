//! MCP proxy (`POST /mcp` Streamable HTTP JSON-RPC 2.0) with narrow 4-tool allowlist.

use std::convert::Infallible;
use std::time::Duration;

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use crate::approval::{
    ApprovalNotification, ApprovalStatus, ConsumeApprovalParams, CreateApprovalRequest,
};
use crate::audit::{AuditChannel, AuditDecision, AuditRecordInput, VerificationStatus};
use crate::config::normalize_repo;
use crate::policy::PolicyDecision;
use crate::server::GatewayState;
use crate::session::{extract_agent_token, AgentSession, AuthOutcome};

pub const JSONRPC_AUTH_ERROR: i64 = -32001;
pub const JSONRPC_FORBIDDEN: i64 = -32003;
pub const JSONRPC_INVALID_PARAMS: i64 = -32602;
pub const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
pub const JSONRPC_INTERNAL_ERROR: i64 = -32603;

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

fn jsonrpc_ok(id: Value, result: Value) -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": result,
        })),
    )
        .into_response()
}

fn jsonrpc_err(
    http_status: StatusCode,
    id: Value,
    code: i64,
    message: &str,
    reason: &str,
    decision: &str,
) -> Response {
    (
        http_status,
        Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": code,
                "message": message,
                "data": {
                    "http_status": http_status.as_u16(),
                    "decision": decision,
                    "reason": reason,
                }
            }
        })),
    )
        .into_response()
}

fn mcp_tool_result(payload: Value) -> Value {
    let text = serde_json::to_string(&payload).unwrap_or_default();
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": payload,
        "isError": false,
    })
}

fn tool_definitions() -> Value {
    json!({
        "tools": [
            {
                "name": "read_repo",
                "description": "Read metadata or a file from the single allowed GitHub repository.",
                "inputSchema": {
                    "type": "object",
                    "required": ["repo"],
                    "properties": {
                        "repo": { "type": "string" },
                        "path": { "type": "string" },
                        "ref": { "type": "string" }
                    }
                }
            },
            {
                "name": "create_branch",
                "description": "Create a feature branch matching allowed prefixes in the allowed repository.",
                "inputSchema": {
                    "type": "object",
                    "required": ["repo", "branch"],
                    "properties": {
                        "repo": { "type": "string" },
                        "branch": { "type": "string" },
                        "base_branch": { "type": "string" },
                        "base_sha": { "type": "string" }
                    }
                }
            },
            {
                "name": "open_pr",
                "description": "Open a pull request from a feature branch into an allowed base branch.",
                "inputSchema": {
                    "type": "object",
                    "required": ["repo", "title", "head", "base"],
                    "properties": {
                        "repo": { "type": "string" },
                        "title": { "type": "string" },
                        "body": { "type": "string" },
                        "head": { "type": "string" },
                        "base": { "type": "string" }
                    }
                }
            },
            {
                "name": "merge_pr",
                "description": "Merge a pull request after explicit single-use human approval bound to repo, PR, and head_sha.",
                "inputSchema": {
                    "type": "object",
                    "required": ["repo", "pr_number"],
                    "properties": {
                        "repo": { "type": "string" },
                        "pr_number": { "type": "integer" },
                        "head_sha": { "type": "string" },
                        "merge_method": { "type": "string", "enum": ["merge", "squash", "rebase"] },
                        "approval_id": { "type": "string" },
                        "wait_for_approval": { "type": "boolean" }
                    }
                }
            }
        ]
    })
}

fn is_safe_repo_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains("..")
        && !path.contains('\\')
        && !path.contains('\0')
}

async fn github_get_json(state: &GatewayState, path: &str) -> Result<(StatusCode, Value), String> {
    let iat = state
        .github_app
        .get_installation_token()
        .await
        .map_err(|e| format!("failed to obtain upstream token: {e}"))?;
    let url = format!("{}{}", state.github_app.api_base_url(), path);
    let resp = state
        .http_client
        .get(url)
        .bearer_auth(iat.expose())
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "grantgate/0.1")
        .send()
        .await
        .map_err(|e| format!("upstream request failed: {e}"))?;
    let status = resp.status();
    let val = resp.json::<Value>().await.unwrap_or_else(|_| json!({}));
    Ok((status, val))
}

async fn github_post_json(
    state: &GatewayState,
    path: &str,
    body: &Value,
) -> Result<(StatusCode, Value), String> {
    let iat = state
        .github_app
        .get_installation_token()
        .await
        .map_err(|e| format!("failed to obtain upstream token: {e}"))?;
    let url = format!("{}{}", state.github_app.api_base_url(), path);
    let resp = state
        .http_client
        .post(url)
        .bearer_auth(iat.expose())
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "grantgate/0.1")
        .json(body)
        .send()
        .await
        .map_err(|e| format!("upstream request failed: {e}"))?;
    let status = resp.status();
    let val = resp.json::<Value>().await.unwrap_or_else(|_| json!({}));
    Ok((status, val))
}

async fn github_put_json(
    state: &GatewayState,
    path: &str,
    body: &Value,
) -> Result<(StatusCode, Value), String> {
    let iat = state
        .github_app
        .get_installation_token()
        .await
        .map_err(|e| format!("failed to obtain upstream token: {e}"))?;
    let url = format!("{}{}", state.github_app.api_base_url(), path);
    let resp = state
        .http_client
        .put(url)
        .bearer_auth(iat.expose())
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "grantgate/0.1")
        .json(body)
        .send()
        .await
        .map_err(|e| format!("upstream request failed: {e}"))?;
    let status = resp.status();
    let val = resp.json::<Value>().await.unwrap_or_else(|_| json!({}));
    Ok((status, val))
}

struct LivePrMetadata {
    head_sha: String,
    target_branch: String,
    title: String,
    changed_files: i64,
    additions: i64,
    deletions: i64,
}

async fn fetch_live_pr(
    state: &GatewayState,
    repo: &str,
    pr_number: i64,
) -> Result<LivePrMetadata, (StatusCode, String)> {
    let path = format!("/repos/{repo}/pulls/{pr_number}");
    let (status, body) = github_get_json(state, &path)
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e))?;
    if !status.is_success() {
        return Err((status, format!("failed to fetch PR #{pr_number} metadata")));
    }
    let head_sha = body
        .pointer("/head/sha")
        .and_then(Value::as_str)
        .ok_or_else(|| (StatusCode::BAD_GATEWAY, "PR missing head.sha".to_string()))?
        .to_string();
    let target_branch = body
        .pointer("/base/ref")
        .and_then(Value::as_str)
        .ok_or_else(|| (StatusCode::BAD_GATEWAY, "PR missing base.ref".to_string()))?
        .to_string();
    Ok(LivePrMetadata {
        head_sha,
        target_branch,
        title: body
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        changed_files: body
            .get("changed_files")
            .and_then(Value::as_i64)
            .unwrap_or(0),
        additions: body.get("additions").and_then(Value::as_i64).unwrap_or(0),
        deletions: body.get("deletions").and_then(Value::as_i64).unwrap_or(0),
    })
}

async fn handle_read_repo(
    state: &GatewayState,
    session: &AgentSession,
    id: Value,
    args: &Value,
) -> Response {
    let Some(raw_repo) = args.get("repo").and_then(Value::as_str) else {
        return jsonrpc_err(
            StatusCode::BAD_REQUEST,
            id,
            JSONRPC_INVALID_PARAMS,
            "missing required parameter 'repo'",
            "invalid_params",
            "deny",
        );
    };
    let repo = normalize_repo(raw_repo).unwrap_or_else(|_| raw_repo.to_string());
    if let PolicyDecision::Deny { reason, detail } = state.policy.evaluate_repo_read(&repo) {
        let _ = state.audit.append(AuditRecordInput {
            agent_session_id: Some(session.session_id.clone()),
            agent_type: Some(session.agent_type.clone()),
            channel: AuditChannel::Mcp,
            action: "read_repo".into(),
            target_repo: Some(repo),
            decision: AuditDecision::Deny,
            reason: reason.into(),
            request_summary: json!({ "tool": "read_repo", "detail": detail }),
            verification_status: VerificationStatus::NotApplicable,
            verification: None,
        });
        return jsonrpc_err(
            StatusCode::FORBIDDEN,
            id,
            JSONRPC_FORBIDDEN,
            &detail,
            reason,
            "deny",
        );
    }

    let api_path = if let Some(file_path) = args.get("path").and_then(Value::as_str) {
        if !is_safe_repo_path(file_path) {
            return jsonrpc_err(
                StatusCode::FORBIDDEN,
                id,
                JSONRPC_FORBIDDEN,
                "invalid repository file path",
                "invalid_path",
                "deny",
            );
        }
        if let Some(git_ref) = args.get("ref").and_then(Value::as_str) {
            format!("/repos/{repo}/contents/{file_path}?ref={git_ref}")
        } else {
            format!("/repos/{repo}/contents/{file_path}")
        }
    } else {
        format!("/repos/{repo}")
    };

    let (status, upstream) = match github_get_json(state, &api_path).await {
        Ok(res) => res,
        Err(e) => {
            return jsonrpc_err(
                StatusCode::BAD_GATEWAY,
                id,
                JSONRPC_INTERNAL_ERROR,
                &e,
                "upstream_error",
                "error",
            );
        }
    };

    let is_contents = args.get("path").is_some();
    let repo_verified = if is_contents {
        status == StatusCode::OK
    } else {
        status == StatusCode::OK
            && upstream
                .get("full_name")
                .and_then(Value::as_str)
                .map(|n| n.eq_ignore_ascii_case(&repo))
                .unwrap_or(false)
    };

    let _ = state.audit.append(AuditRecordInput {
        agent_session_id: Some(session.session_id.clone()),
        agent_type: Some(session.agent_type.clone()),
        channel: AuditChannel::Mcp,
        action: "read_repo".into(),
        target_repo: Some(repo),
        decision: AuditDecision::Allow,
        reason: "allowed_repo_read".into(),
        request_summary: json!({
            "tool": "read_repo",
            "path": args.get("path").and_then(Value::as_str),
        }),
        verification_status: if repo_verified {
            VerificationStatus::Verified
        } else {
            VerificationStatus::Mismatch
        },
        verification: Some(json!({
            "http_status": status.as_u16(),
            "full_name": upstream.get("full_name"),
        })),
    });

    if !status.is_success() {
        return jsonrpc_err(
            status,
            id,
            JSONRPC_INTERNAL_ERROR,
            "upstream read_repo failed",
            "upstream_error",
            "error",
        );
    }
    jsonrpc_ok(id, mcp_tool_result(upstream))
}

async fn handle_create_branch(
    state: &GatewayState,
    session: &AgentSession,
    id: Value,
    args: &Value,
) -> Response {
    let Some(raw_repo) = args.get("repo").and_then(Value::as_str) else {
        return jsonrpc_err(
            StatusCode::BAD_REQUEST,
            id,
            JSONRPC_INVALID_PARAMS,
            "missing required parameter 'repo'",
            "invalid_params",
            "deny",
        );
    };
    let Some(branch) = args.get("branch").and_then(Value::as_str) else {
        return jsonrpc_err(
            StatusCode::BAD_REQUEST,
            id,
            JSONRPC_INVALID_PARAMS,
            "missing required parameter 'branch'",
            "invalid_params",
            "deny",
        );
    };
    let repo = normalize_repo(raw_repo).unwrap_or_else(|_| raw_repo.to_string());
    if let PolicyDecision::Deny { reason, detail } =
        state.policy.evaluate_branch_create(&repo, branch)
    {
        let _ = state.audit.append(AuditRecordInput {
            agent_session_id: Some(session.session_id.clone()),
            agent_type: Some(session.agent_type.clone()),
            channel: AuditChannel::Mcp,
            action: "create_branch".into(),
            target_repo: Some(repo),
            decision: AuditDecision::Deny,
            reason: reason.into(),
            request_summary: json!({ "tool": "create_branch", "branch": branch, "detail": detail }),
            verification_status: VerificationStatus::NotApplicable,
            verification: None,
        });
        return jsonrpc_err(
            StatusCode::FORBIDDEN,
            id,
            JSONRPC_FORBIDDEN,
            &detail,
            reason,
            "deny",
        );
    }

    let branch_name = branch.strip_prefix("refs/heads/").unwrap_or(branch);
    let full_ref = format!("refs/heads/{branch_name}");
    let base_sha = if let Some(sha) = args.get("base_sha").and_then(Value::as_str) {
        sha.to_string()
    } else {
        let base_branch = args
            .get("base_branch")
            .and_then(Value::as_str)
            .unwrap_or("main");
        match github_get_json(state, &format!("/repos/{repo}/git/ref/heads/{base_branch}")).await {
            Ok((st, val)) if st.is_success() => val
                .pointer("/object/sha")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            _ => {
                return jsonrpc_err(
                    StatusCode::BAD_GATEWAY,
                    id,
                    JSONRPC_INTERNAL_ERROR,
                    "failed to resolve base branch SHA",
                    "upstream_error",
                    "error",
                );
            }
        }
    };

    let (status, upstream) = match github_post_json(
        state,
        &format!("/repos/{repo}/git/refs"),
        &json!({ "ref": full_ref, "sha": base_sha }),
    )
    .await
    {
        Ok(res) => res,
        Err(e) => {
            return jsonrpc_err(
                StatusCode::BAD_GATEWAY,
                id,
                JSONRPC_INTERNAL_ERROR,
                &e,
                "upstream_error",
                "error",
            );
        }
    };

    let verified = status == StatusCode::CREATED
        && upstream.get("ref").and_then(Value::as_str) == Some(full_ref.as_str())
        && upstream.pointer("/object/sha").and_then(Value::as_str) == Some(base_sha.as_str());

    let _ = state.audit.append(AuditRecordInput {
        agent_session_id: Some(session.session_id.clone()),
        agent_type: Some(session.agent_type.clone()),
        channel: AuditChannel::Mcp,
        action: "create_branch".into(),
        target_repo: Some(repo),
        decision: AuditDecision::Allow,
        reason: "feature_branch_allowed".into(),
        request_summary: json!({ "tool": "create_branch", "ref": full_ref, "base_sha": base_sha }),
        verification_status: if verified {
            VerificationStatus::Verified
        } else {
            VerificationStatus::Mismatch
        },
        verification: Some(json!({
            "http_status": status.as_u16(),
            "ref": upstream.get("ref"),
            "object_sha": upstream.pointer("/object/sha"),
        })),
    });

    if !status.is_success() {
        return jsonrpc_err(
            status,
            id,
            JSONRPC_INTERNAL_ERROR,
            "upstream create_branch failed",
            "upstream_error",
            "error",
        );
    }
    jsonrpc_ok(id, mcp_tool_result(upstream))
}

async fn handle_open_pr(
    state: &GatewayState,
    session: &AgentSession,
    id: Value,
    args: &Value,
) -> Response {
    let (Some(raw_repo), Some(title), Some(head), Some(base)) = (
        args.get("repo").and_then(Value::as_str),
        args.get("title").and_then(Value::as_str),
        args.get("head").and_then(Value::as_str),
        args.get("base").and_then(Value::as_str),
    ) else {
        return jsonrpc_err(
            StatusCode::BAD_REQUEST,
            id,
            JSONRPC_INVALID_PARAMS,
            "open_pr requires repo, title, head, and base",
            "invalid_params",
            "deny",
        );
    };
    let repo = normalize_repo(raw_repo).unwrap_or_else(|_| raw_repo.to_string());
    if let PolicyDecision::Deny { reason, detail } =
        state.policy.evaluate_open_pr(&repo, head, base)
    {
        let _ = state.audit.append(AuditRecordInput {
            agent_session_id: Some(session.session_id.clone()),
            agent_type: Some(session.agent_type.clone()),
            channel: AuditChannel::Mcp,
            action: "open_pr".into(),
            target_repo: Some(repo),
            decision: AuditDecision::Deny,
            reason: reason.into(),
            request_summary: json!({ "tool": "open_pr", "head": head, "base": base, "detail": detail }),
            verification_status: VerificationStatus::NotApplicable,
            verification: None,
        });
        return jsonrpc_err(
            StatusCode::FORBIDDEN,
            id,
            JSONRPC_FORBIDDEN,
            &detail,
            reason,
            "deny",
        );
    }

    let body_text = args.get("body").and_then(Value::as_str).unwrap_or("");
    let (status, upstream) = match github_post_json(
        state,
        &format!("/repos/{repo}/pulls"),
        &json!({
            "title": title,
            "body": body_text,
            "head": head,
            "base": base,
        }),
    )
    .await
    {
        Ok(res) => res,
        Err(e) => {
            return jsonrpc_err(
                StatusCode::BAD_GATEWAY,
                id,
                JSONRPC_INTERNAL_ERROR,
                &e,
                "upstream_error",
                "error",
            );
        }
    };

    let pr_number = upstream.get("number").and_then(Value::as_i64);
    let pr_url = upstream.get("html_url").and_then(Value::as_str);
    let head_ok = upstream.pointer("/head/ref").and_then(Value::as_str) == Some(head);
    let base_ok = upstream.pointer("/base/ref").and_then(Value::as_str) == Some(base);
    let verified = status == StatusCode::CREATED
        && pr_number.is_some_and(|n| n > 0)
        && pr_url.is_some_and(|u| !u.is_empty())
        && head_ok
        && base_ok;

    let _ = state.audit.append(AuditRecordInput {
        agent_session_id: Some(session.session_id.clone()),
        agent_type: Some(session.agent_type.clone()),
        channel: AuditChannel::Mcp,
        action: "open_pr".into(),
        target_repo: Some(repo),
        decision: AuditDecision::Allow,
        reason: "open_pr_allowed".into(),
        request_summary: json!({
            "tool": "open_pr",
            "title": title,
            "head": head,
            "base": base,
        }),
        verification_status: if verified {
            VerificationStatus::Verified
        } else {
            VerificationStatus::Mismatch
        },
        verification: Some(json!({
            "http_status": status.as_u16(),
            "pr_number": pr_number,
            "pr_url": pr_url,
            "head_ref": upstream.pointer("/head/ref"),
            "base_ref": upstream.pointer("/base/ref"),
        })),
    });

    if !status.is_success() {
        return jsonrpc_err(
            status,
            id,
            JSONRPC_INTERNAL_ERROR,
            "upstream open_pr failed",
            "upstream_error",
            "error",
        );
    }
    jsonrpc_ok(id, mcp_tool_result(upstream))
}

async fn consume_and_execute_merge(
    state: &GatewayState,
    session: &AgentSession,
    approval_id: &str,
    repo: &str,
    pr_number: i64,
    requested_head_sha: Option<String>,
    merge_method: &str,
) -> Result<Value, (StatusCode, i64, &'static str, String)> {
    // Re-check session status right before execution.
    if !state
        .sessions
        .is_session_active(&session.session_id)
        .unwrap_or(false)
    {
        let _ = state.audit.append(AuditRecordInput {
            agent_session_id: Some(session.session_id.clone()),
            agent_type: Some(session.agent_type.clone()),
            channel: AuditChannel::Mcp,
            action: "merge_pr".into(),
            target_repo: Some(repo.to_string()),
            decision: AuditDecision::Revoked,
            reason: "session_revoked".into(),
            request_summary: json!({ "approval_id": approval_id, "pr_number": pr_number }),
            verification_status: VerificationStatus::NotApplicable,
            verification: None,
        });
        return Err((
            StatusCode::FORBIDDEN,
            JSONRPC_FORBIDDEN,
            "session_revoked",
            "agent session revoked".into(),
        ));
    }

    // Never contact upstream for a disallowed repository; let approval binding check reject it.
    let live_head_sha = if repo != state.policy.allowed_repo() {
        String::new()
    } else {
        match fetch_live_pr(state, repo, pr_number).await {
            Ok(meta) => meta.head_sha,
            Err((st, msg)) => return Err((st, JSONRPC_INTERNAL_ERROR, "upstream_error", msg)),
        }
    };

    let consumed = match state
        .approvals
        .verify_and_consume_approval(ConsumeApprovalParams {
            approval_id: approval_id.to_string(),
            agent_session_id: session.session_id.clone(),
            tool_name: "merge_pr".to_string(),
            repo: repo.to_string(),
            pr_number,
            requested_head_sha,
            live_head_sha,
        }) {
        Ok(rec) => rec,
        Err(err) => {
            let reason = err.reason_code();
            let detail = err.to_string();
            let _ = state.audit.append(AuditRecordInput {
                agent_session_id: Some(session.session_id.clone()),
                agent_type: Some(session.agent_type.clone()),
                channel: AuditChannel::Mcp,
                action: "merge_pr".into(),
                target_repo: Some(repo.to_string()),
                decision: AuditDecision::Deny,
                reason: reason.into(),
                request_summary: json!({
                    "approval_id": approval_id,
                    "pr_number": pr_number,
                    "detail": detail,
                }),
                verification_status: VerificationStatus::NotApplicable,
                verification: None,
            });
            return Err((StatusCode::FORBIDDEN, JSONRPC_FORBIDDEN, reason, detail));
        }
    };

    // Execute upstream merge pinned to the exact approved head_sha.
    let (status, upstream) = github_put_json(
        state,
        &format!("/repos/{repo}/pulls/{pr_number}/merge"),
        &json!({
            "sha": consumed.head_sha,
            "merge_method": merge_method,
        }),
    )
    .await
    .map_err(|e| {
        (
            StatusCode::BAD_GATEWAY,
            JSONRPC_INTERNAL_ERROR,
            "upstream_error",
            e,
        )
    })?;

    let merged = upstream
        .get("merged")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let merge_commit_sha = upstream.get("sha").and_then(Value::as_str).unwrap_or("");
    let verified = status == StatusCode::OK && merged && !merge_commit_sha.is_empty();

    let _ = state.audit.append(AuditRecordInput {
        agent_session_id: Some(session.session_id.clone()),
        agent_type: Some(session.agent_type.clone()),
        channel: AuditChannel::Mcp,
        action: "merge_pr".into(),
        target_repo: Some(repo.to_string()),
        decision: AuditDecision::Allow,
        reason: if verified {
            "merge_verified"
        } else {
            "merge_verification_mismatch"
        }
        .into(),
        request_summary: json!({
            "approval_id": consumed.approval_id,
            "pr_number": pr_number,
            "head_sha": consumed.head_sha,
            "merge_method": merge_method,
        }),
        verification_status: if verified {
            VerificationStatus::Verified
        } else {
            VerificationStatus::Mismatch
        },
        verification: Some(json!({
            "http_status": status.as_u16(),
            "merged": merged,
            "merge_commit_sha": merge_commit_sha,
        })),
    });

    if !status.is_success() {
        return Err((
            status,
            JSONRPC_INTERNAL_ERROR,
            "upstream_merge_failed",
            "upstream PR merge failed".into(),
        ));
    }

    Ok(json!({
        "status": "merged",
        "approval_id": consumed.approval_id,
        "repo": repo,
        "pr_number": pr_number,
        "head_sha": consumed.head_sha,
        "merged": merged,
        "merge_commit_sha": merge_commit_sha,
        "verification_status": if verified { "verified" } else { "mismatch" },
    }))
}

async fn handle_merge_pr(
    state: &GatewayState,
    session: &AgentSession,
    id: Value,
    args: &Value,
    progress_token: Option<Value>,
    wants_sse: bool,
) -> Response {
    let (Some(raw_repo), Some(pr_number)) = (
        args.get("repo").and_then(Value::as_str),
        args.get("pr_number").and_then(Value::as_i64),
    ) else {
        return jsonrpc_err(
            StatusCode::BAD_REQUEST,
            id,
            JSONRPC_INVALID_PARAMS,
            "merge_pr requires repo and pr_number",
            "invalid_params",
            "deny",
        );
    };
    let repo = normalize_repo(raw_repo).unwrap_or_else(|_| raw_repo.to_string());
    let merge_method = args
        .get("merge_method")
        .and_then(Value::as_str)
        .unwrap_or("merge")
        .to_string();
    let requested_head_sha = args
        .get("head_sha")
        .and_then(Value::as_str)
        .map(str::to_string);

    // Step 2 of two-step flow (or replay attempt with an approval_id).
    if let Some(approval_id) = args.get("approval_id").and_then(Value::as_str) {
        return match consume_and_execute_merge(
            state,
            session,
            approval_id,
            &repo,
            pr_number,
            requested_head_sha,
            &merge_method,
        )
        .await
        {
            Ok(payload) => jsonrpc_ok(id, mcp_tool_result(payload)),
            Err((http_status, code, reason, detail)) => {
                jsonrpc_err(http_status, id, code, &detail, reason, "deny")
            }
        };
    }

    // No approval_id yet: validate repo allowed first.
    if let PolicyDecision::Deny { reason, detail } = state.policy.evaluate_repo_read(&repo) {
        let _ = state.audit.append(AuditRecordInput {
            agent_session_id: Some(session.session_id.clone()),
            agent_type: Some(session.agent_type.clone()),
            channel: AuditChannel::Mcp,
            action: "merge_pr".into(),
            target_repo: Some(repo),
            decision: AuditDecision::Deny,
            reason: reason.into(),
            request_summary: json!({ "tool": "merge_pr", "pr_number": pr_number, "detail": detail }),
            verification_status: VerificationStatus::NotApplicable,
            verification: None,
        });
        return jsonrpc_err(
            StatusCode::FORBIDDEN,
            id,
            JSONRPC_FORBIDDEN,
            &detail,
            reason,
            "deny",
        );
    }

    let pr_meta = match fetch_live_pr(state, &repo, pr_number).await {
        Ok(m) => m,
        Err((st, msg)) => {
            return jsonrpc_err(
                st,
                id,
                JSONRPC_INTERNAL_ERROR,
                &msg,
                "upstream_error",
                "error",
            );
        }
    };

    if !state.policy.is_allowed_pr_base(&pr_meta.target_branch) {
        let _ = state.audit.append(AuditRecordInput {
            agent_session_id: Some(session.session_id.clone()),
            agent_type: Some(session.agent_type.clone()),
            channel: AuditChannel::Mcp,
            action: "merge_pr".into(),
            target_repo: Some(repo),
            decision: AuditDecision::Deny,
            reason: "pr_base_not_allowed".into(),
            request_summary: json!({ "pr_number": pr_number, "target_branch": pr_meta.target_branch }),
            verification_status: VerificationStatus::NotApplicable,
            verification: None,
        });
        return jsonrpc_err(
            StatusCode::FORBIDDEN,
            id,
            JSONRPC_FORBIDDEN,
            "PR target branch is not permitted",
            "pr_base_not_allowed",
            "deny",
        );
    }

    if let Some(ref req_sha) = requested_head_sha {
        if req_sha != &pr_meta.head_sha {
            let _ = state.audit.append(AuditRecordInput {
                agent_session_id: Some(session.session_id.clone()),
                agent_type: Some(session.agent_type.clone()),
                channel: AuditChannel::Mcp,
                action: "merge_pr".into(),
                target_repo: Some(repo),
                decision: AuditDecision::Deny,
                reason: "approval_head_sha_changed".into(),
                request_summary: json!({
                    "pr_number": pr_number,
                    "requested_head_sha": req_sha,
                    "live_head_sha": pr_meta.head_sha,
                }),
                verification_status: VerificationStatus::NotApplicable,
                verification: None,
            });
            return jsonrpc_err(
                StatusCode::FORBIDDEN,
                id,
                JSONRPC_FORBIDDEN,
                "requested head_sha does not match live PR head_sha",
                "approval_head_sha_changed",
                "deny",
            );
        }
    }

    let approval = match state
        .approvals
        .create_pending_approval(CreateApprovalRequest {
            agent_session_id: session.session_id.clone(),
            agent_type: session.agent_type.clone(),
            tool_name: "merge_pr".to_string(),
            repo: repo.clone(),
            pr_number,
            head_sha: pr_meta.head_sha.clone(),
            target_branch: pr_meta.target_branch.clone(),
            pr_title: pr_meta.title.clone(),
            changed_files: pr_meta.changed_files,
            additions: pr_meta.additions,
            deletions: pr_meta.deletions,
            ttl_seconds: None,
        }) {
        Ok(rec) => rec,
        Err(err) => {
            return jsonrpc_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                id,
                JSONRPC_INTERNAL_ERROR,
                &err.to_string(),
                err.reason_code(),
                "error",
            );
        }
    };

    let wait_requested = args
        .get("wait_for_approval")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || (progress_token.is_some() && wants_sse);

    if wait_requested {
        let token = progress_token.unwrap_or_else(|| json!(approval.approval_id.clone()));
        let interval_secs = state.config.approval.progress_interval_seconds.max(1);
        let ttl_secs = state.config.approval.ttl_seconds;
        let state_clone = state.clone();
        let session_clone = session.clone();
        let approval_id = approval.approval_id.clone();
        let repo_clone = repo.clone();
        let req_sha_clone = requested_head_sha.clone();
        let method_clone = merge_method.clone();

        let (tx, rx) = mpsc::channel::<Result<Event, Infallible>>(32);
        tokio::spawn(async move {
            let mut sub = state_clone.approvals.subscribe();
            let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
            let deadline = tokio::time::Instant::now() + Duration::from_secs(ttl_secs + 5);
            let mut elapsed_step = 0u64;

            let initial = json!({
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": {
                    "progressToken": token,
                    "progress": 0,
                    "message": format!("pending_approval:{approval_id}")
                }
            });
            let _ = tx
                .send(Ok(Event::default().data(initial.to_string())))
                .await;

            let decision_status = loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        elapsed_step += 1;
                        let hb = json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/progress",
                            "params": {
                                "progressToken": token,
                                "progress": elapsed_step,
                                "message": format!("waiting_for_human_approval:{approval_id}")
                            }
                        });
                        if tx.send(Ok(Event::default().data(hb.to_string()))).await.is_err() {
                            return;
                        }
                        if let Ok(rec) = state_clone.approvals.get_approval(&approval_id) {
                            if rec.status != ApprovalStatus::Pending {
                                break rec.status;
                            }
                        }
                    }
                    msg = sub.recv() => {
                        if let Ok(ApprovalNotification { approval_id: note_id, status }) = msg {
                            if note_id == approval_id && status != ApprovalStatus::Pending {
                                break status;
                            }
                        }
                    }
                    _ = tokio::time::sleep_until(deadline) => {
                        break ApprovalStatus::Expired;
                    }
                }
            };

            let final_json = if decision_status == ApprovalStatus::Approved {
                match consume_and_execute_merge(
                    &state_clone,
                    &session_clone,
                    &approval_id,
                    &repo_clone,
                    pr_number,
                    req_sha_clone,
                    &method_clone,
                )
                .await
                {
                    Ok(payload) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": mcp_tool_result(payload),
                    }),
                    Err((st, code, reason, detail)) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": code,
                            "message": detail,
                            "data": { "http_status": st.as_u16(), "decision": "deny", "reason": reason }
                        }
                    }),
                }
            } else {
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": JSONRPC_FORBIDDEN,
                        "message": format!("approval ended with status {:?}", decision_status),
                        "data": { "http_status": 403, "decision": "deny", "reason": "approval_not_granted" }
                    }
                })
            };

            let _ = tx
                .send(Ok(Event::default().data(final_json.to_string())))
                .await;
        });

        let stream = ReceiverStream::new(rx);
        return Sse::new(stream)
            .keep_alive(KeepAlive::default())
            .into_response();
    }

    // Default non-blocking two-step flow.
    jsonrpc_ok(
        id,
        mcp_tool_result(json!({
            "status": "pending_approval",
            "approval_id": approval.approval_id,
            "repo": approval.repo,
            "pr_number": approval.pr_number,
            "target_branch": approval.target_branch,
            "pr_title": approval.pr_title,
            "head_sha": approval.head_sha,
            "changed_files": approval.changed_files,
            "additions": approval.additions,
            "deletions": approval.deletions,
            "expires_at": approval.expires_at,
        })),
    )
}

async fn handle_mcp(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> Response {
    let id = req.id.unwrap_or(Value::Null);
    let wants_sse = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.contains("text/event-stream"))
        .unwrap_or(false);

    let Some(token) = extract_agent_token(&headers) else {
        let _ = state.audit.append(AuditRecordInput {
            agent_session_id: None,
            agent_type: None,
            channel: AuditChannel::Mcp,
            action: req.method.clone(),
            target_repo: None,
            decision: AuditDecision::Deny,
            reason: "session_missing".into(),
            request_summary: json!({ "method": req.method }),
            verification_status: VerificationStatus::NotApplicable,
            verification: None,
        });
        return jsonrpc_err(
            StatusCode::UNAUTHORIZED,
            id,
            JSONRPC_AUTH_ERROR,
            "missing agent session token",
            "session_missing",
            "deny",
        );
    };

    let session = match state.sessions.authenticate(&token) {
        Ok(AuthOutcome::Active(s)) => s,
        Ok(AuthOutcome::Revoked(s)) => {
            let _ = state.audit.append(AuditRecordInput {
                agent_session_id: Some(s.session_id),
                agent_type: Some(s.agent_type),
                channel: AuditChannel::Mcp,
                action: req.method.clone(),
                target_repo: Some(s.allowed_repo),
                decision: AuditDecision::Revoked,
                reason: "session_revoked".into(),
                request_summary: json!({ "method": req.method }),
                verification_status: VerificationStatus::NotApplicable,
                verification: None,
            });
            return jsonrpc_err(
                StatusCode::FORBIDDEN,
                id,
                JSONRPC_FORBIDDEN,
                "agent session revoked",
                "session_revoked",
                "revoked",
            );
        }
        Ok(AuthOutcome::Invalid) => {
            let _ = state.audit.append(AuditRecordInput {
                agent_session_id: None,
                agent_type: None,
                channel: AuditChannel::Mcp,
                action: req.method.clone(),
                target_repo: None,
                decision: AuditDecision::Deny,
                reason: "session_invalid".into(),
                request_summary: json!({ "method": req.method }),
                verification_status: VerificationStatus::NotApplicable,
                verification: None,
            });
            return jsonrpc_err(
                StatusCode::UNAUTHORIZED,
                id,
                JSONRPC_AUTH_ERROR,
                "invalid agent session token",
                "session_invalid",
                "deny",
            );
        }
        Err(e) => {
            return jsonrpc_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                id,
                JSONRPC_INTERNAL_ERROR,
                &e.to_string(),
                "session_error",
                "error",
            );
        }
    };

    let Ok((state, _)) = state.for_session(&session) else {
        return jsonrpc_err(
            StatusCode::FORBIDDEN,
            id,
            JSONRPC_FORBIDDEN,
            "session scope unavailable",
            "session_scope",
            "deny",
        );
    };
    match req.method.as_str() {
        "initialize" => jsonrpc_ok(
            id,
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "grantgate", "version": env!("CARGO_PKG_VERSION") }
            }),
        ),
        "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
        "ping" => jsonrpc_ok(id, json!({})),
        "tools/list" => {
            let mut definitions = tool_definitions();
            if let Some(tools) = definitions["tools"].as_array_mut() {
                tools.retain(|t| {
                    t["name"].as_str().is_some_and(|name| {
                        state
                            .config
                            .mcp_policy
                            .allowed_tools
                            .iter()
                            .any(|v| v == name)
                    })
                });
            }
            jsonrpc_ok(id, definitions)
        }
        "tools/call" => {
            let Some(tool_name) = req.params.get("name").and_then(Value::as_str) else {
                return jsonrpc_err(
                    StatusCode::BAD_REQUEST,
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "tools/call requires 'name'",
                    "invalid_params",
                    "deny",
                );
            };
            let args = req
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let progress_token = req.params.pointer("/_meta/progressToken").cloned();

            // First check the narrow 4-tool allowlist (repo check is done inside each tool
            // so `merge_pr` replay with wrong repo still records `approval_binding_mismatch`).
            if let PolicyDecision::Deny { reason, detail } =
                state.policy.evaluate_mcp_tool(tool_name, None)
            {
                let target_repo = args.get("repo").and_then(Value::as_str).map(str::to_string);
                let _ = state.audit.append(AuditRecordInput {
                    agent_session_id: Some(session.session_id),
                    agent_type: Some(session.agent_type),
                    channel: AuditChannel::Mcp,
                    action: tool_name.to_string(),
                    target_repo,
                    decision: AuditDecision::Deny,
                    reason: reason.into(),
                    request_summary: json!({ "tool": tool_name, "detail": detail }),
                    verification_status: VerificationStatus::NotApplicable,
                    verification: None,
                });
                return jsonrpc_err(
                    StatusCode::FORBIDDEN,
                    id,
                    JSONRPC_FORBIDDEN,
                    &detail,
                    reason,
                    "deny",
                );
            }

            match tool_name {
                "read_repo" => handle_read_repo(&state, &session, id, &args).await,
                "create_branch" => handle_create_branch(&state, &session, id, &args).await,
                "open_pr" => handle_open_pr(&state, &session, id, &args).await,
                "merge_pr" => {
                    handle_merge_pr(&state, &session, id, &args, progress_token, wants_sse).await
                }
                _ => jsonrpc_err(
                    StatusCode::FORBIDDEN,
                    id,
                    JSONRPC_FORBIDDEN,
                    "tool is not permitted",
                    "tool_or_admin_action_forbidden",
                    "deny",
                ),
            }
        }
        other => jsonrpc_err(
            StatusCode::NOT_FOUND,
            id,
            JSONRPC_METHOD_NOT_FOUND,
            &format!("unknown MCP method '{other}'"),
            "method_not_found",
            "deny",
        ),
    }
}

pub fn mcp_router() -> Router<GatewayState> {
    Router::new().route("/", post(handle_mcp))
}
