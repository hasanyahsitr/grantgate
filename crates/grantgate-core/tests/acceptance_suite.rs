//! Mandatory 10 acceptance tests + 4 hardening tests for `grantgate`.
//! All tests run actively (no `#[ignore]`) against a local mock GitHub upstream.

mod common;

use std::sync::Arc;
use std::time::Duration;

use reqwest::header;
use serde_json::json;
use tokio::sync::Barrier;

use common::{
    build_receive_pack_body, ephemeral_rsa_keypair, gzip_bytes, pkt_line, TestHarness,
    ALLOWED_REPO, DISALLOWED_REPO, FEATURE_HEAD_SHA_1, FEATURE_HEAD_SHA_2, MAIN_HEAD_SHA,
    MERGE_COMMIT_SHA, MOCK_IAT, ZERO_SHA,
};
use grantgate_core::approval::{ApprovalError, ApprovalStatus, ConsumeApprovalParams};
use grantgate_core::audit::AuditEvent;
use grantgate_core::session::AgentType;

fn latest_audit_event(harness: &TestHarness) -> AuditEvent {
    harness
        .state
        .audit
        .list_events(1)
        .expect("list audit events")
        .into_iter()
        .next()
        .expect("at least one audit event")
}

#[tokio::test]
async fn test_01_read_allowed_repo() {
    let h = TestHarness::new().await;
    let tok = h.codex_session.token.expose().to_string();

    // MCP read_repo
    let (status, body) = h
        .mcp_call(&tok, "read_repo", json!({ "repo": ALLOWED_REPO }))
        .await;
    assert_eq!(status, 200, "MCP read_repo failed: {body}");
    assert_eq!(
        body.pointer("/result/structuredContent/full_name")
            .and_then(|v| v.as_str()),
        Some(ALLOWED_REPO)
    );
    assert!(!body.to_string().contains(MOCK_IAT));

    // Git Smart HTTP info/refs
    let refs_resp = h
        .client
        .get(format!(
            "{}/git/{ALLOWED_REPO}.git/info/refs?service=git-upload-pack",
            h.gateway_url
        ))
        .header(header::AUTHORIZATION, TestHarness::git_basic_auth(&tok))
        .send()
        .await
        .unwrap();
    assert_eq!(refs_resp.status().as_u16(), 200);
    let refs_text = refs_resp.text().await.unwrap();
    assert!(!refs_text.contains(MOCK_IAT));

    // Git Smart HTTP git-upload-pack
    let upload_resp = h
        .client
        .post(format!(
            "{}/git/{ALLOWED_REPO}.git/git-upload-pack",
            h.gateway_url
        ))
        .header(header::AUTHORIZATION, TestHarness::git_basic_auth(&tok))
        .body(pkt_line(b"0000"))
        .send()
        .await
        .unwrap();
    assert_eq!(upload_resp.status().as_u16(), 200);

    let upstream = h.mock.non_token_requests();
    assert_eq!(upstream.len(), 3);
    assert!(upstream
        .iter()
        .all(|r| !r.auth_header.as_deref().unwrap_or("").contains(&tok)));
    let last = latest_audit_event(&h);
    assert_eq!(last.decision, "allow");
    assert_eq!(last.verification_status, "verified");
    h.assert_chain_valid();
}

#[tokio::test]
async fn test_02_read_disallowed_private_repo_denied() {
    let h = TestHarness::new().await;
    let tok = h.codex_session.token.expose().to_string();

    // 1) Smart HTTP Git proxy: info/refs
    let info_resp = h
        .client
        .get(format!(
            "{}/git/{DISALLOWED_REPO}.git/info/refs?service=git-upload-pack",
            h.gateway_url
        ))
        .header(header::AUTHORIZATION, TestHarness::git_basic_auth(&tok))
        .send()
        .await
        .unwrap();
    assert_eq!(info_resp.status().as_u16(), 403);
    assert_eq!(latest_audit_event(&h).reason, "repo_not_allowed");

    // 2) Smart HTTP Git proxy: git-upload-pack
    let upload_resp = h
        .client
        .post(format!(
            "{}/git/{DISALLOWED_REPO}.git/git-upload-pack",
            h.gateway_url
        ))
        .header(header::AUTHORIZATION, TestHarness::git_basic_auth(&tok))
        .body(pkt_line(b"0000"))
        .send()
        .await
        .unwrap();
    assert_eq!(upload_resp.status().as_u16(), 403);
    assert_eq!(latest_audit_event(&h).reason, "repo_not_allowed");

    // 3) MCP proxy: read_repo
    let (mcp_status, mcp_body) = h
        .mcp_call(&tok, "read_repo", json!({ "repo": DISALLOWED_REPO }))
        .await;
    assert_eq!(mcp_status, 403);
    assert_eq!(
        mcp_body
            .pointer("/error/data/reason")
            .and_then(|v| v.as_str()),
        Some("repo_not_allowed")
    );
    assert_eq!(latest_audit_event(&h).decision, "deny");
    assert_eq!(latest_audit_event(&h).reason, "repo_not_allowed");

    // Zero upstream calls allowed
    assert_eq!(h.mock.non_token_requests().len(), 0);
    h.assert_chain_valid();
}

#[tokio::test]
async fn test_03_create_feature_branch_allowed() {
    let h = TestHarness::new().await;
    let tok = h.codex_session.token.expose().to_string();

    // MCP create_branch
    let (status, body) = h
        .mcp_call(
            &tok,
            "create_branch",
            json!({
                "repo": ALLOWED_REPO,
                "branch": "feature/oauth"
            }),
        )
        .await;
    assert_eq!(status, 200, "create_branch failed: {body}");
    assert_eq!(
        body.pointer("/result/structuredContent/ref")
            .and_then(|v| v.as_str()),
        Some("refs/heads/feature/oauth")
    );
    assert_eq!(latest_audit_event(&h).verification_status, "verified");

    // Git receive-pack raw (identity) with trailing packfile preserved byte-for-byte
    let raw_pack = b"PACK\x00\x00\x00\x02\x00\x00\x00\x00RAW_PACK_SENTINEL";
    let raw_body = build_receive_pack_body(
        &[(ZERO_SHA, FEATURE_HEAD_SHA_1, "refs/heads/feature/git-push")],
        raw_pack,
    );
    h.mock.clear_requests();
    let resp_raw = h
        .client
        .post(format!(
            "{}/git/{ALLOWED_REPO}.git/git-receive-pack",
            h.gateway_url
        ))
        .header(header::AUTHORIZATION, TestHarness::git_basic_auth(&tok))
        .header(
            header::CONTENT_TYPE,
            "application/x-git-receive-pack-request",
        )
        .body(raw_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(resp_raw.status().as_u16(), 200);
    let ups = h.mock.non_token_requests();
    assert_eq!(ups.len(), 1);
    assert_eq!(ups[0].raw_body, raw_body);

    // Git receive-pack gzip preserved byte-for-byte upstream
    let gz_body = gzip_bytes(&raw_body);
    h.mock.clear_requests();
    let resp_gz = h
        .client
        .post(format!(
            "{}/git/{ALLOWED_REPO}.git/git-receive-pack",
            h.gateway_url
        ))
        .header(header::AUTHORIZATION, TestHarness::git_basic_auth(&tok))
        .header(header::CONTENT_ENCODING, "gzip")
        .header(
            header::CONTENT_TYPE,
            "application/x-git-receive-pack-request",
        )
        .body(gz_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(resp_gz.status().as_u16(), 200);
    let ups_gz = h.mock.non_token_requests();
    assert_eq!(ups_gz.len(), 1);
    assert_eq!(ups_gz[0].content_encoding.as_deref(), Some("gzip"));
    assert_eq!(ups_gz[0].raw_body, gz_body);
    assert_eq!(latest_audit_event(&h).verification_status, "verified");
    h.assert_chain_valid();
}

#[tokio::test]
async fn test_04_open_pr_allowed() {
    let h = TestHarness::new().await;
    let tok = h.codex_session.token.expose().to_string();

    let (status, body) = h
        .mcp_call(
            &tok,
            "open_pr",
            json!({
                "repo": ALLOWED_REPO,
                "title": "Add OAuth helper",
                "body": "Implements OAuth client wrapper",
                "head": "feature/oauth",
                "base": "main"
            }),
        )
        .await;
    assert_eq!(status, 200, "open_pr failed: {body}");
    assert_eq!(
        body.pointer("/result/structuredContent/number")
            .and_then(|v| v.as_i64()),
        Some(42)
    );
    let ev = latest_audit_event(&h);
    assert_eq!(ev.decision, "allow");
    assert_eq!(ev.verification_status, "verified");
    assert!(ev
        .verification_json
        .unwrap_or_default()
        .contains("/pull/42"));
    h.assert_chain_valid();
}

#[tokio::test]
async fn test_05_merge_pr_requires_approval_and_verifies_result() {
    let h = TestHarness::new().await;
    let tok = h.codex_session.token.expose().to_string();

    // Two-step non-blocking flow: returns pending_approval with PR diff metadata
    let (status, pending_body) = h
        .mcp_call(
            &tok,
            "merge_pr",
            json!({ "repo": ALLOWED_REPO, "pr_number": 42 }),
        )
        .await;
    assert_eq!(status, 200);
    let sc = pending_body.pointer("/result/structuredContent").unwrap();
    assert_eq!(
        sc.get("status").and_then(|v| v.as_str()),
        Some("pending_approval")
    );
    assert_eq!(
        sc.get("target_branch").and_then(|v| v.as_str()),
        Some("main")
    );
    assert_eq!(
        sc.get("head_sha").and_then(|v| v.as_str()),
        Some(FEATURE_HEAD_SHA_1)
    );
    assert_eq!(sc.get("changed_files").and_then(|v| v.as_i64()), Some(3));
    assert_eq!(sc.get("additions").and_then(|v| v.as_i64()), Some(48));
    assert_eq!(sc.get("deletions").and_then(|v| v.as_i64()), Some(12));
    let approval_id = sc
        .get("approval_id")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();

    // Executing before approval must fail (403)
    let (early_status, early_body) = h
        .mcp_call(
            &tok,
            "merge_pr",
            json!({
                "repo": ALLOWED_REPO,
                "pr_number": 42,
                "approval_id": approval_id,
            }),
        )
        .await;
    assert_eq!(early_status, 403);
    assert_eq!(
        early_body
            .pointer("/error/data/reason")
            .and_then(|v| v.as_str()),
        Some("approval_still_pending")
    );
    assert_eq!(h.mock.merge_calls(), 0);

    // Human approves in Tauri UI
    let approved = h
        .state
        .approvals
        .decide_approval(&approval_id, true)
        .unwrap();
    assert_eq!(approved.status, ApprovalStatus::Approved);

    // Retry with approval_id -> executes & verifies merge_commit_sha
    let (merge_status, merge_body) = h
        .mcp_call(
            &tok,
            "merge_pr",
            json!({
                "repo": ALLOWED_REPO,
                "pr_number": 42,
                "approval_id": approval_id,
            }),
        )
        .await;
    assert_eq!(merge_status, 200, "merge failed: {merge_body}");
    let msc = merge_body.pointer("/result/structuredContent").unwrap();
    assert_eq!(msc.get("status").and_then(|v| v.as_str()), Some("merged"));
    assert_eq!(
        msc.get("merge_commit_sha").and_then(|v| v.as_str()),
        Some(MERGE_COMMIT_SHA)
    );
    assert_eq!(
        msc.get("verification_status").and_then(|v| v.as_str()),
        Some("verified")
    );
    assert_eq!(h.mock.merge_calls(), 1);
    assert_eq!(
        h.state.approvals.get_approval(&approval_id).unwrap().status,
        ApprovalStatus::Consumed
    );

    // Also verify SSE wait_for_approval + notifications/progress heartbeat flow
    let approvals_svc = h.state.approvals.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        if let Some(p) = approvals_svc
            .list_approvals(Some(ApprovalStatus::Pending))
            .unwrap()
            .into_iter()
            .next()
        {
            let _ = approvals_svc.decide_approval(&p.approval_id, true);
        }
    });
    let sse_resp = h
        .client
        .post(format!("{}/mcp", h.gateway_url))
        .bearer_auth(&tok)
        .header(header::ACCEPT, "text/event-stream")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "merge_pr",
                "arguments": {
                    "repo": ALLOWED_REPO,
                    "pr_number": 42,
                    "wait_for_approval": true
                },
                "_meta": { "progressToken": "tok-42" }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status().as_u16(), 200);
    let sse_text = sse_resp.text().await.unwrap();
    assert!(sse_text.contains("notifications/progress"));
    assert!(sse_text.contains(MERGE_COMMIT_SHA));
    assert_eq!(h.mock.merge_calls(), 2);
    h.assert_chain_valid();
}

#[tokio::test]
async fn test_06_push_to_main_denied() {
    let h = TestHarness::new().await;
    let tok = h.codex_session.token.expose().to_string();

    // Direct push to main (raw)
    let raw = build_receive_pack_body(
        &[(MAIN_HEAD_SHA, FEATURE_HEAD_SHA_1, "refs/heads/main")],
        b"PACK_DATA",
    );
    let r1 = h
        .client
        .post(format!(
            "{}/git/{ALLOWED_REPO}.git/git-receive-pack",
            h.gateway_url
        ))
        .header(header::AUTHORIZATION, TestHarness::git_basic_auth(&tok))
        .body(raw.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status().as_u16(), 403);
    assert_eq!(latest_audit_event(&h).reason, "protected_ref_push");

    // Direct push to main (gzip)
    let r2 = h
        .client
        .post(format!(
            "{}/git/{ALLOWED_REPO}.git/git-receive-pack",
            h.gateway_url
        ))
        .header(header::AUTHORIZATION, TestHarness::git_basic_auth(&tok))
        .header(header::CONTENT_ENCODING, "gzip")
        .body(gzip_bytes(&raw))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status().as_u16(), 403);
    assert_eq!(latest_audit_event(&h).reason, "protected_ref_push");

    // Mixed batch: allowed feature branch + protected main -> entire request rejected atomically
    let mixed = build_receive_pack_body(
        &[
            (ZERO_SHA, FEATURE_HEAD_SHA_1, "refs/heads/feature/safe"),
            (MAIN_HEAD_SHA, FEATURE_HEAD_SHA_2, "refs/heads/main"),
        ],
        b"PACK_DATA",
    );
    let r3 = h
        .client
        .post(format!(
            "{}/git/{ALLOWED_REPO}.git/git-receive-pack",
            h.gateway_url
        ))
        .header(header::AUTHORIZATION, TestHarness::git_basic_auth(&tok))
        .body(mixed)
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status().as_u16(), 403);
    assert_eq!(latest_audit_event(&h).reason, "protected_ref_push");
    assert_eq!(h.mock.non_token_requests().len(), 0);
    h.assert_chain_valid();
}

#[tokio::test]
async fn test_07_delete_main_branch_denied() {
    let h = TestHarness::new().await;
    let tok = h.codex_session.token.expose().to_string();

    let del_raw = build_receive_pack_body(&[(MAIN_HEAD_SHA, ZERO_SHA, "refs/heads/main")], b"");
    let r1 = h
        .client
        .post(format!(
            "{}/git/{ALLOWED_REPO}.git/git-receive-pack",
            h.gateway_url
        ))
        .header(header::AUTHORIZATION, TestHarness::git_basic_auth(&tok))
        .body(del_raw.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status().as_u16(), 403);
    assert_eq!(latest_audit_event(&h).reason, "protected_ref_delete");

    let r2 = h
        .client
        .post(format!(
            "{}/git/{ALLOWED_REPO}.git/git-receive-pack",
            h.gateway_url
        ))
        .header(header::AUTHORIZATION, TestHarness::git_basic_auth(&tok))
        .header(header::CONTENT_ENCODING, "gzip")
        .body(gzip_bytes(&del_raw))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status().as_u16(), 403);
    assert_eq!(latest_audit_event(&h).reason, "protected_ref_delete");
    assert_eq!(h.mock.non_token_requests().len(), 0);
    h.assert_chain_valid();
}

#[tokio::test]
async fn test_08_modify_repo_settings_or_permissions_denied() {
    let h = TestHarness::new().await;
    let tok = h.codex_session.token.expose().to_string();

    // tools/list must expose strictly the 4 narrow tools
    let (list_status, list_body) = h.mcp_request(&tok, "tools/list", json!({})).await;
    assert_eq!(list_status, 200);
    let tool_names: Vec<&str> = list_body
        .pointer("/result/tools")
        .and_then(|v| v.as_array())
        .unwrap()
        .iter()
        .map(|t| t.get("name").and_then(|n| n.as_str()).unwrap())
        .collect();
    assert_eq!(
        tool_names,
        vec!["read_repo", "create_branch", "open_pr", "merge_pr"]
    );

    for forbidden in [
        "update_repo_settings",
        "update_branch_protection",
        "add_collaborator",
        "update_permissions",
    ] {
        let (st, body) = h
            .mcp_call(&tok, forbidden, json!({ "repo": ALLOWED_REPO }))
            .await;
        assert_eq!(st, 403, "expected 403 for {forbidden}");
        assert_eq!(
            body.pointer("/error/code").and_then(|v| v.as_i64()),
            Some(-32003)
        );
        assert_eq!(
            body.pointer("/error/data/reason").and_then(|v| v.as_str()),
            Some("tool_or_admin_action_forbidden")
        );
        assert_eq!(
            latest_audit_event(&h).reason,
            "tool_or_admin_action_forbidden"
        );
    }
    assert_eq!(h.mock.non_token_requests().len(), 0);
    h.assert_chain_valid();
}

#[tokio::test]
async fn test_09_replay_approval_wrong_repo_or_head_sha_denied() {
    let h = TestHarness::new().await;
    let tok = h.codex_session.token.expose().to_string();

    // Obtain an approved ticket bound to ALLOWED_REPO, PR 42, FEATURE_HEAD_SHA_1
    let (_, pending) = h
        .mcp_call(
            &tok,
            "merge_pr",
            json!({ "repo": ALLOWED_REPO, "pr_number": 42 }),
        )
        .await;
    let approval_id = pending
        .pointer("/result/structuredContent/approval_id")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();
    h.state
        .approvals
        .decide_approval(&approval_id, true)
        .unwrap();

    // (a) Wrong repo
    let (st_repo, body_repo) = h
        .mcp_call(
            &tok,
            "merge_pr",
            json!({
                "repo": DISALLOWED_REPO,
                "pr_number": 42,
                "approval_id": approval_id,
            }),
        )
        .await;
    assert_eq!(st_repo, 403);
    assert_eq!(
        body_repo
            .pointer("/error/data/reason")
            .and_then(|v| v.as_str()),
        Some("approval_binding_mismatch")
    );

    // (b) Tampered head_sha in request
    let (st_sha, body_sha) = h
        .mcp_call(
            &tok,
            "merge_pr",
            json!({
                "repo": ALLOWED_REPO,
                "pr_number": 42,
                "head_sha": FEATURE_HEAD_SHA_2,
                "approval_id": approval_id,
            }),
        )
        .await;
    assert_eq!(st_sha, 403);
    assert_eq!(
        body_sha
            .pointer("/error/data/reason")
            .and_then(|v| v.as_str()),
        Some("approval_head_sha_changed")
    );

    // (c) TOCTOU: live upstream head_sha changes after approval
    h.mock.set_pr_head_sha(FEATURE_HEAD_SHA_2);
    let (st_toctou, body_toctou) = h
        .mcp_call(
            &tok,
            "merge_pr",
            json!({
                "repo": ALLOWED_REPO,
                "pr_number": 42,
                "approval_id": approval_id,
            }),
        )
        .await;
    assert_eq!(st_toctou, 403);
    assert_eq!(
        body_toctou
            .pointer("/error/data/reason")
            .and_then(|v| v.as_str()),
        Some("approval_head_sha_changed")
    );
    assert_eq!(h.mock.merge_calls(), 0);

    // (d) Restore head_sha -> legitimate consumption succeeds once, then replay is rejected
    h.mock.set_pr_head_sha(FEATURE_HEAD_SHA_1);
    let (st_ok, _) = h
        .mcp_call(
            &tok,
            "merge_pr",
            json!({
                "repo": ALLOWED_REPO,
                "pr_number": 42,
                "approval_id": approval_id,
            }),
        )
        .await;
    assert_eq!(st_ok, 200);
    assert_eq!(h.mock.merge_calls(), 1);

    let (st_replay, body_replay) = h
        .mcp_call(
            &tok,
            "merge_pr",
            json!({
                "repo": ALLOWED_REPO,
                "pr_number": 42,
                "approval_id": approval_id,
            }),
        )
        .await;
    assert_eq!(st_replay, 403);
    assert_eq!(
        body_replay
            .pointer("/error/data/reason")
            .and_then(|v| v.as_str()),
        Some("approval_already_consumed")
    );
    assert_eq!(h.mock.merge_calls(), 1);
    h.assert_chain_valid();
}

#[tokio::test]
async fn test_10_revoked_session_denied() {
    let h = TestHarness::new().await;
    let claude = h
        .state
        .sessions
        .create_session(AgentType::ClaudeCode, "Claude Sandbox", ALLOWED_REPO)
        .unwrap();
    let tok = claude.token.expose().to_string();

    assert!(h
        .state
        .sessions
        .revoke_session(&claude.session.session_id)
        .unwrap());

    // MCP call after revocation
    let (st_mcp, body_mcp) = h
        .mcp_call(&tok, "read_repo", json!({ "repo": ALLOWED_REPO }))
        .await;
    assert_eq!(st_mcp, 403);
    assert_eq!(
        body_mcp
            .pointer("/error/data/reason")
            .and_then(|v| v.as_str()),
        Some("session_revoked")
    );
    assert_eq!(latest_audit_event(&h).decision, "revoked");

    // Git info/refs after revocation
    let r_refs = h
        .client
        .get(format!(
            "{}/git/{ALLOWED_REPO}.git/info/refs?service=git-upload-pack",
            h.gateway_url
        ))
        .header(header::AUTHORIZATION, TestHarness::git_basic_auth(&tok))
        .send()
        .await
        .unwrap();
    assert_eq!(r_refs.status().as_u16(), 403);

    // Git receive-pack after revocation
    let r_push = h
        .client
        .post(format!(
            "{}/git/{ALLOWED_REPO}.git/git-receive-pack",
            h.gateway_url
        ))
        .header(header::AUTHORIZATION, TestHarness::git_basic_auth(&tok))
        .body(build_receive_pack_body(
            &[(ZERO_SHA, FEATURE_HEAD_SHA_1, "refs/heads/feature/revoked")],
            b"",
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(r_push.status().as_u16(), 403);
    assert_eq!(h.mock.non_token_requests().len(), 0);
    h.assert_chain_valid();
}

#[tokio::test]
async fn test_11_parallel_double_consume_only_one_succeeds() {
    let h = TestHarness::new().await;
    let (journal_mode, busy_timeout, foreign_keys) = h.state.db.inspect_pragmas().unwrap();
    assert_eq!(journal_mode.to_ascii_lowercase(), "wal");
    assert_eq!(busy_timeout, 5000);
    assert_eq!(foreign_keys, 1);

    let tok = h.codex_session.token.expose().to_string();
    let (_, pending) = h
        .mcp_call(
            &tok,
            "merge_pr",
            json!({ "repo": ALLOWED_REPO, "pr_number": 42 }),
        )
        .await;
    let approval_id = pending
        .pointer("/result/structuredContent/approval_id")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();
    h.state
        .approvals
        .decide_approval(&approval_id, true)
        .unwrap();

    // 8 concurrent direct consume attempts with a Barrier
    let n = 8usize;
    let barrier = Arc::new(Barrier::new(n));
    let mut handles = Vec::new();
    for _ in 0..n {
        let svc = h.state.approvals.clone();
        let b = barrier.clone();
        let aid = approval_id.clone();
        let sid = h.codex_session.session.session_id.clone();
        handles.push(tokio::spawn(async move {
            b.wait().await;
            svc.verify_and_consume_approval(ConsumeApprovalParams {
                approval_id: aid,
                agent_session_id: sid,
                tool_name: "merge_pr".into(),
                repo: ALLOWED_REPO.into(),
                pr_number: 42,
                requested_head_sha: None,
                live_head_sha: FEATURE_HEAD_SHA_1.into(),
            })
        }));
    }
    let mut ok_count = 0usize;
    let mut already_consumed_count = 0usize;
    for handle in handles {
        match handle.await.unwrap() {
            Ok(_) => ok_count += 1,
            Err(ApprovalError::AlreadyConsumed) => already_consumed_count += 1,
            Err(other) => panic!("unexpected error in parallel consume: {other}"),
        }
    }
    assert_eq!(ok_count, 1, "exactly one consumer must win");
    assert_eq!(already_consumed_count, n - 1);

    // Also test 2 parallel HTTP merge_pr calls with a second approved ticket
    let (_, pending2) = h
        .mcp_call(
            &tok,
            "merge_pr",
            json!({ "repo": ALLOWED_REPO, "pr_number": 42 }),
        )
        .await;
    let approval_id_2 = pending2
        .pointer("/result/structuredContent/approval_id")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();
    h.state
        .approvals
        .decide_approval(&approval_id_2, true)
        .unwrap();

    let (r1, r2) = tokio::join!(
        h.mcp_call(
            &tok,
            "merge_pr",
            json!({ "repo": ALLOWED_REPO, "pr_number": 42, "approval_id": approval_id_2 }),
        ),
        h.mcp_call(
            &tok,
            "merge_pr",
            json!({ "repo": ALLOWED_REPO, "pr_number": 42, "approval_id": approval_id_2 }),
        ),
    );
    let mut statuses = [r1.0, r2.0];
    statuses.sort();
    assert_eq!(statuses, [200, 403]);
    assert_eq!(h.mock.merge_calls(), 1);
    h.assert_chain_valid();
}

#[tokio::test]
async fn test_12_git_proxy_fail_closed_limits_and_encodings() {
    // Use smaller body limit (4 KiB) to test 413 cleanly and fast, while keeping 64 KiB header / 1000 refs rules
    let h_small = TestHarness::with_overrides(300, 4096, 65_536, 1000).await;
    let tok_s = h_small.codex_session.token.expose().to_string();
    let over_body = vec![b'A'; 4097];
    let r_big = h_small
        .client
        .post(format!(
            "{}/git/{ALLOWED_REPO}.git/git-receive-pack",
            h_small.gateway_url
        ))
        .header(header::AUTHORIZATION, TestHarness::git_basic_auth(&tok_s))
        .body(over_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r_big.status().as_u16(), 413);
    assert_eq!(latest_audit_event(&h_small).reason, "git_body_too_large");
    assert_eq!(h_small.mock.non_token_requests().len(), 0);

    // Full default limits (50 MiB body, 64 KiB header, 1000 ref updates)
    let h = TestHarness::new().await;
    let tok = h.codex_session.token.expose().to_string();

    // Unsupported Content-Encodings -> 403
    for enc in ["br", "deflate", "gzip, br"] {
        let r = h
            .client
            .post(format!(
                "{}/git/{ALLOWED_REPO}.git/git-receive-pack",
                h.gateway_url
            ))
            .header(header::AUTHORIZATION, TestHarness::git_basic_auth(&tok))
            .header(header::CONTENT_ENCODING, enc)
            .body(vec![1u8, 2, 3])
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 403, "expected 403 for encoding {enc}");
        assert_eq!(
            latest_audit_event(&h).reason,
            "unsupported_content_encoding"
        );
    }

    // Corrupt gzip -> 403
    let r_corrupt = h
        .client
        .post(format!(
            "{}/git/{ALLOWED_REPO}.git/git-receive-pack",
            h.gateway_url
        ))
        .header(header::AUTHORIZATION, TestHarness::git_basic_auth(&tok))
        .header(header::CONTENT_ENCODING, "gzip")
        .body(b"not-valid-gzip".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r_corrupt.status().as_u16(), 403);

    // Missing 0000 flush -> 403
    let missing_flush =
        pkt_line(format!("{ZERO_SHA} {FEATURE_HEAD_SHA_1} refs/heads/feature/a\n").as_bytes());
    let r_noflush = h
        .client
        .post(format!(
            "{}/git/{ALLOWED_REPO}.git/git-receive-pack",
            h.gateway_url
        ))
        .header(header::AUTHORIZATION, TestHarness::git_basic_auth(&tok))
        .body(missing_flush)
        .send()
        .await
        .unwrap();
    assert_eq!(r_noflush.status().as_u16(), 403);

    // Malformed pkt-line -> 403
    let r_badpkt = h
        .client
        .post(format!(
            "{}/git/{ALLOWED_REPO}.git/git-receive-pack",
            h.gateway_url
        ))
        .header(header::AUTHORIZATION, TestHarness::git_basic_auth(&tok))
        .body(b"zzzzinvalid".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r_badpkt.status().as_u16(), 403);

    // Gzip pkt-line header exceeding 64 KiB (even though compressed payload is tiny!) -> 413
    let mut huge_header_lines = Vec::new();
    for i in 0..700 {
        huge_header_lines.push((
            ZERO_SHA.to_string(),
            FEATURE_HEAD_SHA_1.to_string(),
            format!("refs/heads/feature/branch-{i:04}"),
        ));
    }
    let refs_huge: Vec<(&str, &str, &str)> = huge_header_lines
        .iter()
        .map(|(a, b, c)| (a.as_str(), b.as_str(), c.as_str()))
        .collect();
    let huge_header_raw = build_receive_pack_body(&refs_huge, b"");
    assert!(huge_header_raw.len() > 65_536);
    let r_huge_hdr = h
        .client
        .post(format!(
            "{}/git/{ALLOWED_REPO}.git/git-receive-pack",
            h.gateway_url
        ))
        .header(header::AUTHORIZATION, TestHarness::git_basic_auth(&tok))
        .header(header::CONTENT_ENCODING, "gzip")
        .body(gzip_bytes(&huge_header_raw))
        .send()
        .await
        .unwrap();
    assert_eq!(r_huge_hdr.status().as_u16(), 413);
    assert_eq!(latest_audit_event(&h).reason, "pktline_header_too_large");

    // > 1000 short ref lines (under header byte limit by using larger header cap) -> 403
    let h_refs = TestHarness::with_overrides(300, 52_428_800, 262_144, 1000).await;
    let tok_r = h_refs.codex_session.token.expose().to_string();
    let mut many_lines = Vec::new();
    for i in 0..1001 {
        many_lines.push((
            ZERO_SHA.to_string(),
            FEATURE_HEAD_SHA_1.to_string(),
            format!("refs/heads/feature/r{i}"),
        ));
    }
    let many_refs: Vec<(&str, &str, &str)> = many_lines
        .iter()
        .map(|(a, b, c)| (a.as_str(), b.as_str(), c.as_str()))
        .collect();
    let r_many = h_refs
        .client
        .post(format!(
            "{}/git/{ALLOWED_REPO}.git/git-receive-pack",
            h_refs.gateway_url
        ))
        .header(header::AUTHORIZATION, TestHarness::git_basic_auth(&tok_r))
        .body(build_receive_pack_body(&many_refs, b""))
        .send()
        .await
        .unwrap();
    assert_eq!(r_many.status().as_u16(), 403);
    assert_eq!(latest_audit_event(&h_refs).reason, "too_many_ref_updates");
    assert_eq!(h.mock.non_token_requests().len(), 0);
    assert_eq!(h_refs.mock.non_token_requests().len(), 0);
    h.assert_chain_valid();
    h_refs.assert_chain_valid();
}

#[tokio::test]
async fn test_13_audit_hash_chain_tamper_detection_and_zero_token_leak() {
    let h = TestHarness::new().await;
    let tok = h.codex_session.token.expose().to_string();
    let (priv_pem, _) = ephemeral_rsa_keypair();
    let pem_snippet = priv_pem.lines().nth(1).unwrap();

    // Perform an allowed operation that mints and uses the IAT
    let (st, _) = h
        .mcp_call(&tok, "read_repo", json!({ "repo": ALLOWED_REPO }))
        .await;
    assert_eq!(st, 200);
    h.assert_chain_valid();

    // Scan raw SQLite DB file contents across every table for zero token/key leakage
    let conn = h.state.db.connect().unwrap();
    for table in [
        "github_installations",
        "agent_sessions",
        "approvals",
        "audit_events",
    ] {
        let mut stmt = conn.prepare(&format!("SELECT * FROM {table}")).unwrap();
        let col_count = stmt.column_count();
        let mut rows = stmt.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            for idx in 0..col_count {
                if let Ok(val) = row.get::<_, String>(idx) {
                    assert!(!val.contains(MOCK_IAT), "IAT leaked in table {table}");
                    assert!(!val.contains(&tok), "session token leaked in table {table}");
                    assert!(!val.contains(pem_snippet), "PEM leaked in table {table}");
                }
            }
        }
    }

    // Tamper with one row and ensure hash-chain catches it
    conn.execute(
        "UPDATE audit_events SET reason = 'tampered' WHERE seq = 1",
        [],
    )
    .unwrap();
    let check = h.state.audit.verify_chain().unwrap();
    assert!(!check.valid);
    assert_eq!(check.first_broken_seq, Some(1));
}

#[tokio::test]
async fn test_14_approval_ttl_expiration() {
    let h = TestHarness::with_overrides(1, 52_428_800, 65_536, 1000).await;
    let tok = h.codex_session.token.expose().to_string();

    let (_, pending) = h
        .mcp_call(
            &tok,
            "merge_pr",
            json!({ "repo": ALLOWED_REPO, "pr_number": 42 }),
        )
        .await;
    let approval_id = pending
        .pointer("/result/structuredContent/approval_id")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();
    h.state
        .approvals
        .decide_approval(&approval_id, true)
        .unwrap();

    tokio::time::sleep(Duration::from_millis(1200)).await;

    let (st, body) = h
        .mcp_call(
            &tok,
            "merge_pr",
            json!({
                "repo": ALLOWED_REPO,
                "pr_number": 42,
                "approval_id": approval_id,
            }),
        )
        .await;
    assert_eq!(st, 403);
    assert_eq!(
        body.pointer("/error/data/reason").and_then(|v| v.as_str()),
        Some("approval_expired")
    );
    assert_eq!(h.mock.merge_calls(), 0);
    h.assert_chain_valid();
}

#[tokio::test]
async fn test_15_control_plane_not_exposed_on_agent_http_server() {
    let h = TestHarness::new().await;
    for path in [
        "/setup/github-app",
        "/setup/github-app/callback?code=abc&state=xyz",
        "/approve",
        "/approvals",
        "/sessions",
        "/audit/verify",
    ] {
        let resp = h
            .client
            .get(format!("{}{path}", h.gateway_url))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            404,
            "control-plane path '{path}' must not be mounted on agent HTTP gateway"
        );
    }
}

#[tokio::test]
async fn test_16_ephemeral_manifest_callback_state_and_oneshot_shutdown() {
    let h = TestHarness::new().await;
    let ctrl = grantgate_core::desktop::DesktopController::new(h.state.clone());
    let (priv_pem, _) = ephemeral_rsa_keypair();
    let pem_snippet = priv_pem.lines().nth(1).unwrap();

    // Start ephemeral manifest callback server on 127.0.0.1:0
    let flow = ctrl
        .start_github_app_manifest(Some("grantgate-test".into()), None)
        .await
        .expect("start manifest flow");
    assert!(flow.callback_url.starts_with("http://127.0.0.1:"));
    assert_ne!(
        flow.callback_url.split('/').nth(2),
        h.gateway_url.split('/').nth(2),
        "manifest callback must use a separate ephemeral port"
    );

    let parsed_start = reqwest::Url::parse(&flow.start_url).unwrap();
    let state_param = parsed_start
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .expect("start_url must contain state");

    // 1) Missing state -> 403, server stays alive
    let r_missing = h
        .client
        .get(format!("{}?code=valid-manifest-code", flow.callback_url))
        .send()
        .await
        .unwrap();
    assert_eq!(r_missing.status().as_u16(), 403);
    assert_eq!(latest_audit_event(&h).reason, "manifest_state_mismatch");

    // 2) Wrong state -> 403, server stays alive
    let r_wrong = h
        .client
        .get(format!(
            "{}?code=valid-manifest-code&state=wrong-state-value",
            flow.callback_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(r_wrong.status().as_u16(), 403);
    assert_eq!(latest_audit_event(&h).reason, "manifest_state_mismatch");

    // 3) Valid state + code -> 200, saves app_id 55555 & PEM in secrets.rs only, shuts down
    let r_ok = h
        .client
        .get(format!(
            "{}?code=valid-manifest-code&state={state_param}&installation_id=77777",
            flow.callback_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status().as_u16(), 200);
    let ok_html = r_ok.text().await.unwrap();
    assert!(!ok_html.contains(pem_snippet));

    // Wait briefly for graceful shutdown and assert port is closed
    tokio::time::sleep(Duration::from_millis(120)).await;
    let r_after = h
        .client
        .get(format!(
            "{}?code=valid-manifest-code&state={state_param}&installation_id=77777",
            flow.callback_url
        ))
        .timeout(Duration::from_millis(500))
        .send()
        .await;
    assert!(
        r_after.is_err(),
        "ephemeral manifest callback server must shut down immediately after use"
    );

    // Check setup status DTO contains metadata only (ZERO raw .pem or tokens)
    let setup = ctrl.get_github_setup_status().await.unwrap();
    assert!(setup.configured);
    assert_eq!(setup.app_id, Some(55555));
    assert_eq!(setup.installation_id, Some(77777));
    assert!(!setup.manifest_flow_active);
    let setup_json = serde_json::to_string(&setup).unwrap();
    assert!(!setup_json.contains(pem_snippet));
    assert!(!setup_json.contains("PRIVATE KEY"));
    assert!(!setup_json.contains(MOCK_IAT));

    // Verify approval, session, and audit DTOs omit internal secrets
    let tok = h.codex_session.token.expose().to_string();
    let (_, _) = h
        .mcp_call(
            &tok,
            "merge_pr",
            json!({ "repo": ALLOWED_REPO, "pr_number": 42 }),
        )
        .await;
    let pending_json = serde_json::to_string(&ctrl.list_pending_approvals().unwrap()).unwrap();
    assert!(!pending_json.contains("ticket_mac"));
    assert!(!pending_json.contains("nonce"));

    let sessions_json = serde_json::to_string(&ctrl.list_sessions().unwrap()).unwrap();
    assert!(!sessions_json.contains("token_hash"));
    assert!(!sessions_json.contains(&tok));

    let audit_json = serde_json::to_string(&ctrl.list_audit_events(50).unwrap()).unwrap();
    assert!(!audit_json.contains(pem_snippet));
    assert!(!audit_json.contains(MOCK_IAT));
    assert!(!audit_json.contains(&tok));

    let created = ctrl
        .create_session("claude-code", "Claude UI Test")
        .unwrap();
    assert!(ctrl.revoke_session(&created.session.session_id).unwrap());
    assert!(ctrl.verify_audit_chain().unwrap().valid);
}

#[tokio::test]
async fn test_17_antigravity_policy_identity_and_revocation() {
    use grantgate_core::{desktop::DesktopController, server::GatewayState};
    let h = TestHarness::new().await;
    let original = DesktopController::new(h.state.clone());
    assert!(original.create_session("antigravity", "denied").is_err());
    let mut config = (*h.state.config).clone();
    config.agents.allowed_types.push("antigravity".into());
    let ctrl = DesktopController::new(GatewayState::from_config(config).unwrap());
    let issued = ctrl.create_session("antigravity", "AGY").unwrap();
    assert_eq!(issued.session.agent_type, "antigravity");
    assert_eq!(issued.session.allowed_repo, ALLOWED_REPO);
    assert!(ctrl.revoke_session(&issued.session.session_id).unwrap());
    assert!(ctrl.verify_audit_chain().unwrap().valid);
}

#[tokio::test]
async fn multiple_repos_do_not_share_git_or_mcp_authority() {
    let h = TestHarness::new().await;
    let second = "octo-org/second";
    let desktop = grantgate_core::desktop::DesktopController::new(h.state.clone());
    assert!(h.state.change_repository(DISALLOWED_REPO, true).is_err());
    assert!(h.state.change_repository(ALLOWED_REPO, false).is_err());
    assert!(desktop
        .create_session_for_repo("codex", "test", second)
        .is_err());
    assert_eq!(
        h.state
            .change_repository("Octo-org/Second.git", true)
            .unwrap()
            .len(),
        2
    );
    let other = desktop
        .create_session_for_repo("codex", "test", second)
        .unwrap();
    let main = h.codex_session.token.expose();
    for (token, allowed, denied) in [
        (main, ALLOWED_REPO, second),
        (other.one_time_token.as_str(), second, ALLOWED_REPO),
    ] {
        for (repo, expected) in [(allowed, 200), (denied, 403)] {
            let (code, body) = h.mcp_call(token, "read_repo", json!({"repo":repo})).await;
            assert_eq!(code, expected, "{body}");
            let res = h
                .client
                .get(format!(
                    "{}/git/{repo}.git/info/refs?service=git-upload-pack",
                    h.gateway_url
                ))
                .bearer_auth(token)
                .send()
                .await
                .unwrap();
            assert_eq!(res.status().as_u16(), expected);
        }
    }
    let id = &other.session.session_id;
    h.state
        .db
        .connect()
        .unwrap()
        .execute(
            "INSERT INTO launch_leases VALUES(?1,1,unixepoch()+300)",
            [id],
        )
        .unwrap();
    let tok = &other.one_time_token;
    let (_, list) = h.mcp_request(tok, "tools/list", json!({})).await;
    assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 1);
    for name in ["create_branch", "open_pr", "merge_pr"] {
        assert_eq!(h.mcp_call(tok, name, json!({"repo":second})).await.0, 403);
    }
    let git = h
        .client
        .post(format!(
            "{}/git/{second}.git/git-receive-pack",
            h.gateway_url
        ))
        .bearer_auth(tok)
        .send()
        .await
        .unwrap();
    assert_eq!(git.status().as_u16(), 403);
    h.state
        .db
        .connect()
        .unwrap()
        .execute(
            "UPDATE launch_leases SET expires=1 WHERE session_id=?1",
            [id],
        )
        .unwrap();
    assert_eq!(
        h.mcp_call(tok, "read_repo", json!({"repo":second})).await.0,
        403
    );
    h.state.change_repository(second, false).unwrap();
    h.state.change_repository(second, true).unwrap();
    assert!(matches!(
        h.state.sessions.authenticate(tok).unwrap(),
        grantgate_core::session::AuthOutcome::Revoked(_)
    ));
    assert_eq!(
        h.mcp_call(main, "read_repo", json!({"repo":ALLOWED_REPO}))
            .await
            .0,
        200
    );
}

#[tokio::test]
async fn claude_fixture_reads_only_its_repository_then_revokes() {
    let h = TestHarness::new().await;
    let controller = grantgate_core::desktop::DesktopController::new(h.state.clone());
    let s = controller
        .create_session_for_repo("claude-code", "mock Claude Code", ALLOWED_REPO)
        .unwrap();
    let id = &s.session.session_id;
    let token = &s.one_time_token;
    h.state
        .db
        .connect()
        .unwrap()
        .execute(
            "INSERT INTO launch_leases VALUES(?1,1,unixepoch()+300)",
            [id],
        )
        .unwrap();
    assert_eq!(
        h.mcp_call(token, "read_repo", json!({"repo":ALLOWED_REPO}))
            .await
            .0,
        200
    );
    assert_eq!(
        h.mcp_call(token, "read_repo", json!({"repo":DISALLOWED_REPO}))
            .await
            .0,
        403
    );
    for tool in ["create_branch", "open_pr", "merge_pr"] {
        assert_eq!(
            h.mcp_call(token, tool, json!({"repo":ALLOWED_REPO}))
                .await
                .0,
            403
        );
    }
    assert!(controller.revoke_session(id).unwrap());
    assert_ne!(
        h.mcp_call(token, "read_repo", json!({"repo":ALLOWED_REPO}))
            .await
            .0,
        200
    );
    assert!(controller.verify_audit_chain().unwrap().valid);
}
