//! Smart HTTP Git proxy (`/git/{owner}/{repo_git}/...`).
//!
//! Enforces fail-closed raw body limits (default 50 MiB -> 413), streaming gzip/identity
//! pkt-line header inspection (default 64 KiB -> 413, max 1000 ref updates -> 403),
//! preserves exact raw bytes when forwarding to upstream GitHub, and never leaks IATs.

use std::io::Read;

use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, OriginalUri, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use flate2::read::GzDecoder;
use serde::Deserialize;
use thiserror::Error;

use crate::audit::{AuditChannel, AuditDecision, AuditRecordInput, VerificationStatus};
use crate::config::normalize_repo;
use crate::policy::{PolicyDecision, RefUpdate};
use crate::server::GatewayState;
use crate::session::{extract_agent_token, AgentSession, AuthOutcome};

#[derive(Debug, Error)]
pub enum PktLineError {
    #[error("pkt-line header exceeded maximum allowed size ({0} bytes)")]
    HeaderTooLarge(usize),
    #[error("git-receive-pack exceeded maximum ref update count ({0})")]
    TooManyRefUpdates(usize),
    #[error("malformed pkt-line header: {0}")]
    Malformed(String),
    #[error("git-receive-pack contained no ref update commands")]
    EmptyCommandList,
}

impl PktLineError {
    pub fn status_and_reason(&self) -> (StatusCode, &'static str) {
        match self {
            Self::HeaderTooLarge(_) => (StatusCode::PAYLOAD_TOO_LARGE, "pktline_header_too_large"),
            Self::TooManyRefUpdates(_) => (StatusCode::FORBIDDEN, "too_many_ref_updates"),
            Self::Malformed(_) => (StatusCode::FORBIDDEN, "malformed_pktline"),
            Self::EmptyCommandList => (StatusCode::FORBIDDEN, "empty_receive_pack"),
        }
    }
}

fn is_lower_hex_sha1(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn read_exact_bounded<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
    total_read: &mut usize,
    max_header_bytes: usize,
) -> Result<(), PktLineError> {
    let next_total = total_read
        .checked_add(buf.len())
        .ok_or(PktLineError::HeaderTooLarge(max_header_bytes))?;
    if next_total > max_header_bytes {
        return Err(PktLineError::HeaderTooLarge(max_header_bytes));
    }
    reader
        .read_exact(buf)
        .map_err(|e| PktLineError::Malformed(format!("unexpected stream error: {e}")))?;
    *total_read = next_total;
    Ok(())
}

/// Parses all `git-receive-pack` pkt-line commands up to the `0000` flush packet without
/// reading or parsing the trailing packfile.
pub fn parse_receive_pack_pktlines<R: Read>(
    mut reader: R,
    max_header_bytes: usize,
    max_ref_updates: usize,
) -> Result<Vec<RefUpdate>, PktLineError> {
    let mut updates = Vec::new();
    let mut total_read = 0usize;
    let mut line_index = 0usize;

    loop {
        let mut len_buf = [0u8; 4];
        read_exact_bounded(&mut reader, &mut len_buf, &mut total_read, max_header_bytes)?;
        let len_str = std::str::from_utf8(&len_buf)
            .map_err(|_| PktLineError::Malformed("non-UTF8 pkt-line length".into()))?;
        if !len_str
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(PktLineError::Malformed(format!(
                "invalid pkt-line hex length '{len_str}'"
            )));
        }
        let pkt_len = usize::from_str_radix(len_str, 16)
            .map_err(|_| PktLineError::Malformed("failed to parse pkt-line length".into()))?;

        if pkt_len == 0 {
            // `0000` flush packet reached; stop immediately before packfile bytes.
            break;
        }
        if pkt_len < 4 {
            return Err(PktLineError::Malformed(format!(
                "pkt-line length {pkt_len} is smaller than header"
            )));
        }
        let payload_len = pkt_len - 4;
        if total_read
            .checked_add(payload_len)
            .is_none_or(|n| n > max_header_bytes)
        {
            return Err(PktLineError::HeaderTooLarge(max_header_bytes));
        }

        let mut payload = vec![0u8; payload_len];
        read_exact_bounded(&mut reader, &mut payload, &mut total_read, max_header_bytes)?;

        if updates.len() >= max_ref_updates {
            return Err(PktLineError::TooManyRefUpdates(max_ref_updates));
        }

        let payload_str = std::str::from_utf8(&payload)
            .map_err(|_| PktLineError::Malformed("pkt-line command is not valid UTF-8".into()))?;
        let trimmed = payload_str.strip_suffix('\n').unwrap_or(payload_str);

        let command_part = if let Some((cmd, _caps)) = trimmed.split_once('\0') {
            if line_index != 0 {
                return Err(PktLineError::Malformed(
                    "NUL capabilities byte is only allowed on the first ref line".into(),
                ));
            }
            cmd
        } else {
            trimmed
        };

        let mut parts = command_part.splitn(3, ' ');
        let old_sha = parts
            .next()
            .ok_or_else(|| PktLineError::Malformed("missing old-sha".into()))?;
        let new_sha = parts
            .next()
            .ok_or_else(|| PktLineError::Malformed("missing new-sha".into()))?;
        let refname = parts
            .next()
            .ok_or_else(|| PktLineError::Malformed("missing refname".into()))?;

        if !is_lower_hex_sha1(old_sha) || !is_lower_hex_sha1(new_sha) {
            return Err(PktLineError::Malformed("invalid SHA-1 hex value".into()));
        }
        if refname.is_empty()
            || !refname.starts_with("refs/")
            || refname.contains("..")
            || refname.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            return Err(PktLineError::Malformed(format!(
                "invalid refname '{refname}'"
            )));
        }

        updates.push(RefUpdate {
            old_sha: old_sha.to_string(),
            new_sha: new_sha.to_string(),
            refname: refname.to_string(),
        });
        line_index += 1;
    }

    if updates.is_empty() {
        return Err(PktLineError::EmptyCommandList);
    }
    Ok(updates)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyEncoding {
    Identity,
    Gzip,
}

fn parse_content_encoding(headers: &HeaderMap) -> Result<BodyEncoding, String> {
    let mut values = headers.get_all(header::CONTENT_ENCODING).iter();
    let Some(first) = values.next() else {
        return Ok(BodyEncoding::Identity);
    };
    if values.next().is_some() {
        return Err("multiple Content-Encoding headers are rejected".into());
    }
    let val = first
        .to_str()
        .map_err(|_| "non-UTF8 Content-Encoding header".to_string())?
        .trim()
        .to_ascii_lowercase();
    if val.is_empty() || val == "identity" {
        Ok(BodyEncoding::Identity)
    } else if val == "gzip" {
        Ok(BodyEncoding::Gzip)
    } else {
        Err(format!("unsupported Content-Encoding '{val}'"))
    }
}

/// Best-effort parser for Git `report-status` pkt-lines returned by upstream `git-receive-pack`.
fn parse_report_status(bytes: &[u8]) -> serde_json::Value {
    let mut unpack_status: Option<String> = None;
    let mut ref_statuses = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= bytes.len() {
        let Ok(len_str) = std::str::from_utf8(&bytes[pos..pos + 4]) else {
            break;
        };
        let Ok(pkt_len) = usize::from_str_radix(len_str, 16) else {
            break;
        };
        pos += 4;
        if pkt_len == 0 {
            continue;
        }
        if pkt_len < 4 || pos + (pkt_len - 4) > bytes.len() {
            break;
        }
        let payload = &bytes[pos..pos + (pkt_len - 4)];
        pos += pkt_len - 4;
        let line = String::from_utf8_lossy(payload)
            .trim_end_matches('\n')
            .to_string();
        if line.starts_with("unpack ") {
            unpack_status = Some(line);
        } else if line.starts_with("ok ") || line.starts_with("ng ") {
            ref_statuses.push(line);
        }
    }
    serde_json::json!({
        "unpack": unpack_status,
        "refs": ref_statuses,
    })
}

fn upstream_git_auth_header(iat: &str) -> String {
    let creds = format!("x-access-token:{iat}");
    format!("Basic {}", BASE64.encode(creds.as_bytes()))
}

fn text_error(status: StatusCode, msg: &str) -> Response {
    (status, msg.to_string()).into_response()
}

fn authenticate_git_request(
    state: &GatewayState,
    headers: &HeaderMap,
    action: &str,
    repo: Option<&str>,
) -> Result<AgentSession, Response> {
    let Some(token) = extract_agent_token(headers) else {
        let _ = state.audit.append(AuditRecordInput {
            agent_session_id: None,
            agent_type: None,
            channel: AuditChannel::Git,
            action: action.to_string(),
            target_repo: repo.map(str::to_string),
            decision: AuditDecision::Deny,
            reason: "session_missing".to_string(),
            request_summary: serde_json::json!({ "action": action }),
            verification_status: VerificationStatus::NotApplicable,
            verification: None,
        });
        return Err(text_error(
            StatusCode::UNAUTHORIZED,
            "missing agent session token",
        ));
    };

    match state.sessions.authenticate(&token) {
        Ok(AuthOutcome::Active(session)) => Ok(session),
        Ok(AuthOutcome::Revoked(session)) => {
            let _ = state.audit.append(AuditRecordInput {
                agent_session_id: Some(session.session_id),
                agent_type: Some(session.agent_type),
                channel: AuditChannel::Git,
                action: action.to_string(),
                target_repo: repo.map(str::to_string),
                decision: AuditDecision::Revoked,
                reason: "session_revoked".to_string(),
                request_summary: serde_json::json!({ "action": action }),
                verification_status: VerificationStatus::NotApplicable,
                verification: None,
            });
            Err(text_error(StatusCode::FORBIDDEN, "agent session revoked"))
        }
        Ok(AuthOutcome::Invalid) => {
            let _ = state.audit.append(AuditRecordInput {
                agent_session_id: None,
                agent_type: None,
                channel: AuditChannel::Git,
                action: action.to_string(),
                target_repo: repo.map(str::to_string),
                decision: AuditDecision::Deny,
                reason: "session_invalid".to_string(),
                request_summary: serde_json::json!({ "action": action }),
                verification_status: VerificationStatus::NotApplicable,
                verification: None,
            });
            Err(text_error(
                StatusCode::UNAUTHORIZED,
                "invalid agent session token",
            ))
        }
        Err(_) => Err(text_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "session check failed",
        )),
    }
}

fn check_content_length(headers: &HeaderMap, max_body_bytes: usize) -> bool {
    if let Some(val) = headers.get(header::CONTENT_LENGTH) {
        if let Ok(s) = val.to_str() {
            if let Ok(len) = s.trim().parse::<usize>() {
                return len <= max_body_bytes;
            }
        }
    }
    true
}

fn build_client_response(
    status: StatusCode,
    upstream_headers: &reqwest::header::HeaderMap,
    body_bytes: Bytes,
) -> Response {
    let mut builder = Response::builder().status(status);
    if let Some(ct) = upstream_headers.get(reqwest::header::CONTENT_TYPE) {
        builder = builder.header(header::CONTENT_TYPE, ct.clone());
    }
    builder
        .body(Body::from(body_bytes))
        .unwrap_or_else(|_| text_error(StatusCode::INTERNAL_SERVER_ERROR, "response build error"))
}

#[derive(Deserialize)]
struct InfoRefsQuery {
    service: Option<String>,
}

async fn handle_info_refs(
    State(state): State<GatewayState>,
    Path((owner, repo_git)): Path<(String, String)>,
    Query(query): Query<InfoRefsQuery>,
    headers: HeaderMap,
) -> Response {
    let raw_repo = format!("{owner}/{repo_git}");
    let repo = normalize_repo(&raw_repo).unwrap_or_else(|_| raw_repo.clone());
    let session = match authenticate_git_request(&state, &headers, "git_info_refs", Some(&repo)) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Ok((state, read_only)) = state.for_session(&session) else {
        return text_error(StatusCode::FORBIDDEN, "session scope unavailable");
    };

    let service = query.service.as_deref().unwrap_or("");
    if service != "git-upload-pack" && (read_only || service != "git-receive-pack") {
        let _ = state.audit.append(AuditRecordInput {
            agent_session_id: Some(session.session_id),
            agent_type: Some(session.agent_type),
            channel: AuditChannel::Git,
            action: "git_info_refs".into(),
            target_repo: Some(repo),
            decision: AuditDecision::Deny,
            reason: "git_service_not_allowed".into(),
            request_summary: serde_json::json!({ "service": service }),
            verification_status: VerificationStatus::NotApplicable,
            verification: None,
        });
        return text_error(StatusCode::FORBIDDEN, "unsupported git service");
    }

    if let PolicyDecision::Deny { reason, detail } = state.policy.evaluate_repo_read(&repo) {
        let _ = state.audit.append(AuditRecordInput {
            agent_session_id: Some(session.session_id),
            agent_type: Some(session.agent_type),
            channel: AuditChannel::Git,
            action: "git_info_refs".into(),
            target_repo: Some(repo),
            decision: AuditDecision::Deny,
            reason: reason.into(),
            request_summary: serde_json::json!({ "service": service, "detail": detail }),
            verification_status: VerificationStatus::NotApplicable,
            verification: None,
        });
        return text_error(StatusCode::FORBIDDEN, &detail);
    }

    let iat = match state.github_app.get_installation_token().await {
        Ok(t) => t,
        Err(err) => {
            return text_error(
                StatusCode::BAD_GATEWAY,
                &format!("failed to obtain upstream credentials: {err}"),
            );
        }
    };

    let upstream_url = format!(
        "{}/{}.git/info/refs?service={service}",
        state.config.github.git_base_url.trim_end_matches('/'),
        repo
    );
    let upstream_resp = match state
        .http_client
        .get(upstream_url)
        .header(
            header::AUTHORIZATION,
            upstream_git_auth_header(iat.expose()),
        )
        .header(header::USER_AGENT, "grantgate/0.1")
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => return text_error(StatusCode::BAD_GATEWAY, &format!("upstream error: {err}")),
    };

    let status = upstream_resp.status();
    let resp_headers = upstream_resp.headers().clone();
    let body_bytes = upstream_resp.bytes().await.unwrap_or_default();
    let verified = status == StatusCode::OK;

    let _ = state.audit.append(AuditRecordInput {
        agent_session_id: Some(session.session_id),
        agent_type: Some(session.agent_type),
        channel: AuditChannel::Git,
        action: "git_info_refs".into(),
        target_repo: Some(repo),
        decision: AuditDecision::Allow,
        reason: "allowed_repo_read".into(),
        request_summary: serde_json::json!({ "service": service }),
        verification_status: if verified {
            VerificationStatus::Verified
        } else {
            VerificationStatus::Mismatch
        },
        verification: Some(serde_json::json!({ "http_status": status.as_u16() })),
    });

    build_client_response(status, &resp_headers, body_bytes)
}

async fn handle_upload_pack(
    State(state): State<GatewayState>,
    Path((owner, repo_git)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let raw_repo = format!("{owner}/{repo_git}");
    let repo = normalize_repo(&raw_repo).unwrap_or_else(|_| raw_repo.clone());
    let session = match authenticate_git_request(&state, &headers, "git_upload_pack", Some(&repo)) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Ok((state, _)) = state.for_session(&session) else {
        return text_error(StatusCode::FORBIDDEN, "session scope unavailable");
    };

    if let PolicyDecision::Deny { reason, detail } = state.policy.evaluate_repo_read(&repo) {
        let _ = state.audit.append(AuditRecordInput {
            agent_session_id: Some(session.session_id),
            agent_type: Some(session.agent_type),
            channel: AuditChannel::Git,
            action: "git_upload_pack".into(),
            target_repo: Some(repo),
            decision: AuditDecision::Deny,
            reason: reason.into(),
            request_summary: serde_json::json!({ "detail": detail }),
            verification_status: VerificationStatus::NotApplicable,
            verification: None,
        });
        return text_error(StatusCode::FORBIDDEN, &detail);
    }

    let max_body = state.config.server.max_git_body_bytes;
    if !check_content_length(&headers, max_body) {
        let _ = state.audit.append(AuditRecordInput {
            agent_session_id: Some(session.session_id),
            agent_type: Some(session.agent_type),
            channel: AuditChannel::Git,
            action: "git_upload_pack".into(),
            target_repo: Some(repo),
            decision: AuditDecision::Deny,
            reason: "git_body_too_large".into(),
            request_summary: serde_json::json!({ "max_git_body_bytes": max_body }),
            verification_status: VerificationStatus::NotApplicable,
            verification: None,
        });
        return text_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "git request body exceeds limit",
        );
    }

    let raw_body = match axum::body::to_bytes(body, max_body).await {
        Ok(b) => b,
        Err(_) => {
            let _ = state.audit.append(AuditRecordInput {
                agent_session_id: Some(session.session_id),
                agent_type: Some(session.agent_type),
                channel: AuditChannel::Git,
                action: "git_upload_pack".into(),
                target_repo: Some(repo),
                decision: AuditDecision::Deny,
                reason: "git_body_too_large".into(),
                request_summary: serde_json::json!({ "max_git_body_bytes": max_body }),
                verification_status: VerificationStatus::NotApplicable,
                verification: None,
            });
            return text_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "git request body exceeds limit",
            );
        }
    };

    let iat = match state.github_app.get_installation_token().await {
        Ok(t) => t,
        Err(err) => {
            return text_error(
                StatusCode::BAD_GATEWAY,
                &format!("failed to obtain upstream credentials: {err}"),
            );
        }
    };

    let upstream_url = format!(
        "{}/{}.git/git-upload-pack",
        state.config.github.git_base_url.trim_end_matches('/'),
        repo
    );
    let mut req = state
        .http_client
        .post(upstream_url)
        .header(
            header::AUTHORIZATION,
            upstream_git_auth_header(iat.expose()),
        )
        .header(header::USER_AGENT, "grantgate/0.1");
    if let Some(ct) = headers.get(header::CONTENT_TYPE) {
        req = req.header(header::CONTENT_TYPE, ct.clone());
    }
    if let Some(ce) = headers.get(header::CONTENT_ENCODING) {
        req = req.header(header::CONTENT_ENCODING, ce.clone());
    }

    let upstream_resp = match req.body(raw_body.clone()).send().await {
        Ok(r) => r,
        Err(err) => return text_error(StatusCode::BAD_GATEWAY, &format!("upstream error: {err}")),
    };
    let status = upstream_resp.status();
    let resp_headers = upstream_resp.headers().clone();
    let resp_bytes = upstream_resp.bytes().await.unwrap_or_default();

    let _ = state.audit.append(AuditRecordInput {
        agent_session_id: Some(session.session_id),
        agent_type: Some(session.agent_type),
        channel: AuditChannel::Git,
        action: "git_upload_pack".into(),
        target_repo: Some(repo),
        decision: AuditDecision::Allow,
        reason: "allowed_repo_read".into(),
        request_summary: serde_json::json!({ "body_bytes": raw_body.len() }),
        verification_status: if status == StatusCode::OK {
            VerificationStatus::Verified
        } else {
            VerificationStatus::Mismatch
        },
        verification: Some(serde_json::json!({ "http_status": status.as_u16() })),
    });

    build_client_response(status, &resp_headers, resp_bytes)
}

async fn handle_receive_pack(
    State(state): State<GatewayState>,
    Path((owner, repo_git)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let raw_repo = format!("{owner}/{repo_git}");
    let repo = normalize_repo(&raw_repo).unwrap_or_else(|_| raw_repo.clone());
    let session = match authenticate_git_request(&state, &headers, "git_receive_pack", Some(&repo))
    {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Ok((state, read_only)) = state.for_session(&session) else {
        return text_error(StatusCode::FORBIDDEN, "session scope unavailable");
    };

    if read_only {
        let _ = state.audit.append(AuditRecordInput {
            agent_session_id: Some(session.session_id),
            agent_type: Some(session.agent_type),
            channel: AuditChannel::Git,
            action: "git_receive_pack".into(),
            target_repo: Some(repo),
            decision: AuditDecision::Deny,
            reason: "read_only_session".into(),
            request_summary: serde_json::json!({}),
            verification_status: VerificationStatus::NotApplicable,
            verification: None,
        });
        return text_error(StatusCode::FORBIDDEN, "read-only session");
    }
    let max_body = state.config.server.max_git_body_bytes;
    if !check_content_length(&headers, max_body) {
        let _ = state.audit.append(AuditRecordInput {
            agent_session_id: Some(session.session_id),
            agent_type: Some(session.agent_type),
            channel: AuditChannel::Git,
            action: "git_receive_pack".into(),
            target_repo: Some(repo),
            decision: AuditDecision::Deny,
            reason: "git_body_too_large".into(),
            request_summary: serde_json::json!({ "max_git_body_bytes": max_body }),
            verification_status: VerificationStatus::NotApplicable,
            verification: None,
        });
        return text_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "git-receive-pack body exceeds limit",
        );
    }

    let raw_body = match axum::body::to_bytes(body, max_body).await {
        Ok(b) => b,
        Err(_) => {
            let _ = state.audit.append(AuditRecordInput {
                agent_session_id: Some(session.session_id),
                agent_type: Some(session.agent_type),
                channel: AuditChannel::Git,
                action: "git_receive_pack".into(),
                target_repo: Some(repo),
                decision: AuditDecision::Deny,
                reason: "git_body_too_large".into(),
                request_summary: serde_json::json!({ "max_git_body_bytes": max_body }),
                verification_status: VerificationStatus::NotApplicable,
                verification: None,
            });
            return text_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "git-receive-pack body exceeds limit",
            );
        }
    };

    let encoding = match parse_content_encoding(&headers) {
        Ok(e) => e,
        Err(detail) => {
            let _ = state.audit.append(AuditRecordInput {
                agent_session_id: Some(session.session_id),
                agent_type: Some(session.agent_type),
                channel: AuditChannel::Git,
                action: "git_receive_pack".into(),
                target_repo: Some(repo),
                decision: AuditDecision::Deny,
                reason: "unsupported_content_encoding".into(),
                request_summary: serde_json::json!({ "detail": detail }),
                verification_status: VerificationStatus::NotApplicable,
                verification: None,
            });
            return text_error(StatusCode::FORBIDDEN, &detail);
        }
    };

    let max_header = state.config.server.max_git_pktline_header_bytes;
    let max_refs = state.config.server.max_git_ref_updates;
    let parse_result = match encoding {
        BodyEncoding::Identity => parse_receive_pack_pktlines(&raw_body[..], max_header, max_refs),
        BodyEncoding::Gzip => {
            let decoder = GzDecoder::new(&raw_body[..]);
            parse_receive_pack_pktlines(decoder, max_header, max_refs)
        }
    };

    let updates = match parse_result {
        Ok(u) => u,
        Err(err) => {
            let (status, reason) = err.status_and_reason();
            let _ = state.audit.append(AuditRecordInput {
                agent_session_id: Some(session.session_id),
                agent_type: Some(session.agent_type),
                channel: AuditChannel::Git,
                action: "git_receive_pack".into(),
                target_repo: Some(repo),
                decision: AuditDecision::Deny,
                reason: reason.into(),
                request_summary: serde_json::json!({
                    "detail": err.to_string(),
                    "encoding": format!("{encoding:?}"),
                    "body_bytes": raw_body.len(),
                }),
                verification_status: VerificationStatus::NotApplicable,
                verification: None,
            });
            return text_error(status, &err.to_string());
        }
    };

    let decision = state.policy.evaluate_git_receive_pack(&repo, &updates);
    let reason = match decision {
        PolicyDecision::Allow { reason } => reason,
        PolicyDecision::Deny { reason, detail } => {
            let _ = state.audit.append(AuditRecordInput {
                agent_session_id: Some(session.session_id),
                agent_type: Some(session.agent_type),
                channel: AuditChannel::Git,
                action: "git_receive_pack".into(),
                target_repo: Some(repo),
                decision: AuditDecision::Deny,
                reason: reason.into(),
                request_summary: serde_json::json!({
                    "detail": detail,
                    "refs": updates,
                    "body_bytes": raw_body.len(),
                }),
                verification_status: VerificationStatus::NotApplicable,
                verification: None,
            });
            return text_error(StatusCode::FORBIDDEN, &detail);
        }
        PolicyDecision::RequireApproval { reason } => {
            return text_error(StatusCode::FORBIDDEN, reason);
        }
    };

    let iat = match state.github_app.get_installation_token().await {
        Ok(t) => t,
        Err(err) => {
            return text_error(
                StatusCode::BAD_GATEWAY,
                &format!("failed to obtain upstream credentials: {err}"),
            );
        }
    };

    let upstream_url = format!(
        "{}/{}.git/git-receive-pack",
        state.config.github.git_base_url.trim_end_matches('/'),
        repo
    );
    let mut req = state
        .http_client
        .post(upstream_url)
        .header(
            header::AUTHORIZATION,
            upstream_git_auth_header(iat.expose()),
        )
        .header(header::USER_AGENT, "grantgate/0.1");
    if let Some(ct) = headers.get(header::CONTENT_TYPE) {
        req = req.header(header::CONTENT_TYPE, ct.clone());
    }
    if encoding == BodyEncoding::Gzip {
        req = req.header(header::CONTENT_ENCODING, "gzip");
    }

    // Forward the exact untouched raw_body bytes (including original gzip compression & packfile).
    let upstream_resp = match req.body(raw_body.clone()).send().await {
        Ok(r) => r,
        Err(err) => return text_error(StatusCode::BAD_GATEWAY, &format!("upstream error: {err}")),
    };

    let status = upstream_resp.status();
    let resp_headers = upstream_resp.headers().clone();
    let resp_bytes = upstream_resp.bytes().await.unwrap_or_default();
    let report_status = parse_report_status(&resp_bytes);

    let _ = state.audit.append(AuditRecordInput {
        agent_session_id: Some(session.session_id),
        agent_type: Some(session.agent_type),
        channel: AuditChannel::Git,
        action: "git_receive_pack".into(),
        target_repo: Some(repo),
        decision: AuditDecision::Allow,
        reason: reason.into(),
        request_summary: serde_json::json!({
            "refs": updates,
            "encoding": format!("{encoding:?}"),
            "body_bytes": raw_body.len(),
        }),
        verification_status: if status == StatusCode::OK {
            VerificationStatus::Verified
        } else {
            VerificationStatus::Mismatch
        },
        verification: Some(serde_json::json!({
            "http_status": status.as_u16(),
            "report_status": report_status,
        })),
    });

    build_client_response(status, &resp_headers, resp_bytes)
}

async fn handle_fallback(
    State(state): State<GatewayState>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let session = authenticate_git_request(&state, &headers, "git_unknown_path", None).ok();
    let _ = state.audit.append(AuditRecordInput {
        agent_session_id: session.as_ref().map(|s| s.session_id.clone()),
        agent_type: session.as_ref().map(|s| s.agent_type.clone()),
        channel: AuditChannel::Git,
        action: "git_unknown_path".into(),
        target_repo: None,
        decision: AuditDecision::Deny,
        reason: "git_path_not_allowed".into(),
        request_summary: serde_json::json!({ "path": uri.path() }),
        verification_status: VerificationStatus::NotApplicable,
        verification: None,
    });
    text_error(
        StatusCode::FORBIDDEN,
        "git path is not permitted by GrantGate",
    )
}

pub fn git_router() -> Router<GatewayState> {
    Router::new()
        .route("/{owner}/{repo_git}/info/refs", get(handle_info_refs))
        .route(
            "/{owner}/{repo_git}/git-upload-pack",
            post(handle_upload_pack),
        )
        .route(
            "/{owner}/{repo_git}/git-receive-pack",
            post(handle_receive_pack),
        )
        .fallback(handle_fallback)
        // Disable Axum's default 2 MiB limit so our explicit 50 MiB limit returns HTTP 413.
        .layer(DefaultBodyLimit::disable())
}
