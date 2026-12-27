#![allow(dead_code)]

use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use flate2::write::GzEncoder;
use flate2::Compression;
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use uuid::Uuid;

use grantgate_core::config::{
    AgentsConfig, ApprovalConfig, GitHubConfig, GitPolicyConfig, McpPolicyConfig, PolicyConfig,
    SecretStoreMode, ServerConfig, StorageConfig,
};
use grantgate_core::secrets::SecretString;
use grantgate_core::server::{start_server, GatewayState};
use grantgate_core::session::{AgentType, IssuedSession};

pub const ALLOWED_REPO: &str = "octo-org/grantgate-sandbox";
pub const DISALLOWED_REPO: &str = "other-org/private-secret";
pub const MOCK_IAT: &str = "ghs_mock_iat_secret_token_do_not_leak";
pub const MAIN_HEAD_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub const FEATURE_HEAD_SHA_1: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
pub const FEATURE_HEAD_SHA_2: &str = "cccccccccccccccccccccccccccccccccccccccc";
pub const MERGE_COMMIT_SHA: &str = "dddddddddddddddddddddddddddddddddddddddd";
pub const ZERO_SHA: &str = "0000000000000000000000000000000000000000";

static RSA_KEYPAIR: OnceLock<(String, String)> = OnceLock::new();

pub fn ephemeral_rsa_keypair() -> &'static (String, String) {
    RSA_KEYPAIR.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("grantgate-test-keys-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp key dir");
        let priv_path = dir.join("app_private.pem");
        let pub_path = dir.join("app_public.pem");

        let status = Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
                "-out",
                priv_path.to_str().unwrap(),
            ])
            .status()
            .expect("openssl genpkey");
        assert!(status.success(), "openssl genpkey failed");

        let status = Command::new("openssl")
            .args([
                "pkey",
                "-in",
                priv_path.to_str().unwrap(),
                "-pubout",
                "-out",
                pub_path.to_str().unwrap(),
            ])
            .status()
            .expect("openssl pkey -pubout");
        assert!(status.success(), "openssl pkey -pubout failed");

        let priv_pem = std::fs::read_to_string(&priv_path).expect("read private pem");
        let pub_pem = std::fs::read_to_string(&pub_path).expect("read public pem");
        let _ = std::fs::remove_dir_all(&dir);
        (priv_pem, pub_pem)
    })
}

pub fn pkt_line(data: &[u8]) -> Vec<u8> {
    let total = data.len() + 4;
    let mut out = format!("{total:04x}").into_bytes();
    out.extend_from_slice(data);
    out
}

pub fn build_receive_pack_body(lines: &[(&str, &str, &str)], pack_payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    for (idx, (old_sha, new_sha, refname)) in lines.iter().enumerate() {
        let line = if idx == 0 {
            format!("{old_sha} {new_sha} {refname}\0report-status\n")
        } else {
            format!("{old_sha} {new_sha} {refname}\n")
        };
        buf.extend_from_slice(&pkt_line(line.as_bytes()));
    }
    buf.extend_from_slice(b"0000");
    buf.extend_from_slice(pack_payload);
    buf
}

pub fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(raw).expect("gzip write");
    enc.finish().expect("gzip finish")
}

#[derive(Debug, Clone)]
pub struct RecordedRequest {
    pub method: String,
    pub path: String,
    pub auth_header: Option<String>,
    pub content_encoding: Option<String>,
    pub raw_body: Vec<u8>,
}

#[derive(Clone)]
pub struct MockGitHubState {
    pub public_pem: String,
    pub recorded: Arc<Mutex<Vec<RecordedRequest>>>,
    pub pr_head_sha: Arc<Mutex<String>>,
    pub merge_call_count: Arc<Mutex<usize>>,
}

impl MockGitHubState {
    pub fn set_pr_head_sha(&self, sha: &str) {
        *self.pr_head_sha.lock().unwrap() = sha.to_string();
    }

    pub fn non_token_requests(&self) -> Vec<RecordedRequest> {
        self.recorded
            .lock()
            .unwrap()
            .iter()
            .filter(|r| !r.path.starts_with("/app/installations/"))
            .cloned()
            .collect()
    }

    pub fn clear_requests(&self) {
        self.recorded.lock().unwrap().clear();
    }

    pub fn merge_calls(&self) -> usize {
        *self.merge_call_count.lock().unwrap()
    }
}

fn record(state: &MockGitHubState, method: &str, path: &str, headers: &HeaderMap, body: &[u8]) {
    state.recorded.lock().unwrap().push(RecordedRequest {
        method: method.to_string(),
        path: path.to_string(),
        auth_header: headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string),
        content_encoding: headers
            .get(header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string),
        raw_body: body.to_vec(),
    });
}

fn verify_mock_api_iat(headers: &HeaderMap) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == format!("Bearer {MOCK_IAT}"))
}

fn verify_mock_git_iat(headers: &HeaderMap) -> bool {
    let expected = format!(
        "Basic {}",
        BASE64.encode(format!("x-access-token:{MOCK_IAT}"))
    );
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == expected)
}

#[derive(Deserialize)]
struct JwtClaims {
    iss: String,
    #[allow(dead_code)]
    exp: usize,
}

async fn mock_access_tokens(
    State(state): State<MockGitHubState>,
    Path(_inst_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    record(
        &state,
        "POST",
        "/app/installations/access_tokens",
        &headers,
        &body,
    );
    let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(jwt) = auth.strip_prefix("Bearer ") else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let decoding_key = DecodingKey::from_rsa_pem(state.public_pem.as_bytes()).expect("public key");
    let validation = Validation::new(Algorithm::RS256);
    let token_data = match decode::<JwtClaims>(jwt, &decoding_key, &validation) {
        Ok(d) => d,
        Err(_) => return StatusCode::UNAUTHORIZED.into_response(),
    };
    if token_data.claims.iss != "12345" {
        return StatusCode::FORBIDDEN.into_response();
    }
    let req_json: Value = serde_json::from_slice(&body).unwrap_or_default();
    if req_json.get("repositories") != Some(&json!(["grantgate-sandbox"]))
        && req_json.get("repositories") != Some(&json!(["second"]))
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    (
        StatusCode::CREATED,
        Json(json!({
            "token": MOCK_IAT,
            "expires_at": "2099-01-01T00:00:00Z"
        })),
    )
        .into_response()
}

async fn mock_get_repo(
    State(state): State<MockGitHubState>,
    Path((owner, repo)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let path = format!("/repos/{owner}/{repo}");
    record(&state, "GET", &path, &headers, &[]);
    if !verify_mock_api_iat(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    (
        StatusCode::OK,
        Json(json!({
            "full_name": format!("{owner}/{repo}"),
            "private": true,
            "default_branch": "main"
        })),
    )
        .into_response()
}

async fn mock_get_ref(
    State(state): State<MockGitHubState>,
    Path((owner, repo, ref_tail)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Response {
    let path = format!("/repos/{owner}/{repo}/git/ref/{ref_tail}");
    record(&state, "GET", &path, &headers, &[]);
    if !verify_mock_api_iat(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    (
        StatusCode::OK,
        Json(json!({
            "ref": format!("refs/{ref_tail}"),
            "object": { "sha": MAIN_HEAD_SHA }
        })),
    )
        .into_response()
}

async fn mock_create_ref(
    State(state): State<MockGitHubState>,
    Path((owner, repo)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = format!("/repos/{owner}/{repo}/git/refs");
    record(&state, "POST", &path, &headers, &body);
    if !verify_mock_api_iat(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let val: Value = serde_json::from_slice(&body).unwrap_or_default();
    (
        StatusCode::CREATED,
        Json(json!({
            "ref": val.get("ref"),
            "object": { "sha": val.get("sha") }
        })),
    )
        .into_response()
}

async fn mock_create_pr(
    State(state): State<MockGitHubState>,
    Path((owner, repo)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = format!("/repos/{owner}/{repo}/pulls");
    record(&state, "POST", &path, &headers, &body);
    if !verify_mock_api_iat(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let val: Value = serde_json::from_slice(&body).unwrap_or_default();
    let head_sha = state.pr_head_sha.lock().unwrap().clone();
    (
        StatusCode::CREATED,
        Json(json!({
            "number": 42,
            "html_url": format!("https://github.com/{owner}/{repo}/pull/42"),
            "title": val.get("title"),
            "head": { "ref": val.get("head"), "sha": head_sha },
            "base": { "ref": val.get("base") },
            "changed_files": 3,
            "additions": 48,
            "deletions": 12
        })),
    )
        .into_response()
}

async fn mock_get_pr(
    State(state): State<MockGitHubState>,
    Path((owner, repo, pr_num)): Path<(String, String, i64)>,
    headers: HeaderMap,
) -> Response {
    let path = format!("/repos/{owner}/{repo}/pulls/{pr_num}");
    record(&state, "GET", &path, &headers, &[]);
    if !verify_mock_api_iat(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let head_sha = state.pr_head_sha.lock().unwrap().clone();
    (
        StatusCode::OK,
        Json(json!({
            "number": pr_num,
            "title": "Add OAuth helper",
            "head": { "ref": "feature/oauth", "sha": head_sha },
            "base": { "ref": "main" },
            "changed_files": 3,
            "additions": 48,
            "deletions": 12
        })),
    )
        .into_response()
}

async fn mock_merge_pr(
    State(state): State<MockGitHubState>,
    Path((owner, repo, pr_num)): Path<(String, String, i64)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = format!("/repos/{owner}/{repo}/pulls/{pr_num}/merge");
    record(&state, "PUT", &path, &headers, &body);
    if !verify_mock_api_iat(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let val: Value = serde_json::from_slice(&body).unwrap_or_default();
    let live_sha = state.pr_head_sha.lock().unwrap().clone();
    if val.get("sha").and_then(Value::as_str) != Some(live_sha.as_str()) {
        return (
            StatusCode::CONFLICT,
            Json(json!({ "message": "Head branch was modified" })),
        )
            .into_response();
    }
    *state.merge_call_count.lock().unwrap() += 1;
    (
        StatusCode::OK,
        Json(json!({
            "merged": true,
            "sha": MERGE_COMMIT_SHA,
            "message": "Pull Request successfully merged"
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct GitInfoRefsQuery {
    service: Option<String>,
}

async fn mock_git_info_refs(
    State(state): State<MockGitHubState>,
    Path((owner, repo_git)): Path<(String, String)>,
    Query(query): Query<GitInfoRefsQuery>,
    headers: HeaderMap,
) -> Response {
    let path = format!("/{owner}/{repo_git}/info/refs");
    record(&state, "GET", &path, &headers, &[]);
    if !verify_mock_git_iat(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let svc = query.service.unwrap_or_default();
    let mut body = pkt_line(format!("# service={svc}\n").as_bytes());
    body.extend_from_slice(b"0000");
    body.extend_from_slice(&pkt_line(
        format!("{MAIN_HEAD_SHA} refs/heads/main\0report-status\n").as_bytes(),
    ));
    body.extend_from_slice(b"0000");
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            format!("application/x-{svc}-advertisement"),
        )],
        body,
    )
        .into_response()
}

async fn mock_git_upload_pack(
    State(state): State<MockGitHubState>,
    Path((owner, repo_git)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = format!("/{owner}/{repo_git}/git-upload-pack");
    record(&state, "POST", &path, &headers, &body);
    if !verify_mock_git_iat(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let resp = pkt_line(b"NAK\n");
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/x-git-upload-pack-result")],
        resp,
    )
        .into_response()
}

async fn mock_git_receive_pack(
    State(state): State<MockGitHubState>,
    Path((owner, repo_git)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = format!("/{owner}/{repo_git}/git-receive-pack");
    record(&state, "POST", &path, &headers, &body);
    if !verify_mock_git_iat(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let mut resp = pkt_line(b"unpack ok\n");
    resp.extend_from_slice(&pkt_line(b"ok refs/heads/feature/git-push\n"));
    resp.extend_from_slice(b"0000");
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "application/x-git-receive-pack-result",
        )],
        resp,
    )
        .into_response()
}

async fn mock_manifest_conversion(Path(code): Path<String>) -> Response {
    if code != "valid-manifest-code" {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "message": "invalid code" })),
        )
            .into_response();
    }
    let (priv_pem, _) = ephemeral_rsa_keypair();
    (
        StatusCode::CREATED,
        Json(json!({
            "id": 55555,
            "slug": "grantgate-manifest-test",
            "pem": priv_pem
        })),
    )
        .into_response()
}

pub struct TestHarness {
    pub temp_dir: PathBuf,
    pub gateway_url: String,
    pub state: GatewayState,
    pub mock: MockGitHubState,
    pub codex_session: IssuedSession,
    pub client: reqwest::Client,
    gateway_handle: JoinHandle<()>,
    mock_handle: JoinHandle<()>,
}

impl TestHarness {
    pub async fn new() -> Self {
        Self::with_overrides(300, 52_428_800, 65_536, 1000).await
    }

    pub async fn with_overrides(
        approval_ttl_seconds: u64,
        max_git_body_bytes: usize,
        max_git_pktline_header_bytes: usize,
        max_git_ref_updates: usize,
    ) -> Self {
        let (priv_pem, pub_pem) = ephemeral_rsa_keypair();
        let mock_state = MockGitHubState {
            public_pem: pub_pem.clone(),
            recorded: Arc::new(Mutex::new(Vec::new())),
            pr_head_sha: Arc::new(Mutex::new(FEATURE_HEAD_SHA_1.to_string())),
            merge_call_count: Arc::new(Mutex::new(0)),
        };

        let mock_app = Router::new()
            .route(
                "/app/installations/{inst_id}/access_tokens",
                post(mock_access_tokens),
            )
            .route(
                "/app-manifests/{code}/conversions",
                post(mock_manifest_conversion),
            )
            .route("/repos/{owner}/{repo}", get(mock_get_repo))
            .route(
                "/repos/{owner}/{repo}/git/ref/{*ref_tail}",
                get(mock_get_ref),
            )
            .route("/repos/{owner}/{repo}/git/refs", post(mock_create_ref))
            .route("/repos/{owner}/{repo}/pulls", post(mock_create_pr))
            .route("/repos/{owner}/{repo}/pulls/{pr_num}", get(mock_get_pr))
            .route(
                "/repos/{owner}/{repo}/pulls/{pr_num}/merge",
                put(mock_merge_pr),
            )
            .route("/{owner}/{repo_git}/info/refs", get(mock_git_info_refs))
            .route(
                "/{owner}/{repo_git}/git-upload-pack",
                post(mock_git_upload_pack),
            )
            .route(
                "/{owner}/{repo_git}/git-receive-pack",
                post(mock_git_receive_pack),
            )
            .layer(DefaultBodyLimit::disable())
            .with_state(mock_state.clone());

        let mock_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let mock_addr: SocketAddr = mock_listener.local_addr().unwrap();
        let mock_handle = tokio::spawn(async move {
            let _ = axum::serve(mock_listener, mock_app).await;
        });
        let mock_url = format!("http://{mock_addr}");

        let temp_dir = std::env::temp_dir().join(format!("grantgate-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&temp_dir).expect("create temp dir");
        let sqlite_path = temp_dir.join("grantgate.db");
        let secret_dir = temp_dir.join("secrets");

        let config = PolicyConfig {
            version: 1,
            server: ServerConfig {
                bind_addr: "127.0.0.1".into(),
                port: 0,
                max_git_body_bytes,
                max_git_pktline_header_bytes,
                max_git_ref_updates,
                allow_non_loopback_bind: false,
            },
            github: GitHubConfig {
                allowed_repo: ALLOWED_REPO.into(),
                api_base_url: mock_url.clone(),
                git_base_url: mock_url,
            },
            git_policy: GitPolicyConfig {
                allow_read: true,
                protected_refs: vec!["refs/heads/main".into()],
                allowed_branch_prefixes: vec!["refs/heads/feature/".into()],
                allow_force_push: false,
                allow_branch_delete: false,
            },
            mcp_policy: McpPolicyConfig {
                allowed_tools: vec![
                    "read_repo".into(),
                    "create_branch".into(),
                    "open_pr".into(),
                    "merge_pr".into(),
                ],
                approval_required_tools: vec!["merge_pr".into()],
                allowed_pr_base_branches: vec!["main".into()],
            },
            approval: ApprovalConfig {
                ttl_seconds: approval_ttl_seconds,
                progress_interval_seconds: 1,
            },
            agents: AgentsConfig {
                allowed_types: vec!["codex".into(), "claude-code".into()],
            },
            storage: StorageConfig {
                sqlite_path: sqlite_path.to_string_lossy().into_owned(),
                secret_store_mode: SecretStoreMode::File,
                secret_file_dir: secret_dir.to_string_lossy().into_owned(),
            },
        };

        let state = GatewayState::from_config(config).expect("init gateway state");
        state
            .github_app
            .save_installation(
                12345,
                "grantgate-test-app",
                98765,
                ALLOWED_REPO,
                SecretString::new(priv_pem.clone()),
            )
            .await
            .expect("save mock installation");

        let codex_session = state
            .sessions
            .create_session(AgentType::Codex, "Codex Sandbox", ALLOWED_REPO)
            .expect("create codex session");

        let (gw_addr, gateway_handle) = start_server(state.clone()).await.expect("start gateway");
        Self {
            temp_dir,
            gateway_url: format!("http://{gw_addr}"),
            state,
            mock: mock_state,
            codex_session,
            client: reqwest::Client::new(),
            gateway_handle,
            mock_handle,
        }
    }

    pub async fn mcp_call(&self, token: &str, name: &str, arguments: Value) -> (u16, Value) {
        let resp = self
            .client
            .post(format!("{}/mcp", self.gateway_url))
            .bearer_auth(token)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": name,
                    "arguments": arguments
                }
            }))
            .send()
            .await
            .expect("send mcp call");
        let status = resp.status().as_u16();
        let body: Value = resp.json().await.expect("json rpc body");
        (status, body)
    }

    pub async fn mcp_request(&self, token: &str, method: &str, params: Value) -> (u16, Value) {
        let resp = self
            .client
            .post(format!("{}/mcp", self.gateway_url))
            .bearer_auth(token)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": method,
                "params": params
            }))
            .send()
            .await
            .expect("send mcp request");
        let status = resp.status().as_u16();
        let body: Value = resp.json().await.expect("json rpc body");
        (status, body)
    }

    pub fn git_basic_auth(token: &str) -> String {
        format!("Basic {}", BASE64.encode(format!("agent:{token}")))
    }

    pub fn assert_chain_valid(&self) {
        let res = self.state.audit.verify_chain().expect("verify audit chain");
        assert!(res.valid, "audit hash chain broken: {:?}", res);
    }
}

impl Drop for TestHarness {
    fn drop(&mut self) {
        self.gateway_handle.abort();
        self.mock_handle.abort();
        let _ = std::fs::remove_dir_all(&self.temp_dir);
    }
}
