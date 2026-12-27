//! Thin Tauri 2 IPC bridge for `grantgate-desktop`.
//!
//! All policy, session, approval, audit, and GitHub App Manifest logic lives inside
//! `grantgate-core::desktop::DesktopController`. None of these control-plane commands
//! are exposed on the agent-accessible HTTP gateway.

use grantgate_core::{
    launcher::{self, Discovery, Report},
    session::AgentType,
};
use std::process::Command;

use grantgate_core::approval::ApprovalStatus;
use grantgate_core::audit::ChainVerificationResult;
use grantgate_core::desktop::{
    ApprovalCardDto, AuditEventDto, CreatedSessionDto, DesktopController, GatewayInfoDto,
    GitHubSetupStatusDto, ManifestFlowStartDto, SessionSummaryDto,
};
use tauri::{AppHandle, Emitter, Manager, State};

struct DesktopAppState {
    controller: DesktopController,
    bind_url: String,
}

fn open_in_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(url).spawn();
    #[cfg(target_os = "linux")]
    let _ = Command::new("xdg-open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
}

#[tauri::command]
fn get_gateway_info(state: State<'_, DesktopAppState>) -> GatewayInfoDto {
    state.controller.gateway_info(&state.bind_url)
}

#[tauri::command]
fn list_pending_approvals(
    state: State<'_, DesktopAppState>,
) -> Result<Vec<ApprovalCardDto>, String> {
    state
        .controller
        .list_pending_approvals()
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn decide_approval(
    state: State<'_, DesktopAppState>,
    approval_id: String,
    approve: bool,
) -> Result<ApprovalCardDto, String> {
    state
        .controller
        .decide_approval(&approval_id, approve)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_sessions(state: State<'_, DesktopAppState>) -> Result<Vec<SessionSummaryDto>, String> {
    state.controller.list_sessions().map_err(|e| e.to_string())
}

#[tauri::command]
fn repositories(state: State<'_, DesktopAppState>) -> Result<Vec<String>, String> {
    state
        .controller
        .gateway()
        .repositories()
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn change_repository(
    state: State<'_, DesktopAppState>,
    repo: String,
    add: bool,
) -> Result<Vec<String>, String> {
    state
        .controller
        .gateway()
        .change_repository(&repo, add)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn discover_agents(state: State<'_, DesktopAppState>) -> Result<Discovery, String> {
    Ok(launcher::discover(&state.controller).await)
}

#[tauri::command]
async fn launch_agent(
    state: State<'_, DesktopAppState>,
    agent: AgentType,
    repo: String,
    isolated: bool,
    image_id: Option<String>,
    read_only: bool,
    task: String,
) -> Result<Report, String> {
    launcher::launch(
        &state.controller,
        agent,
        &repo,
        isolated,
        image_id.as_deref(),
        read_only,
        &task,
    )
    .await
}

#[tauri::command]
fn create_session(
    repo: Option<String>,
    state: State<'_, DesktopAppState>,
    agent_type: String,
    display_name: String,
) -> Result<CreatedSessionDto, String> {
    state
        .controller
        .create_session_for_repo(
            &agent_type,
            &display_name,
            repo.as_deref()
                .unwrap_or(state.controller.gateway().policy.allowed_repo()),
        )
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn revoke_session(state: State<'_, DesktopAppState>, session_id: String) -> Result<bool, String> {
    state
        .controller
        .revoke_session(&session_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_audit_events(
    state: State<'_, DesktopAppState>,
    limit: Option<usize>,
) -> Result<Vec<AuditEventDto>, String> {
    state
        .controller
        .list_audit_events(limit.unwrap_or(100))
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn verify_audit_chain(
    state: State<'_, DesktopAppState>,
) -> Result<ChainVerificationResult, String> {
    state
        .controller
        .verify_audit_chain()
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_github_setup_status(
    state: State<'_, DesktopAppState>,
) -> Result<GitHubSetupStatusDto, String> {
    state
        .controller
        .get_github_setup_status()
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn start_github_app_manifest(
    state: State<'_, DesktopAppState>,
    app_name: Option<String>,
) -> Result<ManifestFlowStartDto, String> {
    let start = state
        .controller
        .start_github_app_manifest(app_name, None)
        .await
        .map_err(|e| e.to_string())?;
    open_in_browser(&start.start_url);
    Ok(start)
}

#[tauri::command]
async fn set_github_installation_id(
    state: State<'_, DesktopAppState>,
    installation_id: i64,
) -> Result<GitHubSetupStatusDto, String> {
    state
        .controller
        .set_github_installation_id(installation_id)
        .await
        .map_err(|e| e.to_string())
}

fn spawn_event_relays(handle: AppHandle, controller: DesktopController) {
    let approval_handle = handle.clone();
    let mut approval_rx = controller.subscribe_approvals();
    tauri::async_runtime::spawn(async move {
        while let Ok(note) = approval_rx.recv().await {
            let _ = approval_handle.emit("grantgate://approval-updated", &note);
            if note.status == ApprovalStatus::Pending {
                if let Some(window) = approval_handle.get_webview_window("main") {
                    let _ = window.unminimize();
                    let _ = window.set_focus();
                }
            }
        }
    });

    let setup_handle = handle;
    let mut setup_rx = controller.subscribe_setup();
    tauri::async_runtime::spawn(async move {
        while let Ok(ev) = setup_rx.recv().await {
            let _ = setup_handle.emit("grantgate://setup-updated", &ev);
        }
    });
}

/// Installed apps must never pick up a policy from the shell's working directory.
/// An explicit GRANTGATE_CONFIG keeps the previous advanced-user behavior.
fn desktop_controller(
    app: &tauri::AppHandle,
) -> Result<DesktopController, Box<dyn std::error::Error>> {
    if cfg!(debug_assertions)
        || std::env::var("GRANTGATE_CONFIG").is_ok_and(|v| !v.trim().is_empty())
    {
        return Ok(DesktopController::from_default_or_env()?);
    }
    let cfg = installed_config(&app.path().app_config_dir()?)?;
    Ok(DesktopController::new(
        grantgate_core::server::GatewayState::from_config(cfg)?,
    ))
}

fn installed_config(
    root: &std::path::Path,
) -> Result<grantgate_core::config::PolicyConfig, Box<dyn std::error::Error>> {
    use std::io::{ErrorKind, Write};
    std::fs::create_dir_all(root.join("data"))?;
    let policy = root.join("policy.toml");
    match std::fs::File::create_new(&policy) {
        Ok(mut f) => f.write_all(include_bytes!("../../../../policy.example.toml"))?,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e.into()),
    }
    let mut cfg = grantgate_core::config::PolicyConfig::from_file(&policy)?;
    for loc in [
        &mut cfg.storage.sqlite_path,
        &mut cfg.storage.secret_file_dir,
    ] {
        *loc = root
            .join(&*loc)
            .into_os_string()
            .into_string()
            .map_err(|_| "Unsupported storage path")?;
    }
    Ok(cfg)
}

#[test]
fn installed_policy_survives_restart_and_invalid_edits_fail_closed() {
    let root = std::env::temp_dir().join(format!(
        "grantgate-policy-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&root).unwrap();
    let first = installed_config(&root).unwrap();
    assert!(std::path::Path::new(&first.storage.sqlite_path).starts_with(&root));
    let policy = root.join("policy.toml");
    let customized = std::fs::read_to_string(&policy)
        .unwrap()
        .replace("octo-org/grantgate-sandbox", "test/my-project");
    std::fs::write(&policy, customized).unwrap();
    assert_eq!(
        installed_config(&root).unwrap().github.allowed_repo,
        "test/my-project"
    );
    std::fs::write(&policy, "invalid").unwrap();
    assert!(installed_config(&root).is_err());
    std::fs::remove_file(policy).unwrap();
    std::fs::remove_dir(root.join("data")).unwrap();
    std::fs::remove_dir(root).unwrap();
}

pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let controller = desktop_controller(app.handle())?;
            let bind_url = format!(
                "http://{}:{}",
                controller.gateway().config.server.bind_addr,
                controller.gateway().config.server.port
            );

            let gw_state = controller.gateway().clone();
            // Fail closed if another process already owns the gateway port.
            tauri::async_runtime::block_on(grantgate_core::server::start_server(gw_state))?;

            spawn_event_relays(app.handle().clone(), controller.clone());

            app.manage(DesktopAppState {
                controller,
                bind_url,
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            repositories,
            change_repository,
            discover_agents,
            launch_agent,
            get_gateway_info,
            list_pending_approvals,
            decide_approval,
            list_sessions,
            create_session,
            revoke_session,
            list_audit_events,
            verify_audit_chain,
            get_github_setup_status,
            start_github_app_manifest,
            set_github_installation_id
        ])
        .run(tauri::generate_context!())
        .expect("error while running GrantGate desktop application");
}
