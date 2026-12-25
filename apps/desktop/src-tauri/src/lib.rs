//! Thin Tauri 2 IPC bridge for `agentgate-desktop`.
//!
//! All policy, session, approval, audit, and GitHub App Manifest logic lives inside
//! `agentgate-core::desktop::DesktopController`. None of these control-plane commands
//! are exposed on the agent-accessible HTTP gateway.

use std::process::Command;

use agentgate_core::approval::ApprovalStatus;
use agentgate_core::audit::ChainVerificationResult;
use agentgate_core::desktop::{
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
fn create_session(
    state: State<'_, DesktopAppState>,
    agent_type: String,
    display_name: String,
) -> Result<CreatedSessionDto, String> {
    state
        .controller
        .create_session(&agent_type, &display_name)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn revoke_session(
    state: State<'_, DesktopAppState>,
    session_id: String,
) -> Result<bool, String> {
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
            let _ = approval_handle.emit("agentgate://approval-updated", &note);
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
            let _ = setup_handle.emit("agentgate://setup-updated", &ev);
        }
    });
}

pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let controller = DesktopController::from_default_or_env()
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error>)?;
            let bind_url = format!(
                "http://{}:{}",
                controller.gateway().config.server.bind_addr,
                controller.gateway().config.server.port
            );

            let gw_state = controller.gateway().clone();
            tauri::async_runtime::spawn(async move {
                if let Err(err) = agentgate_core::server::start_server(gw_state).await {
                    eprintln!("agentgate gateway failed to start: {err}");
                }
            });

            spawn_event_relays(app.handle().clone(), controller.clone());

            app.manage(DesktopAppState {
                controller,
                bind_url,
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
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
        .expect("error while running AgentGate desktop application");
}
