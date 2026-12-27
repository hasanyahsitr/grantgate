//! Explicit, read-only smoke test for a configured private sandbox.
use grantgate_core::{
    config::PolicyConfig,
    desktop::DesktopController,
    launcher::{discover, launch},
    server::{start_server, GatewayState},
    session::AgentType,
};
fn main() {
    if grantgate_core::bridge::desktop_bridge() {
        return;
    }
    tokio::runtime::Runtime::new().unwrap().block_on(check());
}
async fn check() {
    let mut cfg =
        PolicyConfig::from_file(std::env::var("GRANTGATE_CONFIG").expect("provide policy path"))
            .unwrap();
    cfg.server.port = 18421;
    let state = GatewayState::from_config(cfg).unwrap();
    let repo = state.policy.allowed_repo().to_string();
    let (_, handle) = start_server(state.clone()).await.unwrap();
    let ctl = DesktopController::new(state);
    let discovery = discover(&ctl).await;
    println!("{}", serde_json::to_string(&discovery).unwrap());
    let args: Vec<_> = std::env::args().collect();
    if args.len() == 1 {
        return;
    }
    assert_eq!(args[1], repo);
    let agent = match args[2].as_str() {
        "--local-antigravity" => AgentType::Antigravity,
        "--docker-copy-codex-auth" => AgentType::Codex,
        _ => panic!("unknown mode"),
    };
    let result=launch(&ctl,agent,&repo,agent==AgentType::Codex,discovery.image_id.as_deref(),true,"Only return the full_name, private flag and default_branch from read_repo metadata. No path, no writes.").await;
    for e in ctl.list_audit_events(9).unwrap() {
        println!(
            "{} {} {} {} {}",
            e.seq, e.action, e.decision, e.reason, e.verification_status
        );
    }
    let audit = ctl.verify_audit_chain().unwrap();
    println!("valid={} count={}", audit.valid, audit.checked_events);
    handle.abort();
    assert!(audit.valid);
    let report = result.unwrap();
    println!("{}", serde_json::to_string(&report).unwrap());
}
