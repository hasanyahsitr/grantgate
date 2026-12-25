//! CLI entry point and thin stdio MCP bridge for `grantgate`.
//!
//! Subcommands:
//! - `serve [--config <path>]`: start the local `127.0.0.1` security gateway
//! - `mcp-bridge --url <url>`: bridge stdio MCP (Codex / Claude Code) to `POST /mcp`
//! - `verify-audit [--config <path>]`: validate the SQLite hash-chain audit log

use std::env;
use std::process::ExitCode;

use grantgate_core::config::PolicyConfig;
use grantgate_core::server::{build_router, GatewayState};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

fn parse_flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|pair| pair[0] == flag)
        .map(|pair| pair[1].clone())
}

async fn cmd_serve(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let config_path = parse_flag_value(args, "--config")
        .unwrap_or_else(|| "policy.example.toml".to_string());
    let config = PolicyConfig::from_file(&config_path)?;
    let bind_addr = format!("{}:{}", config.server.bind_addr, config.server.port);
    let state = GatewayState::from_config(config)?;
    let listener = TcpListener::bind(&bind_addr).await?;
    tracing::info!("grantgate listening on http://{}", listener.local_addr()?);
    let app = build_router(state);
    axum::serve(listener, app).await?;
    Ok(())
}

async fn cmd_verify_audit(args: &[String]) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let config_path = parse_flag_value(args, "--config")
        .unwrap_or_else(|| "policy.example.toml".to_string());
    let config = PolicyConfig::from_file(&config_path)?;
    let state = GatewayState::from_config(config)?;
    let result = state.audit.verify_chain()?;
    println!("{}", serde_json::to_string_pretty(&result)?);
    if result.valid {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
    }
}

async fn cmd_mcp_bridge(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let url = parse_flag_value(args, "--url")
        .unwrap_or_else(|| "http://127.0.0.1:18420/mcp".to_string());
    let token = env::var("GRANTGATE_SESSION_TOKEN")
        .map_err(|_| "GRANTGATE_SESSION_TOKEN environment variable is required")?;

    let client = reqwest::Client::new();
    let stdin = BufReader::new(tokio::io::stdin());
    let mut lines = stdin.lines();
    let mut stdout = tokio::io::stdout();

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = client
            .post(&url)
            .bearer_auth(&token)
            .header("Content-Type", "application/json")
            .body(trimmed.to_string())
            .send()
            .await?;

        let status = resp.status();
        let body = resp.text().await?;
        if !body.trim().is_empty() {
            stdout.write_all(body.trim().as_bytes()).await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
        } else if status.is_client_error() || status.is_server_error() {
            let err_json = serde_json::json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32000, "message": format!("gateway HTTP {}", status.as_u16()) }
            });
            stdout.write_all(err_json.to_string().as_bytes()).await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        eprintln!("Usage: grantgate-cli <serve|mcp-bridge|verify-audit> [options]");
        return ExitCode::from(2);
    };

    let res: Result<ExitCode, Box<dyn std::error::Error>> = match cmd {
        "serve" => cmd_serve(&args[1..]).await.map(|()| ExitCode::SUCCESS),
        "mcp-bridge" => cmd_mcp_bridge(&args[1..]).await.map(|()| ExitCode::SUCCESS),
        "verify-audit" => cmd_verify_audit(&args[1..]).await,
        other => {
            eprintln!("Unknown subcommand '{other}'. Expected serve, mcp-bridge, or verify-audit.");
            return ExitCode::from(2);
        }
    };

    match res {
        Ok(code) => code,
        Err(err) => {
            eprintln!("grantgate-cli error: {err}");
            ExitCode::from(1)
        }
    }
}
