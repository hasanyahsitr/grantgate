//! Shared stdio bridge for the CLI and temporary desktop connectors.
use std::env;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

pub async fn bridge(url: String) -> Result<(), Box<dyn std::error::Error>> {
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

pub fn desktop_bridge() -> bool {
    if env::args().nth(1).as_deref() != Some("--grantgate-stdio") {
        return false;
    }
    let Ok(port) = env::var("GRANTGATE_PORT")
        .unwrap_or_default()
        .parse::<u16>()
    else {
        return true;
    };
    if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        let _ = rt.block_on(bridge(format!("http://127.0.0.1:{port}/mcp")));
    }
    true
}
