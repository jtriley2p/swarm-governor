//! Single-agent `stdio` MCP proxy (`governor proxy --agent <id>`, §5.2):
//! Reads newline-delimited JSON-RPC 2.0 over stdin, delegates to [`SigningClient`],
//! and writes responses over stdout. Private keys stay strictly outside the LLM sandbox.

use std::sync::Arc;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tracing::debug;

use crate::client::SigningClient;
use crate::error::McpResult;
use crate::mcp::{JsonRpcRequest, JsonRpcResponse};

/// Run the newline-delimited JSON-RPC 2.0 bridge over arbitrary async reader/writer streams
/// (used by both `governor proxy` on stdio and unit tests).
pub async fn run_stdio_bridge<R, W>(
    client: Arc<SigningClient>,
    reader: R,
    mut writer: W,
) -> McpResult<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut lines = reader.lines();
    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                let err_resp = JsonRpcResponse::err(
                    serde_json::Value::Null,
                    -32700,
                    format!("JSON parse error: {e}"),
                    None,
                );
                let mut out = serde_json::to_string(&err_resp)?;
                out.push('\n');
                writer.write_all(out.as_bytes()).await?;
                writer.flush().await?;
                continue;
            }
        };

        let is_notification = req.id.is_none() || req.method.starts_with("notifications/");
        debug!(agent_id = %client.agent_id(), method = %req.method, "proxy forwarding MCP request");

        let resp = client.handle_jsonrpc(req).await;
        if !is_notification {
            let mut out = serde_json::to_string(&resp)?;
            out.push('\n');
            writer.write_all(out.as_bytes()).await?;
            writer.flush().await?;
        }
    }
    Ok(())
}

/// Run `governor proxy` on process stdin/stdout.
pub async fn run_stdio_proxy(client: Arc<SigningClient>) -> McpResult<()> {
    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    run_stdio_bridge(client, stdin, stdout).await
}
