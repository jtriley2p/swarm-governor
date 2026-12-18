//! Single-agent `stdio` MCP signing proxy (`governor proxy --agent <id>`).
//!
//! Reads size-bounded ([`MAX_PROXY_FRAME_BYTES`]) newline-delimited JSON-RPC 2.0 frames over
//! `stdin`, forwards them through [`SigningClient`] via [`run_stdio_bridge`] / [`run_stdio_proxy`],
//! and writes responses to `stdout` while keeping private keys outside the agent sandbox.

use std::sync::Arc;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tracing::debug;

use crate::client::SigningClient;
use crate::error::{McpError, McpResult};
use crate::mcp::{JsonRpcRequest, JsonRpcResponse};

/// Maximum allowed bytes for a single newline-delimited JSON-RPC frame in `run_stdio_bridge`.
/// Prevents unbounded memory allocation / OOM from compromised containers sending newline-free streams.
pub const MAX_PROXY_FRAME_BYTES: usize = 2 * 1024 * 1024;

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> McpResult<Option<String>> {
    let mut line_buf = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if line_buf.is_empty() {
                return Ok(None);
            }
            let s = String::from_utf8(line_buf)
                .map_err(|e| McpError::Protocol(format!("invalid UTF-8 in MCP frame: {e}")))?;
            return Ok(Some(s));
        }

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            if line_buf.len().saturating_add(nl_pos) > max_bytes {
                let to_consume = nl_pos + 1;
                reader.consume(to_consume);
                return Err(McpError::Protocol(format!(
                    "MCP JSON-RPC frame exceeds maximum size of {max_bytes} bytes"
                )));
            }
            line_buf.extend_from_slice(&available[..nl_pos]);
            reader.consume(nl_pos + 1);
            if line_buf.last() == Some(&b'\r') {
                line_buf.pop();
            }
            let s = String::from_utf8(line_buf)
                .map_err(|e| McpError::Protocol(format!("invalid UTF-8 in MCP frame: {e}")))?;
            return Ok(Some(s));
        }

        let chunk_len = available.len();
        if line_buf.len().saturating_add(chunk_len) > max_bytes {
            return Err(McpError::Protocol(format!(
                "MCP JSON-RPC frame exceeds maximum size of {max_bytes} bytes"
            )));
        }
        line_buf.extend_from_slice(available);
        reader.consume(chunk_len);
    }
}

/// Run the newline-delimited JSON-RPC 2.0 bridge over arbitrary async reader/writer streams
/// (used by both `governor proxy` on stdio and unit tests).
pub async fn run_stdio_bridge<R, W>(
    client: Arc<SigningClient>,
    mut reader: R,
    mut writer: W,
) -> McpResult<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let line = match read_bounded_line(&mut reader, MAX_PROXY_FRAME_BYTES).await {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(e) => {
                let err_resp =
                    JsonRpcResponse::err(serde_json::Value::Null, -32600, e.to_string(), None);
                if let Ok(mut out) = serde_json::to_string(&err_resp) {
                    out.push('\n');
                    let _ = writer.write_all(out.as_bytes()).await;
                    let _ = writer.flush().await;
                }
                return Err(e);
            }
        };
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
