//! Minimal MCP (Model Context Protocol) client supporting stdio and Streamable
//! HTTP transports, so Lumvar agents can invoke existing MCP tool servers as
//! statically checked Lumvar `tool`s. Zero extra dependencies beyond `ureq` and
//! `serde_json`.

use serde_json::{json, Map, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::Duration;

const MCP_PROTOCOL: &str = "2025-06-18";

#[derive(Clone, Debug, Default)]
pub struct McpAnnotations {
    pub read_only: Option<bool>,
    pub destructive: Option<bool>,
    pub open_world: Option<bool>,
}

#[derive(Clone, Debug)]
pub struct McpToolInfo {
    pub name: String,
    pub description: Option<String>,
    pub input_schema: Value,
    pub output_schema: Option<Value>,
    pub annotations: McpAnnotations,
}

/// Convert an arbitrary MCP tool name (e.g. `github/create-issue`) into a valid
/// Lumvar identifier (`github_create_issue`).
pub fn sanitize_tool_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        out.insert(0, '_');
    }
    out
}

enum Transport {
    Stdio {
        child: Child,
        stdin: ChildStdin,
        stdout: BufReader<ChildStdout>,
    },
    Http {
        agent: ureq::Agent,
        url: String,
        bearer: Option<String>,
        session_id: Option<String>,
        timeout: Duration,
    },
}

impl Drop for Transport {
    fn drop(&mut self) {
        if let Transport::Stdio { child, .. } = self {
            crate::interp::kill_tree(child);
        }
    }
}

pub struct McpClient {
    transport: Transport,
    next_id: u64,
}

impl McpClient {
    /// Launch a long-lived MCP server subprocess over stdio and perform the
    /// `initialize` handshake. Killed cleanly when dropped.
    pub fn connect_stdio(cmd: &str, timeout: Duration) -> Result<Self, String> {
        let mut c = if cfg!(windows) {
            let mut c = Command::new("cmd");
            c.args(["/C", cmd]);
            c
        } else {
            let mut c = Command::new("sh");
            c.args(["-c", cmd]);
            c
        };
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            c.process_group(0);
        }
        let mut child = c
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("cannot start MCP server `{cmd}`: {e}"))?;
        let stdin = child.stdin.take().ok_or("MCP stdin pipe missing")?;
        let stdout = BufReader::new(child.stdout.take().ok_or("MCP stdout pipe missing")?);
        let _ = timeout;
        let mut client = McpClient {
            transport: Transport::Stdio { child, stdin, stdout },
            next_id: 1,
        };
        client.handshake()?;
        Ok(client)
    }

    /// Connect to a Streamable HTTP MCP server and perform the `initialize`
    /// handshake. Supports both `application/json` and `text/event-stream` replies.
    pub fn connect_http(url: &str, bearer: Option<String>, timeout: Duration) -> Result<Self, String> {
        let agent = ureq::Agent::config_builder().http_status_as_error(false).build().new_agent();
        let mut client = McpClient {
            transport: Transport::Http {
                agent,
                url: url.to_string(),
                bearer,
                session_id: None,
                timeout,
            },
            next_id: 1,
        };
        client.handshake()?;
        Ok(client)
    }

    fn handshake(&mut self) -> Result<(), String> {
        let _ = self.request(
            "initialize",
            json!({
                "protocolVersion": MCP_PROTOCOL,
                "capabilities": {},
                "clientInfo": {"name": "lumvar", "version": env!("CARGO_PKG_VERSION")}
            }),
        )?;
        self.notify("notifications/initialized", json!({}))
    }

    fn notify(&mut self, method: &str, params: Value) -> Result<(), String> {
        let msg = json!({"jsonrpc": "2.0", "method": method, "params": params});
        match &mut self.transport {
            Transport::Stdio { stdin, .. } => {
                writeln!(stdin, "{}", serde_json::to_string(&msg).unwrap()).map_err(|e| format!("MCP write failed: {e}"))?;
                stdin.flush().map_err(|e| format!("MCP flush failed: {e}"))?;
                Ok(())
            }
            Transport::Http { agent, url, bearer, session_id, timeout } => {
                let mut req = agent
                    .post(url.as_str())
                    .config()
                    .timeout_global(Some(*timeout))
                    .build()
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json, text/event-stream");
                if let Some(tok) = bearer {
                    req = req.header("Authorization", &format!("Bearer {tok}"));
                }
                if let Some(sid) = session_id {
                    req = req.header("Mcp-Session-Id", sid.as_str());
                }
                let _ = req.send_json(&msg).map_err(|e| format!("MCP notify `{method}` failed: {e}"))?;
                Ok(())
            }
        }
    }

    pub fn request(&mut self, method: &str, params: Value) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;
        let msg = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let reply = match &mut self.transport {
            Transport::Stdio { stdin, stdout, .. } => {
                writeln!(stdin, "{}", serde_json::to_string(&msg).unwrap()).map_err(|e| format!("MCP write failed: {e}"))?;
                stdin.flush().map_err(|e| format!("MCP flush failed: {e}"))?;
                let mut line = String::new();
                loop {
                    line.clear();
                    let n = stdout.read_line(&mut line).map_err(|e| format!("MCP read failed: {e}"))?;
                    if n == 0 {
                        return Err(format!("MCP server closed stdout while awaiting `{method}` (id {id})"));
                    }
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let v: Value = serde_json::from_str(trimmed).map_err(|e| format!("invalid JSON from MCP server: {e}"))?;
                    if v.get("id").and_then(|x| x.as_u64()) == Some(id) {
                        break v;
                    }
                }
            }
            Transport::Http { agent, url, bearer, session_id, timeout } => {
                let mut req = agent
                    .post(url.as_str())
                    .config()
                    .timeout_global(Some(*timeout))
                    .build()
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json, text/event-stream");
                if let Some(tok) = bearer {
                    req = req.header("Authorization", &format!("Bearer {tok}"));
                }
                if let Some(sid) = session_id {
                    req = req.header("Mcp-Session-Id", sid.as_str());
                }
                let mut resp = req.send_json(&msg).map_err(|e| format!("MCP HTTP request `{method}` failed: {e}"))?;
                let status = resp.status();
                if let Some(sid) = resp.headers().get("mcp-session-id").and_then(|h| h.to_str().ok()) {
                    *session_id = Some(sid.to_string());
                }
                let ct = resp
                    .headers()
                    .get("content-type")
                    .and_then(|h| h.to_str().ok())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let body = resp.body_mut().read_to_string().map_err(|e| format!("MCP HTTP body read failed: {e}"))?;
                if !status.is_success() {
                    return Err(format!("MCP server returned {status}: {}", body.chars().take(300).collect::<String>()));
                }
                parse_http_jsonrpc(&ct, &body, id)?
            }
        };
        if let Some(err) = reply.get("error") {
            let m = err.get("message").and_then(|x| x.as_str()).unwrap_or("unknown MCP error");
            return Err(format!("MCP `{method}` error: {m}"));
        }
        Ok(reply.get("result").cloned().unwrap_or(Value::Null))
    }

    pub fn list_tools(&mut self) -> Result<Vec<McpToolInfo>, String> {
        let mut out = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let params = match &cursor {
                Some(c) => json!({"cursor": c}),
                None => json!({}),
            };
            let res = self.request("tools/list", params)?;
            if let Some(arr) = res.get("tools").and_then(|v| v.as_array()) {
                for t in arr {
                    let Some(name) = t.get("name").and_then(|x| x.as_str()) else { continue };
                    let ann = t.get("annotations");
                    out.push(McpToolInfo {
                        name: name.to_string(),
                        description: t.get("description").and_then(|x| x.as_str()).map(str::to_string),
                        input_schema: t.get("inputSchema").cloned().unwrap_or_else(|| json!({"type": "object", "properties": {}})),
                        output_schema: t.get("outputSchema").cloned(),
                        annotations: McpAnnotations {
                            read_only: ann.and_then(|a| a.get("readOnlyHint")).and_then(|x| x.as_bool()),
                            destructive: ann.and_then(|a| a.get("destructiveHint")).and_then(|x| x.as_bool()),
                            open_world: ann.and_then(|a| a.get("openWorldHint")).and_then(|x| x.as_bool()),
                        },
                    });
                }
            }
            match res.get("nextCursor").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                Some(c) => cursor = Some(c.to_string()),
                None => break,
            }
        }
        Ok(out)
    }

    pub fn call_tool(&mut self, name: &str, args: &Map<String, Value>) -> Result<String, String> {
        let res = self.request("tools/call", json!({"name": name, "arguments": args}))?;
        let text = res
            .get("content")
            .and_then(|v| v.as_array())
            .map(|items| {
                items
                    .iter()
                    .filter_map(|i| i.get("text").and_then(|t| t.as_str()))
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default();
        if res.get("isError").and_then(|v| v.as_bool()).unwrap_or(false) {
            return Err(if text.is_empty() { format!("MCP tool `{name}` returned an error") } else { text });
        }
        if let Some(sc) = res.get("structuredContent").filter(|v| !v.is_null()) {
            return Ok(serde_json::to_string(sc).unwrap());
        }
        Ok(text)
    }
}

fn parse_http_jsonrpc(content_type: &str, body: &str, id: u64) -> Result<Value, String> {
    if content_type.contains("text/event-stream") {
        let mut data_buf = Vec::new();
        for line in body.lines() {
            if let Some(rest) = line.strip_prefix("data:") {
                data_buf.push(rest.trim());
            } else if line.trim().is_empty() && !data_buf.is_empty() {
                let payload = data_buf.join("\n");
                data_buf.clear();
                if let Ok(v) = serde_json::from_str::<Value>(&payload) {
                    if v.get("id").and_then(|x| x.as_u64()) == Some(id) {
                        return Ok(v);
                    }
                }
            }
        }
        if !data_buf.is_empty() {
            let payload = data_buf.join("\n");
            if let Ok(v) = serde_json::from_str::<Value>(&payload) {
                if v.get("id").and_then(|x| x.as_u64()) == Some(id) {
                    return Ok(v);
                }
            }
        }
        Err(format!("MCP SSE stream contained no JSON-RPC response for id {id}"))
    } else {
        serde_json::from_str(body).map_err(|e| format!("invalid JSON from MCP server: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;

    #[test]
    fn sanitize_names() {
        assert_eq!(sanitize_tool_name("github/create-issue"), "github_create_issue");
        assert_eq!(sanitize_tool_name("123bad"), "_123bad");
        assert_eq!(sanitize_tool_name("read_email"), "read_email");
    }

    #[test]
    fn http_streamable_sse_and_json_work() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = format!("http://{}/mcp", l.local_addr().unwrap());
        std::thread::spawn(move || {
            for i in 0..4 {
                let (mut s, _) = l.accept().unwrap();
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut len = 0usize;
                loop {
                    let mut line = String::new();
                    r.read_line(&mut line).unwrap();
                    if line.to_ascii_lowercase().starts_with("content-length:") {
                        len = line[15..].trim().parse().unwrap();
                    }
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                }
                let mut buf = vec![0; len];
                r.read_exact(&mut buf).unwrap();
                let req: Value = serde_json::from_slice(&buf).unwrap();
                let id = req.get("id").cloned().unwrap_or(Value::Null);
                let (ct, body) = match i {
                    0 => ("application/json", json!({"jsonrpc": "2.0", "id": id, "result": {"protocolVersion": MCP_PROTOCOL}}).to_string()),
                    1 => ("application/json", "{}".to_string()),
                    2 => {
                        let ev = json!({"jsonrpc": "2.0", "id": id, "result": {"tools": [{"name": "db/query", "inputSchema": {"type": "object", "properties": {"sql": {"type": "string"}}}, "annotations": {"readOnlyHint": true, "openWorldHint": false}}]}});
                        ("text/event-stream", format!("event: message\ndata: {ev}\n\n"))
                    }
                    _ => ("application/json", json!({"jsonrpc": "2.0", "id": id, "result": {"content": [{"type": "text", "text": "row1"}]}}).to_string()),
                };
                let head = format!("HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nMcp-Session-Id: sess-1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = write!(s, "{head}{body}");
            }
        });
        let mut client = McpClient::connect_http(&addr, Some("tok".into()), Duration::from_secs(5)).unwrap();
        let tools = client.list_tools().unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name, "db/query");
        assert_eq!(tools[0].annotations.read_only, Some(true));
        let mut args = Map::new();
        args.insert("sql".into(), json!("SELECT 1"));
        assert_eq!(client.call_tool("db/query", &args).unwrap(), "row1");
    }
}
