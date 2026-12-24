//! `lumvar mcp`: a Model Context Protocol server over stdio, so coding agents
//! can check, audit, plan and run Lumvar without parsing terminal output.
//! Messages are newline-delimited JSON-RPC 2.0. Nothing else may be written to stdout.

use crate::core::{audit_json, check_json, plan_json, run_sim_json_with, FixtureSet, GUIDE};
use crate::policy::{load_policy, PolicyArgs};
use lumvar_syntax::codes::{lookup, CODES};
use lumvar_syntax::Source;
use serde_json::{json, Value};
use std::io::{BufRead, Write};

const PROTOCOLS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

fn source_schema(extra: Value) -> Value {
    let mut props = json!({
        "path": {"type": "string", "description": "Path to a .lum file, relative to the server's working directory (the project root)."},
        "source": {"type": "string", "description": "Lumvar source text. Use this instead of `path` to check code that is not saved yet."}
    });
    if let (Some(p), Some(e)) = (props.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            p.insert(k.clone(), v.clone());
        }
    }
    json!({"type": "object", "properties": props})
}

fn tools() -> Value {
    json!([
        {
            "name": "lumvar_check",
            "title": "Check a Lumvar program",
            "description": "Type-check a Lumvar program, run the prompt-injection (information-flow) checks and the KV-cache planner. Returns {ok, diagnostics[{code, message, line, column, notes, explain}], functions, plans}. Call after every edit and fix every diagnostic.",
            "inputSchema": source_schema(json!({})),
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "lumvar_audit",
            "title": "Security audit",
            "description": "Information-flow certificate: which untrusted or secret tool outputs can reach which @privileged or @egress tool calls, and how many bits `endorse` admits. ok=false means a prompt-injection or data-leak path exists.",
            "inputSchema": source_schema(json!({"entry": {"type": "string", "description": "Audit only this function (default: every entry function)."}})),
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "lumvar_plan",
            "title": "Static plan",
            "description": "Proven worst-case peak KV-cache memory, prefill and decode tokens, prefix sharing and splice costs for each function with a @budget (and main).",
            "inputSchema": source_schema(json!({"entry": {"type": "string", "description": "Plan only this function."}})),
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "lumvar_run",
            "title": "Run on the simulator",
            "description": "Run a program on the deterministic `sim` engine (placeholder text, exact memory accounting, no network). Returns printed output, tool calls, and measured vs planned memory and tokens.",
            "inputSchema": source_schema(json!({
                "entry": {"type": "string", "description": "Function to run (default main)."},
                "args": {"type": "object", "additionalProperties": {"type": "string"}, "description": "Entry arguments by name, as strings."},
                "fixtures": {"type": "object", "description": "Optional scripted tool outputs (`tools`) and `gen` responses (`gens`)."},
                "adversarial": {"type": "boolean", "description": "Append a prompt-injection test payload to every untrusted string tool output."}
            })),
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "lumvar_explain",
            "title": "Explain a diagnostic",
            "description": "Explain a Lumvar diagnostic code (for example L0101 or L0400) with an example. Without a code, list all codes.",
            "inputSchema": {"type": "object", "properties": {"code": {"type": "string"}}},
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "lumvar_guide",
            "title": "Language guide",
            "description": "The complete compact Lumvar language guide for agents (syntax, types, linearity, prompt-injection rules, budgets, idioms, common errors). Read it before writing Lumvar.",
            "inputSchema": {"type": "object", "properties": {}},
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        }
    ])
}

fn load_source(args: &Value) -> Result<Source, String> {
    let path = args.get("path").and_then(|v| v.as_str());
    if let Some(s) = args.get("source").and_then(|v| v.as_str()) {
        // When both `source` and `path` are provided, use `path` for policy discovery
        // while checking the unsaved buffer contents.
        return Ok(Source::new(path.unwrap_or("input.lum"), s));
    }
    if let Some(p) = path {
        let text = std::fs::read_to_string(p).map_err(|e| format!("cannot read {p}: {e}"))?;
        return Ok(Source::new(p, text));
    }
    Err("pass either `path` (a .lum file) or `source` (program text)".into())
}

fn text_result(text: String, is_error: bool) -> Value {
    json!({"content": [{"type": "text", "text": text}], "isError": is_error})
}

fn json_result(v: Value) -> Value {
    json!({"content": [{"type": "text", "text": serde_json::to_string_pretty(&v).unwrap()}], "structuredContent": v, "isError": false})
}

pub fn call_tool(name: &str, args: &Value) -> Value {
    let entry = args.get("entry").and_then(|v| v.as_str());
    match name {
        "lumvar_guide" => text_result(GUIDE.to_string(), false),
        "lumvar_explain" => match args.get("code").and_then(|v| v.as_str()) {
            Some(c) => match lookup(&c.trim().to_uppercase()) {
                Some(i) => text_result(format!("{}: {}\n\n{}\n\nExample:\n\n{}", i.code, i.title, i.explanation, i.example), false),
                None => text_result(format!("unknown code `{c}`"), true),
            },
            None => text_result(CODES.iter().map(|c| format!("{}  {}", c.code, c.title)).collect::<Vec<_>>().join("\n"), false),
        },
        "lumvar_check" | "lumvar_audit" | "lumvar_plan" | "lumvar_run" => {
            let src = match load_source(args) {
                Ok(s) => s,
                Err(e) => return text_result(e, true),
            };
            // The same lumvar.policy.toml files apply as on the command line: discovered from
            // the file's directory (or the server's working directory for `source`) upward.
            let pol_entry = if name == "lumvar_run" { Some(entry.unwrap_or("main")) } else { entry };
            let pol = match load_policy(std::path::Path::new(&src.name), &PolicyArgs::default(), pol_entry) {
                Ok(p) => p,
                Err(e) => return text_result(e, true),
            };
            match name {
                "lumvar_check" => json_result(check_json(&src, pol).0),
                "lumvar_audit" => json_result(audit_json(&src, entry, pol)),
                "lumvar_plan" => json_result(plan_json(&src, entry, &pol)),
                _ => {
                    let run_args: Vec<String> = args
                        .get("args")
                        .and_then(|v| v.as_object())
                        .map(|m| m.iter().map(|(k, v)| format!("{k}={}", v.as_str().map(|s| s.to_string()).unwrap_or_else(|| v.to_string()))).collect())
                        .unwrap_or_default();
                    let fixtures = match args.get("fixtures") {
                        Some(f) => match FixtureSet::from_json(f) {
                            Ok(fs) => Some(fs),
                            Err(e) => return text_result(e, true),
                        },
                        None => None,
                    };
                    let adversarial = args.get("adversarial").and_then(|v| v.as_bool()).unwrap_or(false);
                    json_result(run_sim_json_with(&src, entry.unwrap_or("main"), &run_args, &pol, fixtures.as_ref(), adversarial))
                }
            }
        }
        _ => text_result(format!("unknown tool `{name}`"), true),
    }
}

fn response(id: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn error(id: &Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// Handle one JSON-RPC message; `None` for notifications.
pub fn handle(msg: &Value) -> Option<Value> {
    let id = msg.get("id")?.clone();
    let method = msg.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = msg.get("params").cloned().unwrap_or(json!({}));
    Some(match method {
        "initialize" => {
            let asked = params.get("protocolVersion").and_then(|v| v.as_str()).unwrap_or(PROTOCOLS[1]);
            let version = if PROTOCOLS.contains(&asked) { asked } else { PROTOCOLS[1] };
            response(&id, json!({
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": false}, "resources": {"listChanged": false}},
                "serverInfo": {"name": "lumvar", "title": "Lumvar", "version": env!("CARGO_PKG_VERSION")},
                "instructions": "Lumvar is a language for LLM agents with compile-time prompt-injection safety and KV-cache budgets. Read lumvar_guide once, then after every edit call lumvar_check and fix all diagnostics; call lumvar_audit before finishing."
            }))
        }
        "ping" => response(&id, json!({})),
        "tools/list" => response(&id, json!({"tools": tools()})),
        "tools/call" => {
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            if !tools().as_array().unwrap().iter().any(|t| t["name"] == name) {
                error(&id, -32602, &format!("unknown tool `{name}`"))
            } else {
                response(&id, call_tool(name, &args))
            }
        }
        "resources/list" => response(&id, json!({"resources": [{"uri": "lumvar://guide", "name": "lumvar-guide", "title": "Lumvar language guide", "mimeType": "text/markdown", "description": "The compact Lumvar language guide for coding agents."}]})),
        "resources/read" => match params.get("uri").and_then(|v| v.as_str()) {
            Some("lumvar://guide") => response(&id, json!({"contents": [{"uri": "lumvar://guide", "mimeType": "text/markdown", "text": GUIDE}]})),
            _ => error(&id, -32002, "resource not found"),
        },
        "prompts/list" => response(&id, json!({"prompts": []})),
        _ => error(&id, -32601, &format!("method not found: {method}")),
    })
}

pub fn serve() -> Result<(), String> {
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(Value::Array(batch)) => {
                let rs: Vec<Value> = batch.iter().filter_map(handle).collect();
                if rs.is_empty() { None } else { Some(Value::Array(rs)) }
            }
            Ok(msg) => handle(&msg),
            Err(e) => Some(error(&Value::Null, -32700, &format!("parse error: {e}"))),
        };
        if let Some(r) = reply {
            writeln!(out, "{}", serde_json::to_string(&r).unwrap()).map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}
