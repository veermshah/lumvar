//! Lightweight, zero-dependency Language Server Protocol (`lumvar lsp`) over stdio.
//!
//! Implements LSP `Content-Length` framing directly over stdin/stdout with:
//! - `textDocument/publishDiagnostics` (type, linearity, plan, policy, and IFC errors)
//! - `textDocument/hover` (inferred signatures, tool security labels, model egress/pricing, schemas, consts)
//! - `textDocument/formatting` (canonical 2-space formatting via `crate::fmt`)

use crate::fmt::format_source;
use crate::policy::{load_policy, PolicyArgs};
use lumvar_plan::plan_program;
use lumvar_syntax::diag::{Diagnostic, Severity};
use lumvar_syntax::Source;
use lumvar_types::flow::analyze_with;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

fn read_message(r: &mut impl BufRead) -> io::Result<Option<Value>> {
    let mut content_len: Option<usize> = None;
    let mut line = String::new();
    loop {
        line.clear();
        let n = r.read_line(&mut line)?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().ok();
            }
        }
    }
    let Some(len) = content_len else {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "missing Content-Length header"));
    };
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    let val: Value = serde_json::from_slice(&buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("invalid LSP JSON: {e}")))?;
    Ok(Some(val))
}

fn write_message(w: &mut impl Write, msg: &Value) -> io::Result<()> {
    let body = serde_json::to_vec(msg).unwrap();
    write!(w, "Content-Length: {}\r\n\r\n", body.len())?;
    w.write_all(&body)?;
    w.flush()
}

fn uri_to_path(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    // Minimal percent-decoding for common spaces/characters in paths.
    let mut out = Vec::with_capacity(rest.len());
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).ok().map(PathBuf::from)
}

fn span_to_range(src: &Source, start: usize, end: usize) -> Value {
    let (sl, sc) = src.line_col(start);
    let (el, ec) = src.line_col(end.max(start));
    json!({
        "start": { "line": sl, "character": sc },
        "end": { "line": el, "character": ec }
    })
}

fn diag_to_lsp(d: &Diagnostic, src: &Source) -> Option<Value> {
    // Skip diagnostics pointing into appended imported files so ranges stay valid in the open buffer.
    if d.span.start > src.text.len() {
        return None;
    }
    let severity = match d.severity {
        Severity::Error => 1,
        Severity::Warning => 2,
    };
    Some(json!({
        "range": span_to_range(src, d.span.start, d.span.end.min(src.text.len())),
        "severity": severity,
        "code": d.code,
        "source": "lumvar",
        "message": d.message,
    }))
}

fn resolve_opts(path: Option<&Path>) -> lumvar_types::policy::FlowOptions {
    let Some(p) = path else { return Default::default() };
    let args = PolicyArgs::default();
    load_policy(p, &args, None).map(|pi| pi.opts).unwrap_or_default()
}

fn analyze_buffer(uri: &str, text: &str) -> (Source, usize, Vec<Diagnostic>, Option<(lumvar_syntax::ast::Program, lumvar_types::Checked, lumvar_types::flow::FlowReport)>) {
    let path = uri_to_path(uri);
    let opts = resolve_opts(path.as_deref());
    let root_len = text.len();
    let root_src = Source::new(uri, text.to_string());
    // When saved on disk and the buffer contains `import "..."`, resolve imports from disk
    // while keeping root_len bound to the live open buffer length for diagnostics.
    let combined = if text.contains("import ") {
        path.as_deref()
            .and_then(|p| p.exists().then(|| crate::loader::load_source(p, uri.to_string()).ok()).flatten())
            .unwrap_or_else(|| root_src.clone())
    } else {
        root_src.clone()
    };
    match lumvar_types::frontend_with(&combined.text, &opts) {
        Ok((prog, ck, mut warns)) => {
            let (_, pdiags) = plan_program(&prog, &ck, &combined);
            warns.extend(pdiags);
            let (report, fdiags) = analyze_with(&prog, &ck, &opts);
            warns.extend(fdiags);
            (root_src, root_len, warns, Some((prog, ck, report)))
        }
        Err(diags) => {
            // Even when flow/type errors exist, still run type+flow best-effort so hover works on error lines.
            let analyzed = lumvar_syntax::parse(&combined.text).ok().map(|prog| {
                let (ck, _) = lumvar_types::check::check(&prog);
                let (report, _) = analyze_with(&prog, &ck, &opts);
                (prog, ck, report)
            });
            (root_src, root_len, diags, analyzed)
        }
    }
}

fn publish_diagnostics(w: &mut impl Write, uri: &str, text: &str) -> io::Result<()> {
    let (root_src, root_len, diags, _) = analyze_buffer(uri, text);
    let lsp_diags: Vec<Value> = diags
        .iter()
        .filter(|d| d.span.start <= root_len)
        .filter_map(|d| diag_to_lsp(d, &root_src))
        .collect();
    write_message(
        w,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": uri,
                "diagnostics": lsp_diags,
            }
        }),
    )
}

fn ident_at(text: &str, line: usize, character: usize) -> Option<String> {
    let line_text = text.lines().nth(line)?;
    let chars: Vec<char> = line_text.chars().collect();
    if chars.is_empty() {
        return None;
    }
    let idx = character.min(chars.len() - 1);
    let is_id = |c: char| c.is_ascii_alphanumeric() || c == '_';
    if !is_id(chars[idx]) {
        return None;
    }
    let mut start = idx;
    while start > 0 && is_id(chars[start - 1]) {
        start -= 1;
    }
    let mut end = idx + 1;
    while end < chars.len() && is_id(chars[end]) {
        end += 1;
    }
    Some(chars[start..end].iter().collect())
}

fn hover_markdown(name: &str, ck: &lumvar_types::Checked, report: &lumvar_types::flow::FlowReport) -> Option<String> {
    if let Some(f) = ck.fns.get(name) {
        let params: Vec<String> = f.sig.params.iter().map(|(p, t)| format!("{p}: {t}")).collect();
        let mut out = format!("```lumvar\nfn {name}({}) -> {}\n```", params.join(", "), f.sig.ret);
        let mut extras = Vec::new();
        if let Some(b) = f.budget.endorse_bits {
            extras.push(format!("endorse budget: {b} bits"));
        }
        if let Some(u) = f.budget.usd {
            extras.push(format!("usd budget: ${u:.4}"));
        }
        if let Some(p) = f.budget.prefill {
            extras.push(format!("prefill budget: {p} tok"));
        }
        if !extras.is_empty() {
            out.push_str("\n\n");
            out.push_str(&extras.join(" · "));
        }
        return Some(out);
    }
    if let Some(sig) = ck.tools.get(name) {
        let params: Vec<String> = sig.params.iter().map(|(p, t)| format!("{p}: {t}")).collect();
        let mut out = format!("```lumvar\ntool {name}({}) -> {}\n```", params.join(", "), sig.ret);
        if let Some(ti) = report.tools.iter().find(|t| t.name == name) {
            let mut tags = Vec::new();
            if ti.privileged.value {
                tags.push("@privileged");
            }
            if ti.egress.value {
                tags.push("@egress");
            }
            if ti.returns_untrusted.value {
                tags.push("returns @untrusted");
            } else {
                tags.push("returns @trusted");
            }
            if ti.returns_secret.value {
                tags.push("@secret");
            }
            out.push_str("\n\nSecurity: ");
            out.push_str(&tags.join(" · "));
        }
        return Some(out);
    }
    if let Some(m) = ck.models.get(name) {
        let mut out = format!("```lumvar\nmodel {name} = \"{}\"\n```", m.hf_id);
        let mut notes = Vec::new();
        if m.hosted {
            notes.push("hosted".to_string());
        }
        if m.egress {
            notes.push("@egress".to_string());
        }
        if let Some(i) = m.input_usd_per_mtok {
            notes.push(format!("input ${i}/MTok"));
        }
        if let Some(c) = m.cached_usd_per_mtok {
            notes.push(format!("cached ${c}/MTok"));
        }
        if let Some(o) = m.output_usd_per_mtok {
            notes.push(format!("output ${o}/MTok"));
        }
        if !notes.is_empty() {
            out.push_str("\n\n");
            out.push_str(&notes.join(" · "));
        }
        return Some(out);
    }
    if let Some(fields) = ck.schemas.get(name) {
        let fs: Vec<String> = fields.iter().map(|(k, t)| format!("  {k}: {t}")).collect();
        return Some(format!("```lumvar\nschema {name} {{\n{}\n}}\n```", fs.join(",\n")));
    }
    if let Some(c) = ck.consts.get(name) {
        return Some(format!("```lumvar\nconst {name} = {}\n```", c.as_f64()));
    }
    None
}

fn full_document_range(text: &str) -> Value {
    let lines: Vec<&str> = text.split('\n').collect();
    let end_line = lines.len().saturating_sub(1);
    let end_char = lines.last().map(|l| l.chars().count()).unwrap_or(0);
    json!({
        "start": { "line": 0, "character": 0 },
        "end": { "line": end_line, "character": end_char }
    })
}

/// Run the LSP server loop over stdin/stdout until `exit` or EOF.
pub fn serve() -> Result<(), String> {
    let stdin = io::stdin();
    let mut reader = io::BufReader::new(stdin.lock());
    let stdout = io::stdout();
    let mut writer = stdout.lock();
    let mut docs: HashMap<String, String> = HashMap::new();
    let mut shutdown = false;

    while let Some(msg) = read_message(&mut reader).map_err(|e| e.to_string())? {
        let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let id = msg.get("id").cloned();
        let params = msg.get("params").cloned().unwrap_or(Value::Null);

        match method {
            "initialize" => {
                if let Some(id) = id {
                    write_message(
                        &mut writer,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "capabilities": {
                                    "textDocumentSync": 1,
                                    "hoverProvider": true,
                                    "documentFormattingProvider": true
                                },
                                "serverInfo": {
                                    "name": "lumvar-lsp",
                                    "version": env!("CARGO_PKG_VERSION")
                                }
                            }
                        }),
                    )
                    .map_err(|e| e.to_string())?;
                }
            }
            "initialized" => {}
            "shutdown" => {
                shutdown = true;
                if let Some(id) = id {
                    write_message(&mut writer, &json!({ "jsonrpc": "2.0", "id": id, "result": Value::Null }))
                        .map_err(|e| e.to_string())?;
                }
            }
            "exit" => {
                if shutdown {
                    return Ok(());
                }
                return Ok(());
            }
            "textDocument/didOpen" => {
                if let (Some(uri), Some(text)) = (
                    params.pointer("/textDocument/uri").and_then(|v| v.as_str()),
                    params.pointer("/textDocument/text").and_then(|v| v.as_str()),
                ) {
                    docs.insert(uri.to_string(), text.to_string());
                    publish_diagnostics(&mut writer, uri, text).map_err(|e| e.to_string())?;
                }
            }
            "textDocument/didChange" => {
                if let (Some(uri), Some(text)) = (
                    params.pointer("/textDocument/uri").and_then(|v| v.as_str()),
                    params.pointer("/contentChanges/0/text").and_then(|v| v.as_str()),
                ) {
                    docs.insert(uri.to_string(), text.to_string());
                    publish_diagnostics(&mut writer, uri, text).map_err(|e| e.to_string())?;
                }
            }
            "textDocument/didSave" => {
                if let Some(uri) = params.pointer("/textDocument/uri").and_then(|v| v.as_str()) {
                    if let Some(text) = docs.get(uri).cloned() {
                        publish_diagnostics(&mut writer, uri, &text).map_err(|e| e.to_string())?;
                    }
                }
            }
            "textDocument/didClose" => {
                if let Some(uri) = params.pointer("/textDocument/uri").and_then(|v| v.as_str()) {
                    docs.remove(uri);
                    write_message(
                        &mut writer,
                        &json!({
                            "jsonrpc": "2.0",
                            "method": "textDocument/publishDiagnostics",
                            "params": { "uri": uri, "diagnostics": [] }
                        }),
                    )
                    .map_err(|e| e.to_string())?;
                }
            }
            "textDocument/hover" => {
                if let Some(id) = id {
                    let result = (|| {
                        let uri = params.pointer("/textDocument/uri").and_then(|v| v.as_str())?;
                        let line = params.pointer("/position/line").and_then(|v| v.as_u64())? as usize;
                        let ch = params.pointer("/position/character").and_then(|v| v.as_u64())? as usize;
                        let text = docs.get(uri)?;
                        let name = ident_at(text, line, ch)?;
                        let (_, _, _, analyzed) = analyze_buffer(uri, text);
                        let (_, ck, report) = analyzed?;
                        let md = hover_markdown(&name, &ck, &report)?;
                        Some(json!({
                            "contents": { "kind": "markdown", "value": md }
                        }))
                    })();
                    write_message(
                        &mut writer,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": result.unwrap_or(Value::Null)
                        }),
                    )
                    .map_err(|e| e.to_string())?;
                }
            }
            "textDocument/formatting" => {
                if let Some(id) = id {
                    let edits = params
                        .pointer("/textDocument/uri")
                        .and_then(|v| v.as_str())
                        .and_then(|uri| docs.get(uri))
                        .map(|text| {
                            let formatted = format_source(text);
                            if formatted == *text {
                                json!([])
                            } else {
                                json!([{
                                    "range": full_document_range(text),
                                    "newText": formatted
                                }])
                            }
                        })
                        .unwrap_or_else(|| json!([]));
                    write_message(
                        &mut writer,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": edits
                        }),
                    )
                    .map_err(|e| e.to_string())?;
                }
            }
            _ => {
                if let Some(id) = id {
                    write_message(
                        &mut writer,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32601, "message": format!("method not found: {method}") }
                        }),
                    )
                    .map_err(|e| e.to_string())?;
                }
            }
        }
    }
    Ok(())
}
