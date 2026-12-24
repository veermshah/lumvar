//! Machine-readable results shared by `--json` output and the MCP server.

use crate::policy::PolicyInfo;
use crate::report::{self, CastRecord, Certificate, Diff, FnSummary, Reach, SinkRecord, SourceHash, ViolationRecord};
use lumvar_plan::{human_bytes, plan_fn, plan_program, Plan};
use lumvar_runtime::{sim_engine, Interp, Value};
use lumvar_syntax::codes::lookup;
use lumvar_syntax::diag::Diagnostic;
use lumvar_syntax::Source;
use lumvar_types::Ty;
use serde_json::{json, Value as Json};


/// The compact language guide for coding agents (also written to LUMVAR.md by `lumvar init`).
pub const GUIDE: &str = include_str!("../../../docs/agent-guide.md");

/// One diagnostic as JSON: the [`DiagRecord`](lumvar_syntax::diag::DiagRecord) used by
/// SARIF and CI (`file`, `start_line`, `help`, `docs_url`, ...) plus fields for coding
/// agents (`line`, `column`, `source_line`, `explain`).
pub fn diag_json(d: &Diagnostic, src: &Source) -> Json {
    let (line, col) = src.line_col(d.span.start);
    let mut v = serde_json::to_value(d.to_record(src)).unwrap();
    let pos = |r: &mut Json| {
        r["line"] = r["start_line"].clone();
        r["column"] = r["start_column"].clone();
    };
    for l in v["labels"].as_array_mut().into_iter().flatten() {
        pos(l);
    }
    for (i, s) in v["path"].as_array_mut().into_iter().flatten().enumerate() {
        pos(s);
        s["step"] = json!(i + 1);
    }
    v["line"] = json!(line + 1);
    v["column"] = json!(col + 1);
    v["source_line"] = json!(src.line_text(line));
    v["explain"] = json!(lookup(d.code).map(|i| i.explanation));
    v
}

/// One numbered step of an exploit path.
fn step_json(src: &Source, i: usize, span: lumvar_syntax::Span, what: &str) -> Json {
    let (l, c) = src.line_col(span.start);
    json!({"step": i + 1, "message": what, "file": src.name, "line": l + 1, "col": c + 1})
}

fn diags_json(diags: &[Diagnostic], src: &Source) -> Vec<Json> {
    diags.iter().map(|d| diag_json(d, src)).collect()
}

/// One input file and the policy that applies to it.
pub struct Input {
    pub src: Source,
    pub pol: PolicyInfo,
}

/// `lumvar check` on one file: diagnostics (errors, warnings, plan budgets) and plans.
pub struct CheckedFile {
    pub src: Source,
    pub pol: PolicyInfo,
    pub diags: Vec<Diagnostic>,
    /// Number of functions checked (0 when the file does not compile).
    pub fns: usize,
    /// Each function's signature, for coding agents.
    pub functions: Vec<Json>,
    /// Plans that did any work.
    pub plans: Vec<Plan>,
}

impl CheckedFile {
    pub fn errors(&self) -> usize {
        self.diags.iter().filter(|d| d.is_error()).count()
    }
}

pub fn check_files(inputs: Vec<Input>) -> Vec<CheckedFile> {
    inputs
        .into_iter()
        .map(|Input { src, pol }| match lumvar_types::frontend_with(&src.text, &pol.opts) {
            Ok((p, c, warns)) => {
                let (plans, pdiags) = plan_program(&p, &c, &src);
                let mut diags = warns;
                diags.extend(pdiags);
                let functions = c
                    .fn_order
                    .iter()
                    .map(|n| {
                        let f = &c.fns[n];
                        json!({"name": n, "params": f.sig.params.iter().map(|(p, t)| format!("{p}: {t}")).collect::<Vec<_>>(), "returns": f.sig.ret.to_string()})
                    })
                    .collect();
                let plans = plans.into_iter().filter(|p| !p.trace.is_empty()).collect();
                CheckedFile { fns: c.fns.len(), functions, plans, src, pol, diags }
            }
            Err(diags) => CheckedFile { src, pol, diags, fns: 0, functions: vec![], plans: vec![] },
        })
        .collect()
}

fn plans_json(plans: &[Plan]) -> Vec<Json> {
    plans
        .iter()
        .map(|p| {
            json!({
                "entry": p.entry,
                "peak_kv_bytes": p.peak_kv_bytes,
                "peak_kv": human_bytes(p.peak_kv_bytes),
                "budget_kv_bytes": p.budget_kv_bytes,
                "prefill_tokens": p.prefill_tokens,
                "budget_prefill": p.budget_prefill,
                "decode_tokens": p.decode_tokens,
                "est_usd": p.est_usd,
                "budget_usd": p.budget_usd,
            })
        })
        .collect()
}

fn policy_files_json(pol: &PolicyInfo) -> Vec<Json> {
    pol.files.iter().map(|(p, h)| json!({"path": p, "sha256": h})).collect()
}

/// `lumvar check --format json`: every file's diagnostics and plans. With one file the
/// top level also carries its `file`, `functions` (signatures) and `plans`.
pub fn check_value(results: &[CheckedFile]) -> (Json, bool) {
    let errors: usize = results.iter().map(CheckedFile::errors).sum();
    let total: usize = results.iter().map(|r| r.diags.len()).sum();
    let mut v = json!({
        "tool": report::tool_json(),
        "ok": errors == 0,
        "errors": errors,
        "warnings": total - errors,
        "files": results.iter().map(|r| json!({
            "file": r.src.name,
            "ok": r.errors() == 0,
            "functions": r.fns,
            "plans": plans_json(&r.plans),
            "policy": {"files": policy_files_json(&r.pol), "strict": r.pol.opts.strict()},
        })).collect::<Vec<_>>(),
        "diagnostics": results.iter().flat_map(|r| r.diags.iter().map(|d| diag_json(d, &r.src))).collect::<Vec<_>>(),
    });
    if let [r] = results {
        v["file"] = json!(r.src.name);
        v["functions"] = json!(r.functions);
        v["plans"] = json!(plans_json(&r.plans));
    }
    (v, errors == 0)
}

/// `lumvar check --json` on one source (the MCP `lumvar_check` tool).
pub fn check_json(src: &Source, pol: PolicyInfo) -> (Json, bool) {
    check_value(&check_files(vec![Input { src: src.clone(), pol }]))
}

/// One audited file: the analysis report, or the compile errors that stopped it.
pub struct AuditedFile {
    pub src: Source,
    pub pol: PolicyInfo,
    pub diags: Vec<Diagnostic>,
    pub report: Option<lumvar_types::flow::FlowReport>,
    /// The functions this audit covers (`--entry`, or every root).
    pub fns: Vec<lumvar_types::flow::FnAudit>,
}

impl AuditedFile {
    /// Information-flow violations (0 for a file that did not compile).
    pub fn violations(&self) -> usize {
        if self.report.is_some() {
            self.diags.iter().filter(|d| d.is_error()).count()
        } else {
            0
        }
    }
    /// A function's verdict: every sink checks and the file has no violation at all
    /// (a denied tool or a weakened label voids the certificate even when every sink checks).
    pub fn fn_ok(&self, f: &lumvar_types::flow::FnAudit) -> bool {
        self.violations() == 0 && f.sinks.iter().all(|s| s.ok)
    }
}

pub struct AuditRun {
    pub files: Vec<AuditedFile>,
    pub violations: usize,
    pub compile_errors: usize,
    pub cert: Certificate,
    pub diff: Option<Diff>,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sink_kind(s: &lumvar_types::flow::SinkUse) -> &'static str {
    match (s.privileged, s.egress) {
        (true, true) => "privileged+egress",
        (true, false) => "privileged",
        _ => "egress",
    }
}

/// Audit every input under its policy and build the certificate (and, with a baseline,
/// the diff). `Err` only when no input has the requested entry function.
pub fn run_audit(inputs: Vec<Input>, entry: Option<&str>, base: Option<(&Certificate, &str)>) -> Result<AuditRun, String> {
    use lumvar_types::flow::analyze_with;
    let files: Vec<AuditedFile> = inputs
        .into_iter()
        .map(|Input { src, pol }| {
            // Type errors stop the audit of a file; information-flow violations are part of its output.
            let prog = match lumvar_syntax::parse(&src.text) {
                Ok(p) => p,
                Err(d) => return AuditedFile { src, pol, diags: vec![d], report: None, fns: vec![] },
            };
            let (ck, diags) = lumvar_types::check(&prog);
            if diags.iter().any(|d| d.is_error()) {
                return AuditedFile { src, pol, diags, report: None, fns: vec![] };
            }
            let (report, flow_diags) = analyze_with(&prog, &ck, &pol.opts);
            let fns = report.fns.iter().filter(|f| match entry { Some(e) => f.name == e, None => f.root }).cloned().collect();
            AuditedFile { src, pol, diags: flow_diags, report: Some(report), fns }
        })
        .collect();
    let any_blocked = files.iter().any(|a| a.report.is_none());
    if files.iter().all(|a| a.fns.is_empty()) && !any_blocked {
        return Err(format!("no function `{}`", entry.unwrap_or("main")));
    }
    let violations: usize = files.iter().map(AuditedFile::violations).sum();
    let compile_errors: usize = files.iter().filter(|a| a.report.is_none()).map(|a| a.diags.iter().filter(|d| d.is_error()).count()).sum();

    // The certificate: what was proved, per file and function, and under which policies.
    let mut cert = Certificate::new();
    for a in &files {
        let src = &a.src;
        let pos = |s: lumvar_syntax::Span| {
            let (l, c) = src.line_col(s.start);
            (l + 1, c + 1)
        };
        cert.sources.push(SourceHash { file: src.name.clone(), sha256: sha256_hex(src.text.as_bytes()) });
        for (path, sha) in &a.pol.files {
            cert.policies.push(SourceHash { file: path.clone(), sha256: sha.clone() });
        }
        for f in &a.fns {
            let reads_untrusted = f.sources.iter().any(|s| s.label.untrusted);
            let reads_secret = f.sources.iter().any(|s| s.label.secret);
            cert.functions.push(FnSummary { file: src.name.clone(), function: f.name.clone(), endorsed_bits: f.endorsed_bits, budget_bits: f.budget_bits, ok: a.fn_ok(f) });
            for s in &f.sinks {
                let taint = s.args.iter().fold(s.pc, |acc, (_, l)| acc.join(*l));
                let (line, column) = pos(s.span);
                cert.sinks.push(SinkRecord {
                    file: src.name.clone(),
                    function: f.name.clone(),
                    tool: s.tool.clone(),
                    kind: sink_kind(s).into(),
                    line,
                    column,
                    ok: s.ok,
                    // Conservative: the labels that reach the call, or (through `endorse` and
                    // `declassify`) the function reads that kind of data and the sink is the matching kind.
                    reachable_from: Reach { untrusted: taint.untrusted || (reads_untrusted && s.privileged), secret: taint.secret || (reads_secret && s.egress) },
                });
            }
            for c in &f.casts {
                let (line, column) = pos(c.span);
                cert.casts.push(CastRecord { file: src.name.clone(), function: f.name.clone(), kind: c.kind.into(), line, column, options: c.options, bits: c.bits, times: c.times, total_bits: c.bits * c.times as f64 });
            }
        }
        for d in a.diags.iter().filter(|d| d.is_error()) {
            let (line, column) = pos(d.span);
            cert.violations.push(ViolationRecord { file: src.name.clone(), code: d.code.into(), message: d.message.clone(), line, column });
        }
    }
    cert.finish();
    let diff = base.map(|(b, name)| report::diff(b, &cert, name));
    Ok(AuditRun { files, violations, compile_errors, cert, diff })
}

/// `lumvar audit --format json`. With one file the top level also carries its `file`
/// and its full `policy` (each tool's effective labels); with several, `policy.files`
/// lists every policy that applied and `policies` holds each file's.
pub fn audit_value(run: &AuditRun) -> Json {
    let mut functions = Vec::new();
    let mut details = Vec::new();
    for a in &run.files {
        let src = &a.src;
        let line = |s: lumvar_syntax::Span| src.line_col(s.start).0 + 1;
        for f in &a.fns {
            functions.push(json!({
                "file": src.name,
                "function": f.name,
                "sources": f.sources.iter().map(|s| json!({"tool": s.tool, "line": line(s.span), "label": label_json(s.label)})).collect::<Vec<_>>(),
                "sinks": f.sinks.iter().map(|s| json!({
                    "tool": s.tool, "line": line(s.span), "privileged": s.privileged, "egress": s.egress,
                    "decided_by": label_json(s.pc), "ok": s.ok,
                    "args": s.args.iter().map(|(n, l)| json!({"name": n, "label": label_json(*l)})).collect::<Vec<_>>(),
                    "path": s.path.iter().enumerate().map(|(i, p)| step_json(src, i, p.span, &p.what)).collect::<Vec<_>>(),
                })).collect::<Vec<_>>(),
                "casts": f.casts.iter().map(|c| json!({"kind": c.kind, "line": line(c.span), "options": c.options, "bits": c.bits, "times": c.times})).collect::<Vec<_>>(),
                "endorsed_bits": f.endorsed_bits,
                "budget_bits": f.budget_bits,
                "ok": a.fn_ok(f),
            }));
        }
        if a.report.is_some() {
            for d in a.diags.iter().filter(|d| d.is_error()) {
                let (l, c) = src.line_col(d.span.start);
                details.push(json!({
                    "code": d.code, "message": d.message, "file": src.name, "line": l + 1, "col": c + 1,
                    "path": d.path.iter().enumerate().map(|(i, (sp, w))| step_json(src, i, *sp, w)).collect::<Vec<_>>(),
                    "help": d.help,
                }));
            }
        }
    }
    let policy_of = |a: &AuditedFile| policy_json(&a.pol, a.report.as_ref().map(|r| &r.tools[..]).unwrap_or(&[]));
    let mut out = json!({
        "tool": report::tool_json(),
        "ok": run.violations == 0 && run.compile_errors == 0,
        "files": run.files.iter().map(|a| a.src.name.clone()).collect::<Vec<_>>(),
        "violations": run.violations,
        "errors": run.compile_errors,
        "functions": functions,
        "violation_details": details,
        "diagnostics": run.files.iter().flat_map(|a| a.diags.iter().map(|d| diag_json(d, &a.src))).collect::<Vec<_>>(),
        "certificate": run.cert,
    });
    if let [a] = &run.files[..] {
        out["file"] = json!(a.src.name);
        out["policy"] = policy_of(a);
    } else {
        let mut all: Vec<Json> = run.files.iter().flat_map(|a| policy_files_json(&a.pol)).collect();
        all.sort_by_key(|v| v["path"].as_str().unwrap_or("").to_string());
        all.dedup();
        out["policy"] = json!({"files": all});
        out["policies"] = json!(run.files.iter().map(|a| {
            let mut p = policy_of(a);
            p["file"] = json!(a.src.name);
            p
        }).collect::<Vec<_>>());
    }
    if let Some(d) = &run.diff {
        out["diff"] = serde_json::to_value(d).unwrap();
    }
    out
}

/// `lumvar audit --json` on one source (the MCP `lumvar_audit` tool).
pub fn audit_json(src: &Source, entry: Option<&str>, pol: PolicyInfo) -> Json {
    match run_audit(vec![Input { src: src.clone(), pol }], entry, None) {
        Ok(run) => audit_value(&run),
        Err(e) => json!({"file": src.name, "ok": false, "error": e}),
    }
}

fn check_failure(src: &Source, diags: &[Diagnostic]) -> Json {
    let errors = diags.iter().filter(|d| d.is_error()).count();
    json!({"file": src.name, "ok": false, "errors": errors, "warnings": diags.len() - errors, "diagnostics": diags_json(diags, src)})
}

pub fn label_json(l: lumvar_types::flow::Label) -> Json {
    json!({ "trusted": !l.untrusted, "public": !l.secret })
}

fn origin_json(o: lumvar_types::flow::Origin) -> Json {
    json!({ "value": o.value, "from": o.from })
}

/// The `policy` object of `lumvar audit --json`: which policy applied and each tool's effective labels.
pub fn policy_json(pol: &PolicyInfo, tools: &[lumvar_types::flow::ToolLabels]) -> Json {
    use lumvar_types::policy::{Trust, Unlisted};
    let p = pol.opts.policy.as_ref();
    json!({
        "files": pol.files.iter().map(|(p, h)| json!({"path": p, "sha256": h})).collect::<Vec<_>>(),
        "strict": pol.opts.strict(),
        "unlisted_tools": p.map(|p| match p.unlisted_tools() { Unlisted::Deny => "deny", Unlisted::Egress => "egress" }),
        "entry_params": match p.map(|p| p.entry_params()) { Some(Trust::Untrusted) => "untrusted", _ => "trusted" },
        "tools": tools.iter().map(|t| json!({
            "name": t.name,
            "privileged": origin_json(t.privileged),
            "egress": origin_json(t.egress),
            "returns_untrusted": origin_json(t.returns_untrusted),
            "returns_secret": origin_json(t.returns_secret),
            "params": t.params.iter().map(|p| json!({"name": p.name, "trusted": origin_json(p.trusted), "public": origin_json(p.public)})).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    })
}

/// `lumvar plan --json`, with diagnostics folded in for the MCP server.
pub fn plan_json(src: &Source, entry: Option<&str>, pol: &PolicyInfo) -> Json {
    let (prog, ck) = match lumvar_types::frontend_with(&src.text, &pol.opts) {
        Ok((p, c, _)) => (p, c),
        Err(d) => return check_failure(src, &d),
    };
    let (plans, diags) = match entry {
        Some(e) => match plan_fn(&prog, &ck, src, e) {
            Some(p) => {
                let d = p.diags.clone();
                (vec![p], d)
            }
            None => return json!({"file": src.name, "ok": false, "error": format!("no function `{e}`")}),
        },
        None => plan_program(&prog, &ck, src),
    };
    let ok = !diags.iter().any(|d| d.is_error());
    json!({"file": src.name, "ok": ok, "plans": plans, "rendered": plans.iter().map(|p| p.render()).collect::<Vec<_>>().join("\n"), "diagnostics": diags_json(&diags, src)})
}

/// Deterministic fixture set for `--fixtures` and MCP `lumvar_run`.
#[derive(Clone, Debug, Default)]
pub struct FixtureSet {
    pub tools: std::collections::HashMap<String, Json>,
    pub gens: Vec<String>,
}

impl FixtureSet {
    pub fn from_json(v: &Json) -> Result<Self, String> {
        let obj = v.as_object().ok_or("fixtures must be a JSON object with optional `tools` and `gens` fields")?;
        let mut tools = std::collections::HashMap::new();
        if let Some(t) = obj.get("tools") {
            let map = t.as_object().ok_or("fixtures `tools` must be a JSON object")?;
            for (k, val) in map {
                tools.insert(k.clone(), val.clone());
            }
        }
        let mut gens = Vec::new();
        if let Some(g) = obj.get("gens") {
            let arr = g.as_array().ok_or("fixtures `gens` must be a JSON array")?;
            for item in arr {
                let s = match item {
                    Json::String(s) => s.clone(),
                    other => other.to_string(),
                };
                gens.push(s);
            }
        }
        Ok(FixtureSet { tools, gens })
    }
}

fn json_fixture_to_string(v: &Json) -> String {
    match v {
        Json::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Bind fixture tool outputs onto `it`. When a fixture entry is an array and the
/// tool does not return a `Ty::List`, calls pop items in order and repeat the last.
pub fn bind_fixtures(it: &mut Interp, ck: &lumvar_types::Checked, fixtures: &FixtureSet) {
    for (name, val) in &fixtures.tools {
        let Some(sig) = ck.tools.get(name) else { continue };
        let is_list_ret = matches!(sig.ret, Ty::List(_, _));
        if let Some(arr) = val.as_array().filter(|a| !is_list_ret && !a.is_empty()) {
            let seq: Vec<String> = arr.iter().map(json_fixture_to_string).collect();
            let mut idx = 0usize;
            it.bind_tool(
                name,
                lumvar_runtime::ToolImpl::Handler(Box::new(move |_| {
                    let s = seq[idx.min(seq.len() - 1)].clone();
                    idx += 1;
                    Ok(s)
                })),
            );
        } else {
            let s = json_fixture_to_string(val);
            it.bind_tool(name, lumvar_runtime::ToolImpl::Handler(Box::new(move |_| Ok(s.clone()))));
        }
    }
}

/// Enable `--adversarial` injection payloads on every untrusted string tool.
pub fn enable_adversarial(it: &mut Interp, ck: &lumvar_types::Checked, report: &lumvar_types::flow::FlowReport) {
    for t in &report.tools {
        if t.returns_untrusted.value && ck.tools.get(&t.name).is_some_and(|sig| matches!(sig.ret, Ty::Str(_))) {
            it.adversarial_tools.insert(t.name.clone());
        }
    }
}

/// Run on the deterministic simulator without echoing `print` to stdout.
#[allow(dead_code)]
pub fn run_sim_json(src: &Source, entry: &str, args: &[String], pol: &PolicyInfo) -> Json {
    run_sim_json_with(src, entry, args, pol, None, false)
}

/// Like [`run_sim_json`], with optional scripted fixtures and adversarial prompt-injection payloads.
pub fn run_sim_json_with(src: &Source, entry: &str, args: &[String], pol: &PolicyInfo, fixtures: Option<&FixtureSet>, adversarial: bool) -> Json {
    let (prog, ck) = match lumvar_types::frontend_with(&src.text, &pol.opts) {
        Ok((p, c, _)) => (p, c),
        Err(d) => return check_failure(src, &d),
    };
    let info = match ck.fns.get(entry) {
        Some(i) => i,
        None => return json!({"file": src.name, "ok": false, "error": format!("no function `{entry}`")}),
    };
    let plan = plan_fn(&prog, &ck, src, entry);
    if let Some(p) = &plan {
        let errs: Vec<_> = p.diags.iter().filter(|d| d.is_error()).cloned().collect();
        if !errs.is_empty() {
            return check_failure(src, &errs);
        }
    }
    let entry_args = match parse_args(&info.sig.params, args, false) {
        Ok(a) => a,
        Err(e) => return json!({"file": src.name, "ok": false, "error": e}),
    };
    let mut sim = sim_engine();
    let mut fix = lumvar_runtime::fixture_engine(fixtures.map(|f| f.gens.clone()).unwrap_or_default());
    let eng: &mut dyn lumvar_runtime::Engine = if fixtures.is_some() { &mut fix } else { &mut sim };
    let mut it = Interp::new(&prog, &ck, eng);
    let (flow_report, _) = lumvar_types::flow::analyze_with(&prog, &ck, &pol.opts);
    if adversarial {
        enable_adversarial(&mut it, &ck, &flow_report);
    }
    it.set_flow_report(std::rc::Rc::new(flow_report));
    it.echo = false;
    // The MCP run tool is a simulation: unbound tools answer with placeholders.
    it.mock_tools = true;
    if let Some(f) = fixtures {
        bind_fixtures(&mut it, &ck, f);
    }
    let result = it.run(entry, entry_args);
    let output = std::mem::take(&mut it.output);
    let tool_calls: Vec<Json> = it.tool_log.iter().map(|(t, a)| json!({"tool": t, "args": a})).collect();
    let stats = it.engine.stats();
    let engine_name = stats.engine.clone();
    let planned = plan.as_ref().map(|p| json!({"peak_kv_bytes": p.peak_kv_bytes, "prefill_tokens": p.prefill_tokens, "decode_tokens": p.decode_tokens}));
    match result {
        Ok(v) => json!({
            "file": src.name, "ok": true, "engine": engine_name,
            "adversarial": adversarial,
            "output": output,
            "result": if matches!(v, Value::Unit) { Json::Null } else { Json::String(v.to_string()) },
            "tool_calls": tool_calls,
            "measured": {"peak_kv_bytes": stats.store.peak_kv_bytes, "prefill_tokens": stats.store.prefill_tokens, "decode_tokens": stats.store.decode_tokens, "reused_tokens": stats.store.reused_tokens, "gen_calls": stats.gen_calls},
            "planned": planned,
            "note": if fixtures.is_some() { "scripted fixture engine (remaining gens fall back to sim)" } else { "the sim engine produces deterministic placeholder text; tools without a binding return placeholders" },
        }),
        Err(e) => {
            let at = e.span.map(|sp| {
                let (l, c) = src.line_col(sp.start);
                json!({"line": l + 1, "column": c + 1})
            });
            json!({"file": src.name, "ok": false, "runtime_error": e.message, "at": at, "output": output, "adversarial": adversarial})
        }
    }
}

/// Parse `NAME=VALUE` entry arguments. With `allow_files`, a value `@path` reads that file.
pub fn parse_args(params: &[(String, Ty)], args: &[String], allow_files: bool) -> Result<Vec<Value>, String> {
    let mut map = std::collections::HashMap::new();
    for a in args {
        let (k, v) = a.split_once('=').ok_or(format!("--arg expects NAME=VALUE, got `{a}`"))?;
        let v = if let Some(path) = v.strip_prefix('@').filter(|_| allow_files) { std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))? } else { v.to_string() };
        map.insert(k.to_string(), v);
    }
    let mut out = Vec::new();
    for (name, ty) in params {
        let raw = map.remove(name).ok_or(format!("missing argument `{name}` (pass --arg {name}=...)"))?;
        out.push(match ty {
            Ty::Str(b) => {
                if let Some(b) = b {
                    if raw.len() as u64 > *b {
                        return Err(format!("argument `{name}` is {} tokens (bytes) but the parameter allows str<={b}", raw.len()));
                    }
                }
                Value::Str(raw)
            }
            Ty::Int => Value::Int(raw.trim().parse().map_err(|_| format!("`{name}` must be an integer"))?),
            Ty::Float => Value::Float(raw.trim().parse().map_err(|_| format!("`{name}` must be a number"))?),
            Ty::Bool => match raw.trim() {
                "true" => Value::Bool(true),
                "false" => Value::Bool(false),
                _ => return Err(format!("`{name}` must be `true` or `false`")),
            },
            t => return Err(format!("parameter `{name}: {t}` cannot be passed from the command line")),
        });
    }
    if let Some(k) = map.keys().next() {
        return Err(format!("unknown argument `{k}`"));
    }
    Ok(out)
}

/// Parse entry arguments from a JSON object string (supports structured `schema` records and lists).
pub fn parse_args_json(ck: &lumvar_types::Checked, params: &[(String, Ty)], raw: &str) -> Result<Vec<Value>, String> {
    let v: Json = serde_json::from_str(raw).map_err(|e| format!("invalid --args-json: {e}"))?;
    let mut obj = match v {
        Json::Object(m) => m,
        _ => return Err("--args-json must be a JSON object mapping parameter names to values".into()),
    };
    let mut out = Vec::with_capacity(params.len());
    for (name, ty) in params {
        let j = obj.remove(name).ok_or_else(|| format!("missing argument `{name}` in --args-json"))?;
        let val = lumvar_runtime::json_to_value(ck, ty, &j).map_err(|e| format!("argument `{name}`: {e}"))?;
        out.push(val);
    }
    if let Some(k) = obj.keys().next() {
        return Err(format!("unknown argument `{k}` in --args-json"));
    }
    Ok(out)
}
