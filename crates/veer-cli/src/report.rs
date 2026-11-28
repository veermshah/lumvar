//! Machine-readable output for `veer check` and `veer audit`: SARIF 2.1.0,
//! the audit certificate, and the baseline diff (JSON, human, Markdown).

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use veer_syntax::codes::{docs_url, is_security, security_severity, CODES, DOCS_BASE_URL};
use veer_syntax::diag::DiagRecord;

pub const TOOL_NAME: &str = "veer";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Bumped when the certificate's shape changes incompatibly.
pub const CERTIFICATE_FORMAT: u32 = 1;

pub fn tool_json() -> Value {
    json!({ "name": TOOL_NAME, "version": TOOL_VERSION })
}

// ------------------------------------------------------------------ SARIF

/// An identifier-style rule name from a title: "use of moved context" -> "UseOfMovedContext".
fn rule_name(title: &str) -> String {
    title
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(|w| {
            let mut cs = w.chars();
            match cs.next() {
                Some(f) => f.to_ascii_uppercase().to_string() + cs.as_str(),
                None => String::new(),
            }
        })
        .collect()
}

fn sarif_level(severity: &str) -> &'static str {
    match severity {
        "error" => "error",
        "warning" => "warning",
        _ => "note",
    }
}

fn artifact_uri(file: &str) -> String {
    let f = file.replace('\\', "/");
    f.strip_prefix("./").unwrap_or(&f).to_string()
}

fn sarif_region(r: &veer_syntax::diag::Region) -> Value {
    json!({ "startLine": r.start_line, "startColumn": r.start_column, "endLine": r.end_line, "endColumn": r.end_column.max(if r.end_line == r.start_line { r.start_column } else { 1 }) })
}

/// A SARIF 2.1.0 log with one run. Rules come from the code registry; every
/// information-flow code (V0400 to V0429) carries `security-severity` and a `security` tag.
pub fn sarif(diags: &[DiagRecord]) -> Value {
    let rules: Vec<Value> = CODES
        .iter()
        .map(|c| {
            let level = if c.code.starts_with('W') { "warning" } else { "error" };
            let mut tags = vec!["lumvar"];
            let mut props = serde_json::Map::new();
            if is_security(c.code) {
                tags.insert(0, "security");
                props.insert("security-severity".into(), json!(security_severity(c.code).unwrap()));
                props.insert("precision".into(), json!("very-high"));
            } else {
                tags.insert(0, "correctness");
            }
            props.insert("tags".into(), json!(tags));
            json!({
                "id": c.code,
                "name": rule_name(c.title),
                "shortDescription": { "text": c.title },
                "fullDescription": { "text": c.explanation },
                "help": { "text": format!("{}\n\nRun `veer explain {}` or see {}", c.explanation, c.code, docs_url(c.code)) },
                "helpUri": docs_url(c.code),
                "defaultConfiguration": { "level": level },
                "properties": Value::Object(props),
            })
        })
        .collect();
    let index: BTreeMap<&str, usize> = CODES.iter().enumerate().map(|(i, c)| (c.code, i)).collect();
    let results: Vec<Value> = diags
        .iter()
        .map(|d| {
            let mut r = json!({
                "ruleId": d.code,
                "level": sarif_level(&d.severity),
                "message": { "text": d.message },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": artifact_uri(&d.file), "uriBaseId": "%SRCROOT%" },
                        "region": sarif_region(&d.region),
                    }
                }],
            });
            if let Some(i) = index.get(d.code.as_str()) {
                r["ruleIndex"] = json!(i);
            }
            if !d.labels.is_empty() {
                r["relatedLocations"] = Value::Array(
                    d.labels
                        .iter()
                        .enumerate()
                        .map(|(i, l)| {
                            json!({
                                "id": i + 1,
                                "message": { "text": l.message },
                                "physicalLocation": {
                                    "artifactLocation": { "uri": artifact_uri(&d.file), "uriBaseId": "%SRCROOT%" },
                                    "region": sarif_region(&l.region),
                                }
                            })
                        })
                        .collect(),
                );
            }
            if !d.notes.is_empty() {
                r["properties"] = json!({ "notes": d.notes });
            }
            r
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": TOOL_NAME,
                "version": TOOL_VERSION,
                "semanticVersion": TOOL_VERSION,
                "informationUri": DOCS_BASE_URL,
                "rules": rules,
            }},
            "columnKind": "unicodeCodePoints",
            "results": results,
        }]
    })
}

// ------------------------------------------------------------------ certificate

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Compiler {
    pub name: String,
    pub version: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct SourceHash {
    pub file: String,
    pub sha256: String,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Reach {
    /// Untrusted data (or a decision made on it, including through `endorse`) can reach this sink.
    pub untrusted: bool,
    /// Secret data (or a decision made on it, including through `declassify`) can reach this sink.
    pub secret: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct SinkRecord {
    pub file: String,
    pub function: String,
    pub tool: String,
    /// "privileged", "egress", or "privileged+egress".
    pub kind: String,
    pub line: usize,
    pub column: usize,
    pub ok: bool,
    pub reachable_from: Reach,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct CastRecord {
    pub file: String,
    pub function: String,
    /// "endorse" or "declassify".
    pub kind: String,
    pub line: usize,
    pub column: usize,
    pub options: Option<usize>,
    pub bits: f64,
    pub times: u64,
    pub total_bits: f64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct FnSummary {
    pub file: String,
    pub function: String,
    pub endorsed_bits: f64,
    pub budget_bits: Option<u64>,
    pub ok: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct ViolationRecord {
    pub file: String,
    pub code: String,
    pub message: String,
    pub line: usize,
    pub column: usize,
}

/// What `veer audit` proved, in a form that can be archived, signed, and diffed.
/// Deterministic: no timestamps, stable ordering.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Certificate {
    pub format: u32,
    pub compiler: Compiler,
    /// "pass" when there are no violations and every file compiled, else "fail".
    pub verdict: String,
    pub sources: Vec<SourceHash>,
    pub functions: Vec<FnSummary>,
    pub sinks: Vec<SinkRecord>,
    pub casts: Vec<CastRecord>,
    pub violations: Vec<ViolationRecord>,
}

impl Certificate {
    pub fn new() -> Self {
        Certificate { format: CERTIFICATE_FORMAT, compiler: Compiler { name: TOOL_NAME.into(), version: TOOL_VERSION.into() }, ..Default::default() }
    }

    /// Sort every list so output does not depend on traversal order.
    pub fn finish(&mut self) {
        self.verdict = if self.violations.is_empty() { "pass" } else { "fail" }.into();
        self.sources.sort_by(|a, b| a.file.cmp(&b.file));
        self.sources.dedup();
        self.functions.sort_by(|a, b| (&a.file, &a.function).cmp(&(&b.file, &b.function)));
        self.sinks.sort_by(|a, b| (&a.file, a.line, a.column, &a.function, &a.tool).cmp(&(&b.file, b.line, b.column, &b.function, &b.tool)));
        self.sinks.dedup();
        self.casts.sort_by(|a, b| (&a.file, a.line, a.column, &a.function, &a.kind).cmp(&(&b.file, b.line, b.column, &b.function, &b.kind)));
        self.casts.dedup();
        self.violations.sort_by(|a, b| (&a.file, a.line, a.column, &a.code).cmp(&(&b.file, b.line, b.column, &b.code)));
    }

    pub fn endorsed_bits(&self) -> f64 {
        self.functions.iter().map(|f| f.endorsed_bits).sum()
    }
}

/// Read a baseline: either a full `veer audit --format json` output or a bare certificate.
pub fn load_baseline(text: &str) -> Result<Certificate, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("baseline is not JSON: {e}"))?;
    let cert = match v.get("certificate") {
        Some(c) => c.clone(),
        None if v.get("format").is_some() && v.get("sinks").is_some() => v,
        None => return Err("baseline has no `certificate` (produce it with `veer audit --format json`)".into()),
    };
    serde_json::from_value(cert).map_err(|e| format!("baseline certificate is malformed: {e}"))
}

// ------------------------------------------------------------------ diff

#[derive(Clone, Debug, Default, Serialize, PartialEq)]
pub struct SinkChange {
    #[serde(flatten)]
    pub sink: SinkRecord,
    /// "new" (an occurrence the baseline did not have) or "exposure" (the same tool call can now be reached by more).
    pub change: String,
}

#[derive(Clone, Debug, Default, Serialize, PartialEq)]
pub struct BitsChange {
    pub file: String,
    pub function: String,
    pub before: f64,
    pub after: f64,
}

#[derive(Clone, Debug, Default, Serialize, PartialEq)]
pub struct Diff {
    pub baseline: String,
    /// True when anything below the `riskier` line is non-empty.
    pub riskier: bool,
    /// New sinks reachable from untrusted or secret data, and sinks whose exposure grew.
    pub new_sinks: Vec<SinkChange>,
    pub new_casts: Vec<CastRecord>,
    pub grown_endorsements: Vec<BitsChange>,
    pub new_violations: Vec<ViolationRecord>,
    /// Informational: new sinks that no untrusted or secret data can reach.
    pub new_unexposed_sinks: Vec<SinkRecord>,
}

/// Take `extra` items from `cur` that are most likely the new ones: prefer lines the baseline lacks.
fn pick_new<'a, T>(cur: &[&'a T], base_lines: &[usize], line: impl Fn(&T) -> usize, extra: usize) -> Vec<&'a T> {
    let mut out: Vec<&T> = cur.iter().copied().filter(|x| !base_lines.contains(&line(x))).take(extra).collect();
    let mut rest = cur.iter().rev().copied();
    while out.len() < extra {
        match rest.next() {
            Some(x) if !out.iter().any(|o| std::ptr::eq(*o, x)) => out.push(x),
            Some(_) => {}
            None => break,
        }
    }
    out.sort_by_key(|x| line(x));
    out
}

/// What got riskier in `cur` compared with `base`. Items are matched by
/// (file, function, tool or kind), not by line, so unrelated edits that move code do not count.
pub fn diff(base: &Certificate, cur: &Certificate, baseline_name: &str) -> Diff {
    let mut d = Diff { baseline: baseline_name.into(), ..Default::default() };

    // Sinks.
    type SinkKey = (String, String, String, String);
    fn group_sinks(c: &Certificate) -> BTreeMap<SinkKey, Vec<&SinkRecord>> {
        let mut m: BTreeMap<SinkKey, Vec<&SinkRecord>> = BTreeMap::new();
        for s in &c.sinks {
            m.entry((s.file.clone(), s.function.clone(), s.tool.clone(), s.kind.clone())).or_default().push(s);
        }
        m
    }
    let (bs, cs) = (group_sinks(base), group_sinks(cur));
    for (key, cur_group) in &cs {
        let empty = vec![];
        let base_group = bs.get(key).unwrap_or(&empty);
        let base_lines: Vec<usize> = base_group.iter().map(|s| s.line).collect();
        let extra = cur_group.len().saturating_sub(base_group.len());
        let new = pick_new(cur_group, &base_lines, |s: &SinkRecord| s.line, extra);
        for s in &new {
            if s.reachable_from.untrusted || s.reachable_from.secret {
                d.new_sinks.push(SinkChange { sink: (*s).clone(), change: "new".into() });
            } else {
                d.new_unexposed_sinks.push((*s).clone());
            }
        }
        if !base_group.is_empty() {
            let b_u = base_group.iter().any(|s| s.reachable_from.untrusted);
            let b_s = base_group.iter().any(|s| s.reachable_from.secret);
            for s in cur_group.iter().filter(|s| !new.iter().any(|n| std::ptr::eq(*n, **s))) {
                if (s.reachable_from.untrusted && !b_u) || (s.reachable_from.secret && !b_s) {
                    d.new_sinks.push(SinkChange { sink: (*s).clone(), change: "exposure".into() });
                    break;
                }
            }
        }
    }

    // Endorse and declassify sites.
    type CastKey = (String, String, String);
    fn group_casts(c: &Certificate) -> BTreeMap<CastKey, Vec<&CastRecord>> {
        let mut m: BTreeMap<CastKey, Vec<&CastRecord>> = BTreeMap::new();
        for x in &c.casts {
            m.entry((x.file.clone(), x.function.clone(), x.kind.clone())).or_default().push(x);
        }
        m
    }
    let (bc, cc) = (group_casts(base), group_casts(cur));
    for (key, cur_group) in &cc {
        let empty = vec![];
        let base_group = bc.get(key).unwrap_or(&empty);
        let base_lines: Vec<usize> = base_group.iter().map(|c| c.line).collect();
        let extra = cur_group.len().saturating_sub(base_group.len());
        d.new_casts.extend(pick_new(cur_group, &base_lines, |c: &CastRecord| c.line, extra).into_iter().cloned());
    }

    // Endorsed bits per function.
    let base_bits: BTreeMap<(&str, &str), f64> = base.functions.iter().map(|f| ((f.file.as_str(), f.function.as_str()), f.endorsed_bits)).collect();
    for f in &cur.functions {
        let before = base_bits.get(&(f.file.as_str(), f.function.as_str())).copied().unwrap_or(0.0);
        if f.endorsed_bits > before + 1e-9 {
            d.grown_endorsements.push(BitsChange { file: f.file.clone(), function: f.function.clone(), before, after: f.endorsed_bits });
        }
    }

    // Violations, matched by (file, code, message).
    let mut base_v: BTreeMap<(&str, &str, &str), usize> = BTreeMap::new();
    for v in &base.violations {
        *base_v.entry((&v.file, &v.code, &v.message)).or_default() += 1;
    }
    for v in &cur.violations {
        match base_v.get_mut(&(v.file.as_str(), v.code.as_str(), v.message.as_str())) {
            Some(n) if *n > 0 => *n -= 1,
            _ => d.new_violations.push(v.clone()),
        }
    }

    d.riskier = !(d.new_sinks.is_empty() && d.new_casts.is_empty() && d.grown_endorsements.is_empty() && d.new_violations.is_empty());
    d
}

fn bits(b: f64) -> String {
    veer_types::flow::fmt_bits(b)
}

fn reach_text(r: Reach) -> &'static str {
    match (r.untrusted, r.secret) {
        (true, true) => "untrusted and secret data",
        (true, false) => "untrusted data",
        (false, true) => "secret data",
        (false, false) => "trusted, public data only",
    }
}

/// Plain-text lines describing a diff, for the human format.
pub fn diff_human(d: &Diff) -> String {
    let mut out = format!("\nchanges versus baseline {}:\n", d.baseline);
    if !d.riskier {
        out.push_str("  no new risk\n");
    }
    let mut row = |mark: char, what: &str, rest: String| out.push_str(&format!("  {mark} {what:<20} {rest}\n"));
    for s in &d.new_sinks {
        let what = if s.change == "new" { "new sink" } else { "sink now reachable" };
        row('+', what, format!("{}:{} {} in fn {} ({}), reachable from {}", s.sink.file, s.sink.line, s.sink.tool, s.sink.function, s.sink.kind, reach_text(s.sink.reachable_from)));
    }
    for c in &d.new_casts {
        row('+', &format!("new {}", c.kind), format!("{}:{} in fn {}, {} bit(s) x {}", c.file, c.line, c.function, bits(c.bits), c.times));
    }
    for b in &d.grown_endorsements {
        row('+', "endorsed bits grew", format!("fn {} in {}: {} -> {}", b.function, b.file, bits(b.before), bits(b.after)));
    }
    for v in &d.new_violations {
        row('+', "new violation", format!("{}:{} [{}] {}", v.file, v.line, v.code, v.message));
    }
    for s in &d.new_unexposed_sinks {
        row('.', "new sink (trusted)", format!("{}:{} {} in fn {} ({}), reachable from {}", s.file, s.line, s.tool, s.function, s.kind, reach_text(s.reachable_from)));
    }
    out
}

fn md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

/// A Markdown report suitable for a pull request comment or a GitHub job summary.
pub fn markdown(cert: &Certificate, diff: Option<&Diff>) -> String {
    let mut out = String::from("## Lumvar security audit\n\n");
    let verdict = if cert.verdict == "pass" { "**pass**" } else { "**fail**" };
    out.push_str(&format!(
        "Verdict: {verdict}. {} file(s), {} privileged or egress sink(s), {} endorse or declassify site(s), {} endorsed bit(s), {} violation(s). Compiler {} {}.\n\n",
        cert.sources.len(),
        cert.sinks.len(),
        cert.casts.len(),
        bits(cert.endorsed_bits()),
        cert.violations.len(),
        cert.compiler.name,
        cert.compiler.version
    ));
    if let Some(d) = diff {
        if d.riskier {
            out.push_str("### Riskier than the base branch\n\n| Change | Location | Detail |\n|---|---|---|\n");
            for s in &d.new_sinks {
                let what = if s.change == "new" { "New sink" } else { "Sink exposure grew" };
                out.push_str(&format!(
                    "| {what} | `{}:{}` in `{}` | `{}` ({}) reachable from {} |\n",
                    md_cell(&s.sink.file),
                    s.sink.line,
                    md_cell(&s.sink.function),
                    md_cell(&s.sink.tool),
                    s.sink.kind,
                    reach_text(s.sink.reachable_from)
                ));
            }
            for c in &d.new_casts {
                let detail = match c.options {
                    Some(o) => format!("{o} value(s), {} bit(s) x {} run(s)", bits(c.bits), c.times),
                    None => format!("{} bit(s) x {} run(s)", bits(c.bits), c.times),
                };
                out.push_str(&format!("| New `{}` | `{}:{}` in `{}` | {detail} |\n", c.kind, md_cell(&c.file), c.line, md_cell(&c.function)));
            }
            for b in &d.grown_endorsements {
                out.push_str(&format!("| Endorsed bits grew | `{}` in `{}` | {} to {} bit(s) |\n", md_cell(&b.function), md_cell(&b.file), bits(b.before), bits(b.after)));
            }
            for v in &d.new_violations {
                out.push_str(&format!("| New violation [{}]({}) | `{}:{}` | {} |\n", v.code, docs_url(&v.code), md_cell(&v.file), v.line, md_cell(&v.message)));
            }
            out.push('\n');
        } else {
            out.push_str("### No new risk versus the base branch\n\nNo new sinks reachable from untrusted or secret data, no new `endorse` or `declassify` sites, no growth in endorsed bits, and no new violations.\n\n");
        }
        if !d.new_unexposed_sinks.is_empty() {
            out.push_str("New sinks that only trusted, public data can reach (not counted as riskier):\n\n");
            for s in &d.new_unexposed_sinks {
                out.push_str(&format!("- `{}` ({}) at `{}:{}` in `{}`\n", md_cell(&s.tool), s.kind, md_cell(&s.file), s.line, md_cell(&s.function)));
            }
            out.push('\n');
        }
    }
    if !cert.violations.is_empty() {
        out.push_str("### Violations\n\n| Code | Location | Message |\n|---|---|---|\n");
        for v in &cert.violations {
            out.push_str(&format!("| [{}]({}) | `{}:{}` | {} |\n", v.code, docs_url(&v.code), md_cell(&v.file), v.line, md_cell(&v.message)));
        }
        out.push('\n');
    }
    if !cert.sinks.is_empty() {
        out.push_str("<details><summary>All sinks</summary>\n\n| Tool | Kind | Location | Function | Reachable from | OK |\n|---|---|---|---|---|---|\n");
        for s in &cert.sinks {
            out.push_str(&format!(
                "| `{}` | {} | `{}:{}` | `{}` | {} | {} |\n",
                md_cell(&s.tool),
                s.kind,
                md_cell(&s.file),
                s.line,
                md_cell(&s.function),
                reach_text(s.reachable_from),
                if s.ok { "yes" } else { "no" }
            ));
        }
        out.push_str("\n</details>\n");
    }
    out
}
