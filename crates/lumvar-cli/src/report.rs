//! Machine-readable output for `lumvar check` and `lumvar audit`: SARIF 2.1.0,
//! the audit certificate, and the baseline diff (JSON, human, Markdown).

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use lumvar_syntax::codes::{docs_url, is_security, security_severity, CODES, DOCS_BASE_URL};
use lumvar_syntax::diag::DiagRecord;

pub const TOOL_NAME: &str = "lumvar";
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

/// Lexically remove `.` and `..` components (no filesystem access).
fn normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            c => out.push(c.as_os_str()),
        }
    }
    out
}

fn absolute(p: &Path, cwd: &Path) -> PathBuf {
    let abs = if p.is_absolute() { p.to_path_buf() } else { cwd.join(p) };
    std::fs::canonicalize(&abs).unwrap_or_else(|_| normalize(&abs))
}

/// The nearest directory at or above `dir` that holds `.git` (a directory or a worktree file).
fn git_root(dir: &Path) -> Option<PathBuf> {
    dir.ancestors().find(|d| d.join(".git").exists()).map(Path::to_path_buf)
}

fn slashes(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

/// Where a SARIF result points: a URI relative to `%SRCROOT%` when the file is under
/// `$GITHUB_WORKSPACE`, else the git root, else the current directory; otherwise an
/// absolute `file://` URI with no base.
pub fn artifact_location(file: &str) -> Value {
    let cwd = std::env::current_dir().unwrap_or_default();
    let abs = absolute(Path::new(file), &cwd);
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Some(w) = std::env::var_os("GITHUB_WORKSPACE").filter(|w| !w.is_empty()) {
        roots.push(absolute(Path::new(&w), &cwd));
    }
    if let Some(g) = git_root(&cwd) {
        roots.push(absolute(&g, &cwd));
    }
    roots.push(absolute(&cwd, &cwd));
    for root in &roots {
        if let Ok(rel) = abs.strip_prefix(root) {
            if !rel.as_os_str().is_empty() {
                return json!({ "uri": slashes(rel), "uriBaseId": "%SRCROOT%" });
            }
        }
    }
    let path = slashes(&abs);
    let path = if path.starts_with('/') { path } else { format!("/{path}") };
    json!({ "uri": format!("file://{}", path.replace('%', "%25").replace(' ', "%20").replace('#', "%23").replace('?', "%3F")) })
}

fn sarif_region(r: &lumvar_syntax::diag::Region) -> Value {
    json!({ "startLine": r.start_line, "startColumn": r.start_column, "endLine": r.end_line, "endColumn": r.end_column.max(if r.end_line == r.start_line { r.start_column } else { 1 }) })
}

/// A SARIF 2.1.0 log with one run. Rules come from the code registry; every
/// information-flow code (L0400 to L0429) carries `security-severity` and a `security` tag.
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
                "help": { "text": format!("{}\n\nRun `lumvar explain {}` or see {}", c.explanation, c.code, docs_url(c.code)) },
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
            let loc = artifact_location(&d.file);
            let mut r = json!({
                "ruleId": d.code,
                "level": sarif_level(&d.severity),
                "message": { "text": d.message },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": loc.clone(),
                        "region": sarif_region(&d.region),
                    }
                }],
            });
            if let Some(i) = index.get(d.code.as_str()) {
                r["ruleIndex"] = json!(i);
            }
            // Secondary labels, then the exploit path's steps (also given as `codeFlows` below,
            // for viewers that show only related locations).
            if !d.labels.is_empty() || !d.path.is_empty() {
                r["relatedLocations"] = Value::Array(
                    d.labels
                        .iter()
                        .chain(&d.path)
                        .enumerate()
                        .map(|(i, l)| {
                            json!({
                                "id": i + 1,
                                "message": { "text": l.message },
                                "physicalLocation": {
                                    "artifactLocation": loc.clone(),
                                    "region": sarif_region(&l.region),
                                }
                            })
                        })
                        .collect(),
                );
            }
            if !d.path.is_empty() {
                // The exploit path, source first, as a SARIF code flow (shown step by step in code scanning).
                r["codeFlows"] = json!([{ "threadFlows": [{ "locations": d.path.iter().map(|s| json!({
                    "location": {
                        "physicalLocation": { "artifactLocation": loc.clone(), "region": sarif_region(&s.region) },
                        "message": { "text": s.message },
                    }
                })).collect::<Vec<_>>() }] }]);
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

/// What `lumvar audit` proved, in a form that can be archived, signed, and diffed.
/// Deterministic: no timestamps, stable ordering.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Certificate {
    pub format: u32,
    pub compiler: Compiler,
    /// "pass" when there are no violations and every file compiled, else "fail".
    pub verdict: String,
    pub sources: Vec<SourceHash>,
    /// The `lumvar.policy.toml` files the audit applied (path and sha256), so the
    /// certificate says under which security policy it holds. Empty without a policy.
    pub policies: Vec<SourceHash>,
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
        self.policies.sort_by(|a, b| a.file.cmp(&b.file));
        self.policies.dedup();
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

/// Read a baseline: either a full `lumvar audit --format json` output or a bare certificate.
pub fn load_baseline(text: &str) -> Result<Certificate, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("baseline is not JSON: {e}"))?;
    let cert = match v.get("certificate") {
        Some(c) => c.clone(),
        None if v.get("format").is_some() && v.get("sinks").is_some() => v,
        None => return Err("baseline has no `certificate` (produce it with `lumvar audit --format json`)".into()),
    };
    let cert: Certificate = serde_json::from_value(cert).map_err(|e| format!("baseline certificate is malformed: {e}"))?;
    if cert.format != CERTIFICATE_FORMAT && !(cert.format == 0 && cert.sources.is_empty()) {
        eprintln!("warning: baseline certificate has format {}, this compiler writes format {CERTIFICATE_FORMAT}; the comparison may be wrong", cert.format);
    }
    Ok(cert)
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

/// How one current item lines up with the baseline.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Align {
    /// Same item, unchanged.
    Same(usize),
    /// Same position in the sequence, but its properties changed (index of the baseline item).
    Changed(usize),
    /// No baseline counterpart.
    New,
}

/// Align two sequences of items from one (file, function, tool or kind) group, both in
/// source order. Equal items are matched by longest common subsequence, so lines moving
/// does not matter, only order. Leftover items pair up in order as "changed" (gaps first);
/// only a surplus on the current side is new.
fn align<T>(base: &[&T], cur: &[&T], eq: impl Fn(&T, &T) -> bool) -> Vec<Align> {
    let (n, m) = (base.len(), cur.len());
    let mut lcs = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            lcs[i][j] = if eq(base[i], cur[j]) { lcs[i + 1][j + 1] + 1 } else { lcs[i + 1][j].max(lcs[i][j + 1]) };
        }
    }
    let mut pairs = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if eq(base[i], cur[j]) && lcs[i][j] == lcs[i + 1][j + 1] + 1 {
            pairs.push((i, j));
            i += 1;
            j += 1;
        } else if lcs[i + 1][j] >= lcs[i][j + 1] {
            i += 1;
        } else {
            j += 1;
        }
    }
    let mut out = vec![Align::New; m];
    let (mut bi, mut cj) = (0, 0);
    for &(pi, pj) in pairs.iter().chain(std::iter::once(&(n, m))) {
        for (k, j) in (cj..pj).enumerate() {
            if bi + k < pi {
                out[j] = Align::Changed(bi + k);
            }
        }
        if pj < m {
            out[pj] = Align::Same(pi);
        }
        bi = pi + 1;
        cj = pj + 1;
    }
    // Leftovers in different gaps (a call moved past another) still pair up in order, so
    // only a surplus of calls counts as new.
    let used: Vec<usize> = out.iter().filter_map(|a| match a { Align::Same(b) | Align::Changed(b) => Some(*b), Align::New => None }).collect();
    let mut spare = (0..n).filter(|b| !used.contains(b));
    for a in out.iter_mut().filter(|a| **a == Align::New) {
        match spare.next() {
            Some(b) => *a = Align::Changed(b),
            None => break,
        }
    }
    out
}

/// What got riskier in `cur` compared with `base`. Items are grouped by (file, function,
/// tool or kind) and aligned by order within each group, never by line number, so edits
/// that only move code do not count.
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
        // Column and reach identify a call well across vertical moves; when they differ the
        // leftovers still pair up in order, and exposure is then decided by counts below.
        let al = align(base_group, cur_group, |a: &SinkRecord, b: &SinkRecord| a.reachable_from == b.reachable_from && a.column == b.column);
        let mut new_u = 0;
        let mut new_s = 0;
        for (s, a) in cur_group.iter().zip(&al) {
            if *a != Align::New {
                continue;
            }
            if s.reachable_from.untrusted || s.reachable_from.secret {
                new_u += s.reachable_from.untrusted as usize;
                new_s += s.reachable_from.secret as usize;
                d.new_sinks.push(SinkChange { sink: (*s).clone(), change: "new".into() });
            } else {
                d.new_unexposed_sinks.push((*s).clone());
            }
        }
        // Exposure: more calls of this tool reachable from untrusted (or secret) data than
        // the baseline had, beyond what the new calls account for.
        let count = |g: &[&SinkRecord], f: fn(&Reach) -> bool| g.iter().filter(|s| f(&s.reachable_from)).count();
        let need_u = count(cur_group, |r| r.untrusted).saturating_sub(count(base_group, |r| r.untrusted) + new_u);
        let need_s = count(cur_group, |r| r.secret).saturating_sub(count(base_group, |r| r.secret) + new_s);
        if need_u + need_s > 0 {
            let gained = |i: usize, f: fn(&Reach) -> bool| match al[i] {
                Align::Changed(b) => f(&cur_group[i].reachable_from) && !f(&base_group[b].reachable_from),
                _ => false,
            };
            let mut flagged = vec![false; cur_group.len()];
            for (need, f) in [(need_u, (|r: &Reach| r.untrusted) as fn(&Reach) -> bool), (need_s, |r: &Reach| r.secret)] {
                let mut left = need.saturating_sub((0..cur_group.len()).filter(|&i| flagged[i] && f(&cur_group[i].reachable_from)).count());
                // Prefer calls that visibly gained the label, then any other call carrying it, latest first.
                let order: Vec<usize> = (0..cur_group.len()).filter(|&i| gained(i, f)).chain((0..cur_group.len()).rev().filter(|&i| al[i] != Align::New && f(&cur_group[i].reachable_from))).collect();
                for i in order {
                    if left == 0 {
                        break;
                    }
                    if !flagged[i] {
                        flagged[i] = true;
                        left -= 1;
                    }
                }
            }
            for (s, _) in cur_group.iter().zip(&flagged).filter(|(_, f)| **f) {
                d.new_sinks.push(SinkChange { sink: (*s).clone(), change: "exposure".into() });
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
        let same = |a: &CastRecord, b: &CastRecord| a.column == b.column && a.options == b.options && a.times == b.times && (a.bits - b.bits).abs() < 1e-9;
        let al = align(base_group, cur_group, same);
        // A changed site (different value count or trip count) is the same site; growth shows in endorsed bits.
        d.new_casts.extend(cur_group.iter().zip(&al).filter(|(_, a)| **a == Align::New).map(|(c, _)| (*c).clone()));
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
    lumvar_types::flow::fmt_bits(b)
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

fn html_esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Self-contained, print-friendly HTML compliance audit report (no external CSS/JS).
pub fn html(cert: &Certificate, diff: Option<&Diff>) -> String {
    let pass = cert.verdict == "pass";
    let badge_class = if pass { "badge pass" } else { "badge fail" };
    let badge_text = if pass { "PASS" } else { "FAIL" };
    let mut out = String::from(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>Lumvar Security Audit Certificate</title>\n<style>\nbody{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#111827;background:#f9fafb;margin:0;padding:32px;line-height:1.5}\n.wrap{max-width:1040px;margin:0 auto;background:#fff;border:1px solid #e5e7eb;border-radius:10px;padding:32px}\nh1{margin:0 0 6px;font-size:24px}\nh2{margin:28px 0 10px;font-size:17px;border-bottom:1px solid #e5e7eb;padding-bottom:6px}\n.meta{color:#4b5563;font-size:13px}\n.header{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;flex-wrap:wrap}\n.badge{display:inline-block;padding:6px 14px;border-radius:999px;font-weight:700;font-size:13px;letter-spacing:.04em}\n.pass{background:#dcfce7;color:#166534;border:1px solid #86efac}\n.fail{background:#fee2e2;color:#991b1b;border:1px solid #fca5a5}\n.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:20px 0}\n.kpi{background:#f9fafb;border:1px solid #e5e7eb;border-radius:8px;padding:12px 14px}\n.kpi .label{font-size:12px;color:#6b7280;text-transform:uppercase;letter-spacing:.04em}\n.kpi .val{font-size:22px;font-weight:700;margin-top:2px}\ntable{width:100%;border-collapse:collapse;font-size:13px;margin-top:8px}\nth,td{text-align:left;padding:8px 10px;border-bottom:1px solid #e5e7eb;vertical-align:top}\nth{background:#f3f4f6;color:#374151;font-weight:600}\ncode{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;background:#f3f4f6;padding:1px 5px;border-radius:4px}\n.ok{color:#166534;font-weight:600}.bad{color:#991b1b;font-weight:600}\n@media print{body{background:#fff;padding:0}.wrap{border:none;padding:0}}\n</style>\n</head>\n<body>\n<div class=\"wrap\">\n",
    );
    out.push_str(&format!(
        "<div class=\"header\"><div><h1>Lumvar Security Audit Certificate</h1><div class=\"meta\">Compiler: <code>{} {}</code> &middot; Format v{} &middot; Deterministic certificate (no timestamps)</div></div><span class=\"{badge_class}\">{badge_text}</span></div>\n",
        html_esc(&cert.compiler.name),
        html_esc(&cert.compiler.version),
        cert.format
    ));
    out.push_str(&format!(
        "<div class=\"kpis\"><div class=\"kpi\"><div class=\"label\">Audited Files</div><div class=\"val\">{}</div></div><div class=\"kpi\"><div class=\"label\">Sinks</div><div class=\"val\">{}</div></div><div class=\"kpi\"><div class=\"label\">Casts / Gates</div><div class=\"val\">{}</div></div><div class=\"kpi\"><div class=\"label\">Endorsed Bits</div><div class=\"val\">{}</div></div><div class=\"kpi\"><div class=\"label\">Violations</div><div class=\"val\">{}</div></div></div>\n",
        cert.sources.len(),
        cert.sinks.len(),
        cert.casts.len(),
        html_esc(&bits(cert.endorsed_bits())),
        cert.violations.len()
    ));

    if let Some(d) = diff {
        let status = if d.riskier { "Riskier than baseline" } else { "No new risk vs baseline" };
        out.push_str(&format!("<h2>Baseline Diff (<code>{}</code>)</h2><p><strong>{}</strong></p>\n", html_esc(&d.baseline), html_esc(status)));
        if d.riskier {
            out.push_str("<table><thead><tr><th>Change</th><th>Location</th><th>Detail</th></tr></thead><tbody>\n");
            for s in &d.new_sinks {
                let what = if s.change == "new" { "New sink" } else { "Sink exposure grew" };
                out.push_str(&format!(
                    "<tr><td>{}</td><td><code>{}:{}</code> in <code>{}</code></td><td><code>{}</code> ({}) reachable from {}</td></tr>\n",
                    what,
                    html_esc(&s.sink.file),
                    s.sink.line,
                    html_esc(&s.sink.function),
                    html_esc(&s.sink.tool),
                    html_esc(&s.sink.kind),
                    html_esc(reach_text(s.sink.reachable_from))
                ));
            }
            for c in &d.new_casts {
                out.push_str(&format!(
                    "<tr><td>New <code>{}</code></td><td><code>{}:{}</code> in <code>{}</code></td><td>{} bit(s) &times; {} run(s)</td></tr>\n",
                    html_esc(&c.kind),
                    html_esc(&c.file),
                    c.line,
                    html_esc(&c.function),
                    html_esc(&bits(c.bits)),
                    c.times
                ));
            }
            for b in &d.grown_endorsements {
                out.push_str(&format!(
                    "<tr><td>Endorsed bits grew</td><td><code>{}</code> in <code>{}</code></td><td>{} &rarr; {} bit(s)</td></tr>\n",
                    html_esc(&b.function),
                    html_esc(&b.file),
                    html_esc(&bits(b.before)),
                    html_esc(&bits(b.after))
                ));
            }
            for v in &d.new_violations {
                out.push_str(&format!(
                    "<tr><td>New violation <code>{}</code></td><td><code>{}:{}</code></td><td>{}</td></tr>\n",
                    html_esc(&v.code),
                    html_esc(&v.file),
                    v.line,
                    html_esc(&v.message)
                ));
            }
            out.push_str("</tbody></table>\n");
        }
    }

    if !cert.violations.is_empty() {
        out.push_str("<h2>Violations</h2><table><thead><tr><th>Code</th><th>Location</th><th>Message</th></tr></thead><tbody>\n");
        for v in &cert.violations {
            out.push_str(&format!(
                "<tr><td><a href=\"{}\"><code>{}</code></a></td><td><code>{}:{}</code></td><td>{}</td></tr>\n",
                html_esc(&docs_url(&v.code)),
                html_esc(&v.code),
                html_esc(&v.file),
                v.line,
                html_esc(&v.message)
            ));
        }
        out.push_str("</tbody></table>\n");
    }

    out.push_str("<h2>Sinks &amp; Data Flow</h2>");
    if cert.sinks.is_empty() {
        out.push_str("<p class=\"meta\">No <code>@privileged</code> or <code>@egress</code> sinks called.</p>\n");
    } else {
        out.push_str("<table><thead><tr><th>Tool</th><th>Kind</th><th>Location</th><th>Function</th><th>Reachable From</th><th>Status</th></tr></thead><tbody>\n");
        for s in &cert.sinks {
            let (cls, txt) = if s.ok { ("ok", "OK") } else { ("bad", "VIOLATION") };
            out.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td><td><code>{}:{}</code></td><td><code>{}</code></td><td>{}</td><td class=\"{cls}\">{txt}</td></tr>\n",
                html_esc(&s.tool),
                html_esc(&s.kind),
                html_esc(&s.file),
                s.line,
                html_esc(&s.function),
                html_esc(reach_text(s.reachable_from))
            ));
        }
        out.push_str("</tbody></table>\n");
    }

    out.push_str("<h2>Endorsement &amp; Approval Gates</h2>");
    if cert.casts.is_empty() {
        out.push_str("<p class=\"meta\">No <code>endorse</code>, <code>endorse_in</code>, <code>approve</code>, or <code>declassify</code> sites.</p>\n");
    } else {
        out.push_str("<table><thead><tr><th>Kind</th><th>Location</th><th>Function</th><th>Options</th><th>Bits</th><th>Runs</th><th>Total Bits</th></tr></thead><tbody>\n");
        for c in &cert.casts {
            let opts = c.options.map(|o| o.to_string()).unwrap_or_else(|| "—".into());
            out.push_str(&format!(
                "<tr><td><code>{}</code></td><td><code>{}:{}</code></td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
                html_esc(&c.kind),
                html_esc(&c.file),
                c.line,
                html_esc(&c.function),
                html_esc(&opts),
                html_esc(&bits(c.bits)),
                c.times,
                html_esc(&bits(c.total_bits))
            ));
        }
        out.push_str("</tbody></table>\n");
    }

    out.push_str("<h2>Evidence Hashes (SHA-256)</h2><table><thead><tr><th>Type</th><th>Path</th><th>SHA-256</th></tr></thead><tbody>\n");
    for s in &cert.sources {
        out.push_str(&format!("<tr><td>Source</td><td><code>{}</code></td><td><code>{}</code></td></tr>\n", html_esc(&s.file), html_esc(&s.sha256)));
    }
    for p in &cert.policies {
        out.push_str(&format!("<tr><td>Policy</td><td><code>{}</code></td><td><code>{}</code></td></tr>\n", html_esc(&p.file), html_esc(&p.sha256)));
    }
    if cert.policies.is_empty() {
        out.push_str("<tr><td>Policy</td><td colspan=\"2\" class=\"meta\">None applied</td></tr>\n");
    }
    out.push_str("</tbody></table>\n</div>\n</body>\n</html>\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sink(line: usize, untrusted: bool, secret: bool) -> SinkRecord {
        SinkRecord { file: "a.lum".into(), function: "main".into(), tool: "send".into(), kind: "egress".into(), line, column: 1, ok: true, reachable_from: Reach { untrusted, secret } }
    }

    fn cert(sinks: Vec<SinkRecord>) -> Certificate {
        let mut c = Certificate::new();
        c.sinks = sinks;
        c.finish();
        c
    }

    #[test]
    fn align_matches_by_order_not_line() {
        let b = [sink(10, false, false), sink(20, true, false)];
        let c = [sink(1, false, false), sink(15, false, true), sink(99, true, false)];
        let (br, cr): (Vec<&SinkRecord>, Vec<&SinkRecord>) = (b.iter().collect(), c.iter().collect());
        let al = align(&br, &cr, |x: &SinkRecord, y: &SinkRecord| x.reachable_from == y.reachable_from);
        assert_eq!(al, vec![Align::Same(0), Align::New, Align::Same(1)]);
    }

    #[test]
    fn shifted_lines_blame_the_inserted_call() {
        // A new exposed call inserted before an existing one: every line after it moved.
        let base = cert(vec![sink(10, true, false), sink(20, false, false)]);
        let cur = cert(vec![sink(5, false, true), sink(12, true, false), sink(22, false, false)]);
        let d = diff(&base, &cur, "b");
        assert_eq!(d.new_sinks.len(), 1, "{d:?}");
        assert_eq!(d.new_sinks[0].sink.line, 5);
        assert_eq!(d.new_sinks[0].change, "new");
        // Pure line shift: nothing to report.
        let moved = cert(vec![sink(30, true, false), sink(40, false, false)]);
        assert!(!diff(&base, &moved, "b").riskier);
    }

    #[test]
    fn exposure_compares_counts_per_group() {
        // Base already has one untrusted-reachable call; now two are. One exposure, not zero.
        let base = cert(vec![sink(10, true, false), sink(20, false, false)]);
        let cur = cert(vec![sink(10, true, false), sink(20, true, false)]);
        let d = diff(&base, &cur, "b");
        assert!(d.riskier);
        assert_eq!(d.new_sinks.len(), 1, "{d:?}");
        assert_eq!(d.new_sinks[0].change, "exposure");
        assert_eq!(d.new_sinks[0].sink.line, 20);
        // Reordering which call is exposed keeps the count: not riskier.
        let swapped = cert(vec![sink(10, false, false), sink(20, true, false)]);
        assert!(!diff(&base, &swapped, "b").riskier, "{:?}", diff(&base, &swapped, "b"));
        // Gaining secret reach on a call is counted separately from untrusted reach.
        let both = cert(vec![sink(10, true, true), sink(20, false, false)]);
        let d = diff(&base, &both, "b");
        assert_eq!(d.new_sinks.len(), 1);
        assert!(d.new_sinks[0].sink.reachable_from.secret);
    }

    #[test]
    fn artifact_location_is_relative_or_file_uri() {
        let cwd = std::env::current_dir().unwrap();
        let rel = artifact_location("./src/report.rs");
        assert_eq!(rel["uriBaseId"], "%SRCROOT%");
        assert!(!rel["uri"].as_str().unwrap().starts_with('.'));
        let abs = artifact_location(&cwd.join("src/report.rs").to_string_lossy());
        assert_eq!(abs, rel, "absolute paths under the root become relative");
        let outside = artifact_location("/definitely/not/under/the/repo.lum");
        // On Windows the absolute path also carries the current drive (file:///D:/...).
        let uri = outside["uri"].as_str().unwrap();
        assert!(uri.starts_with("file:///") && uri.ends_with("/definitely/not/under/the/repo.lum"), "{uri}");
        assert!(outside.get("uriBaseId").is_none());
    }

    #[test]
    fn baseline_format_is_read() {
        assert!(load_baseline(r#"{"certificate":{"format":1}}"#).is_ok());
        assert!(load_baseline(r#"{"certificate":{"format":99}}"#).is_ok(), "other formats warn, not fail");
        assert!(load_baseline(r#"{"nope":1}"#).is_err());
    }

    #[test]
    fn html_report_escapes_untrusted_text() {
        let mut c = Certificate::new();
        c.sinks.push(sink(10, true, false));
        c.sinks[0].tool = "<script>alert(1)</script>".into();
        c.finish();
        let out = html(&c, None);
        assert!(out.starts_with("<!doctype html>"));
        assert!(!out.contains("<script>alert(1)</script>"));
        assert!(out.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    }
}
