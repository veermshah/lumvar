use std::path::PathBuf;
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn veer(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_veer")).args(args).current_dir(root()).output().unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into(), String::from_utf8_lossy(&out.stderr).into())
}

fn examples() -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(root().join("examples")).unwrap().map(|e| format!("examples/{}", e.unwrap().file_name().to_string_lossy())).filter(|p| p.ends_with(".veer")).collect();
    v.sort();
    v
}

#[test]
fn every_example_checks() {
    for ex in examples() {
        let (code, out, err) = veer(&["check", &ex]);
        assert_eq!(code, 0, "{ex}\n{out}\n{err}");
        assert!(out.starts_with("ok:"), "{ex}: {out}");
    }
}

#[test]
fn every_example_runs_within_its_plan() {
    for ex in examples() {
        let (code, _out, err) = veer(&["run", &ex, "--stats"]);
        assert_eq!(code, 0, "{ex}\n{err}");
        assert!(!err.contains('✗'), "{ex}: measured exceeded plan\n{err}");
    }
}

#[test]
fn plan_json_is_valid() {
    let (code, out, _) = veer(&["plan", "examples/review.veer", "--entry", "review", "--json"]);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert!(v[0]["peak_kv_bytes"].as_f64().unwrap() > 0.0);
    assert!(!v[0]["trace"].as_array().unwrap().is_empty());
}

#[test]
fn ui_tests_report_expected_codes() {
    let dir = root().join("tests/ui");
    let mut n = 0;
    for e in std::fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        if p.extension().map(|x| x != "veer").unwrap_or(true) {
            continue;
        }
        let text = std::fs::read_to_string(&p).unwrap();
        let expect = text.lines().next().unwrap().trim_start_matches("// expect:").trim().to_string();
        let rel = format!("tests/ui/{}", p.file_name().unwrap().to_string_lossy());
        let (code, _, err) = veer(&["check", &rel]);
        assert_eq!(code, 1, "{rel} should fail\n{err}");
        assert!(err.contains(&format!("[{expect}]")), "{rel}: expected {expect}\n{err}");
        n += 1;
    }
    assert!(n >= 5);
}

#[test]
fn explain_and_version() {
    let (code, out, _) = veer(&["explain", "V0101"]);
    assert_eq!(code, 0);
    assert!(out.contains("use of moved context"));
    let (code, out, _) = veer(&["--version"]);
    assert_eq!(code, 0);
    assert!(out.starts_with("veer "));
}

#[test]
fn audit_certifies_the_inbox_agent() {
    let (code, out, err) = veer(&["audit", "examples/inbox_agent.veer"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(out.contains("✓ sink") && !out.contains("✗"), "{out}");
    assert!(out.contains("6.34 endorsed bit(s)"), "{out}");
    let (code, out, _) = veer(&["audit", "examples/inbox_agent.veer", "--json"]);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["violations"], 0);
    let f = &v["functions"][0];
    assert_eq!(f["ok"], true);
    assert_eq!(f["sinks"].as_array().unwrap().len(), 3);
    assert!(f["endorsed_bits"].as_f64().unwrap() <= f["budget_bits"].as_f64().unwrap());
}

#[test]
fn audit_reports_violations_with_exit_code_1() {
    let (code, out, err) = veer(&["audit", "tests/ui/flow_injected_recipient.veer"]);
    assert_eq!(code, 1);
    assert!(out.contains("✗ sink"), "{out}");
    assert!(err.contains("[V0400]"), "{err}");
}

// ------------------------------------------------------------------ CI gate: formats, certificate, baseline, exit codes

fn veer_in(dir: &std::path::Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_veer")).args(args).current_dir(dir).output().unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into(), String::from_utf8_lossy(&out.stderr).into())
}

fn json(s: &str) -> serde_json::Value {
    serde_json::from_str(s).unwrap_or_else(|e| panic!("not JSON ({e}):\n{s}"))
}

fn scratch(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn check_json_reports_diagnostics_with_positions() {
    for flag in [&["--format", "json"][..], &["--json"][..]] {
        let mut args = vec!["check", "tests/ui/budget_exceeded.veer"];
        args.extend_from_slice(flag);
        let (code, out, _) = veer(&args);
        assert_eq!(code, 1);
        let v = json(&out);
        assert_eq!(v["ok"], false);
        assert_eq!(v["tool"]["name"], "veer");
        let d = &v["diagnostics"][0];
        assert_eq!(d["file"], "tests/ui/budget_exceeded.veer");
        assert_eq!(d["code"], "V0200");
        assert_eq!(d["severity"], "error");
        assert!(d["start_line"].as_u64().unwrap() >= 1 && d["start_column"].as_u64().unwrap() >= 1);
        assert!(d["end_line"].as_u64().unwrap() >= d["start_line"].as_u64().unwrap());
        assert!(d["message"].as_str().unwrap().len() > 3);
        assert!(d["labels"].is_array() && d["notes"].is_array());
        assert!(d["help"].as_str().unwrap().contains("veer explain V0200"));
        assert_eq!(d["docs_url"], "https://veer-lang.vercel.app/errors/v0200/");
    }
    let (code, out, _) = veer(&["check", "examples/hello.veer", "--format", "json"]);
    assert_eq!(code, 0);
    let v = json(&out);
    assert_eq!(v["ok"], true);
    assert_eq!(v["errors"], 0);
    assert!(v["files"][0]["plans"][0]["peak_kv_bytes"].as_f64().unwrap() > 0.0);
}

fn assert_sarif_shape(v: &serde_json::Value) {
    assert_eq!(v["version"], "2.1.0");
    assert!(v["$schema"].as_str().unwrap().contains("sarif"));
    let runs = v["runs"].as_array().unwrap();
    assert_eq!(runs.len(), 1);
    let driver = &runs[0]["tool"]["driver"];
    assert_eq!(driver["name"], "veer");
    assert_eq!(driver["version"], env!("CARGO_PKG_VERSION"));
    assert!(driver["informationUri"].as_str().unwrap().starts_with("https://"));
    let rules = driver["rules"].as_array().unwrap();
    let (_, list, _) = veer(&["explain"]);
    assert_eq!(rules.len(), list.lines().count(), "one rule per registered code");
    for r in rules {
        let id = r["id"].as_str().unwrap();
        assert!(r["helpUri"].as_str().unwrap().ends_with(&format!("/errors/{}/", id.to_lowercase())));
        assert!(!r["shortDescription"]["text"].as_str().unwrap().is_empty());
        let n: u32 = id[1..].parse().unwrap();
        let tags: Vec<&str> = r["properties"]["tags"].as_array().unwrap().iter().map(|t| t.as_str().unwrap()).collect();
        if id.starts_with('V') && (400..=429).contains(&n) {
            let sev: f64 = r["properties"]["security-severity"].as_str().unwrap().parse().unwrap();
            assert!((0.0..=10.0).contains(&sev) && sev > 0.0, "{id}");
            assert!(tags.contains(&"security"), "{id}");
        } else {
            assert!(r["properties"].get("security-severity").is_none(), "{id}");
            assert!(!tags.contains(&"security"), "{id}");
        }
    }
    for res in runs[0]["results"].as_array().unwrap() {
        let id = res["ruleId"].as_str().unwrap();
        let idx = res["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(rules[idx]["id"], id);
        assert!(["error", "warning", "note"].contains(&res["level"].as_str().unwrap()));
        assert!(!res["message"]["text"].as_str().unwrap().is_empty());
        let loc = &res["locations"][0]["physicalLocation"];
        assert!(!loc["artifactLocation"]["uri"].as_str().unwrap().starts_with("./"));
        let reg = &loc["region"];
        for k in ["startLine", "startColumn", "endLine", "endColumn"] {
            assert!(reg[k].as_u64().unwrap() >= 1, "{k} must be 1-based: {reg}");
        }
    }
}

#[test]
fn sarif_output_is_valid_for_code_scanning() {
    let (code, out, _) = veer(&["audit", "tests/ui/flow_injected_recipient.veer", "--format", "sarif"]);
    assert_eq!(code, 1);
    let v = json(&out);
    assert_sarif_shape(&v);
    let res = &v["runs"][0]["results"][0];
    assert_eq!(res["ruleId"], "V0400");
    assert_eq!(res["level"], "error");
    assert_eq!(res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "tests/ui/flow_injected_recipient.veer");
    assert!(res["relatedLocations"].as_array().map(|a| !a.is_empty()).unwrap_or(false));

    let (code, out, _) = veer(&["check", "examples", "tests/ui/max_ctx.veer", "--format", "sarif"]);
    assert_eq!(code, 1);
    let v = json(&out);
    assert_sarif_shape(&v);
    assert!(v["runs"][0]["results"].as_array().unwrap().iter().any(|r| r["ruleId"] == "V0202"));

    let (code, out, _) = veer(&["check", "examples/hello.veer", "--format", "sarif"]);
    assert_eq!(code, 0);
    assert!(json(&out)["runs"][0]["results"].as_array().unwrap().is_empty());
}

#[test]
fn multiple_files_and_directories_aggregate() {
    let n = examples().len();
    let (code, out, err) = veer(&["check", "examples"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.lines().filter(|l| l.starts_with("ok: examples/")).count(), n, "{out}");
    assert!(out.contains(&format!("checked {n} file(s)")), "{out}");

    let (code, out, err) = veer(&["check", "examples", "tests/ui/budget_exceeded.veer", "--format", "json"]);
    assert_eq!(code, 1, "{err}");
    let v = json(&out);
    assert_eq!(v["files"].as_array().unwrap().len(), n + 1);
    assert!(v["diagnostics"].as_array().unwrap().iter().filter(|d| d["severity"] == "error").all(|d| d["file"] == "tests/ui/budget_exceeded.veer"));

    // Listing a file twice, or a file inside a listed directory, audits it once.
    let (code, out, _) = veer(&["audit", "examples", "examples/inbox_agent.veer", "./examples/inbox_agent.veer", "--format", "json"]);
    assert_eq!(code, 0);
    let v = json(&out);
    assert_eq!(v["files"].as_array().unwrap().len(), n);
    assert_eq!(v["certificate"]["sources"].as_array().unwrap().len(), n);
    assert!(v.get("file").is_none(), "`file` is only set for a single-file audit");

    let (code, _, err) = veer(&["audit", "examples", "tests/ui/flow_exfiltration.veer"]);
    assert_eq!(code, 1);
    assert!(err.contains("[V0402]"), "{err}");
}

#[test]
fn audit_certificate_hashes_sources_and_lists_sinks() {
    use sha2::{Digest, Sha256};
    let (code, out, _) = veer(&["audit", "examples/inbox_agent.veer", "--format", "json"]);
    assert_eq!(code, 0);
    let v = json(&out);
    let cert = &v["certificate"];
    assert_eq!(cert["compiler"]["name"], "veer");
    assert_eq!(cert["compiler"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(cert["verdict"], "pass");
    let bytes = std::fs::read(root().join("examples/inbox_agent.veer")).unwrap();
    let want: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(cert["sources"][0]["file"], "examples/inbox_agent.veer");
    assert_eq!(cert["sources"][0]["sha256"], want);
    let sinks = cert["sinks"].as_array().unwrap();
    let tools: Vec<&str> = sinks.iter().map(|s| s["tool"].as_str().unwrap()).collect();
    assert_eq!(tools, ["archive", "flag", "send_email"]);
    assert!(sinks.iter().all(|s| s["line"].as_u64().unwrap() >= 1 && s["column"].as_u64().unwrap() >= 1));
    assert_eq!(sinks[2]["kind"], "privileged+egress");
    let casts = cert["casts"].as_array().unwrap();
    assert_eq!(casts.len(), 1);
    assert_eq!(casts[0]["kind"], "endorse");
    assert_eq!(casts[0]["options"], 3);
    assert!((casts[0]["total_bits"].as_f64().unwrap() - 6.34).abs() < 0.01);
    // Deterministic: byte-identical across runs, no timestamps.
    let (_, again, _) = veer(&["audit", "examples/inbox_agent.veer", "--format", "json"]);
    assert_eq!(out, again);
    assert!(!out.contains("timestamp") && !out.contains("generated_at"));

    let (code, out, _) = veer(&["audit", "tests/ui/flow_exfiltration.veer", "--json"]);
    assert_eq!(code, 1);
    let cert = &json(&out)["certificate"];
    assert_eq!(cert["verdict"], "fail");
    assert_eq!(cert["violations"][0]["code"], "V0402");
}

/// Two copies of the inbox agent: `base` as shipped, `head` with a second endorse
/// that drives a second privileged call, and a raised budget so it still passes.
fn baseline_fixture(name: &str) -> (PathBuf, PathBuf) {
    let dir = scratch(name);
    let text = std::fs::read_to_string(root().join("examples/inbox_agent.veer")).unwrap();
    let head = text.replace("endorse = 8bits", "endorse = 16bits").replace(
        "    if action == \"flag\" { let r = flag(id) }\n",
        "    if action == \"flag\" { let r = flag(id) }\n    let again = endorse(verdict)\n    if again == \"keep\" { let r2 = flag(id) }\n",
    );
    assert_ne!(head, text);
    for (sub, body) in [("base", &text), ("head", &head)] {
        std::fs::create_dir_all(dir.join(sub).join("agents")).unwrap();
        std::fs::write(dir.join(sub).join("agents/inbox.veer"), body).unwrap();
    }
    let (code, out, err) = veer_in(&dir.join("base"), &["audit", "agents", "--format", "json"]);
    assert_eq!(code, 0, "{err}");
    std::fs::write(dir.join("base.json"), out).unwrap();
    (dir.join("head"), dir.join("base.json"))
}

#[test]
fn baseline_diff_reports_what_got_riskier() {
    let (head, base) = baseline_fixture("baseline_diff");
    let base = base.to_string_lossy().to_string();
    let (code, out, err) = veer_in(&head, &["audit", "agents", "--baseline", &base, "--format", "json"]);
    assert_eq!(code, 0, "riskier but no violations and no --fail-on-new: {err}");
    let d = &json(&out)["diff"];
    assert_eq!(d["riskier"], true);
    assert_eq!(d["new_casts"].as_array().unwrap().len(), 1);
    assert_eq!(d["new_casts"][0]["kind"], "endorse");
    let sinks = d["new_sinks"].as_array().unwrap();
    assert_eq!(sinks.len(), 1, "{d}");
    assert_eq!(sinks[0]["tool"], "flag");
    assert_eq!(sinks[0]["change"], "new");
    assert_eq!(sinks[0]["reachable_from"]["untrusted"], true);
    let g = &d["grown_endorsements"][0];
    assert!(g["after"].as_f64().unwrap() > g["before"].as_f64().unwrap());
    assert!(d["new_violations"].as_array().unwrap().is_empty());

    let (code, _, _) = veer_in(&head, &["audit", "agents", "--baseline", &base, "--fail-on-new"]);
    assert_eq!(code, 1, "--fail-on-new exits 1 when something got riskier");

    let (code, md, _) = veer_in(&head, &["audit", "agents", "--baseline", &base, "--format", "markdown"]);
    assert_eq!(code, 0);
    assert!(md.starts_with("## Lumvar security audit"), "{md}");
    assert!(md.contains("### Riskier than the base branch"), "{md}");
    assert!(md.contains("| New `endorse` |") && md.contains("| Endorsed bits grew |"), "{md}");
    assert!(!md.contains('\u{2014}'), "no em dashes");

    let (code, human, _) = veer_in(&head, &["audit", "agents", "--baseline", &base]);
    assert_eq!(code, 0);
    assert!(human.contains("changes versus baseline") && human.contains("new endorse"), "{human}");
}

#[test]
fn baseline_diff_is_quiet_when_nothing_changed() {
    let (head, base) = baseline_fixture("baseline_same");
    let base_dir = head.parent().unwrap().join("base");
    let base = base.to_string_lossy().to_string();
    let (code, out, err) = veer_in(&base_dir, &["audit", "agents", "--baseline", &base, "--fail-on-new", "--format", "json"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(json(&out)["diff"]["riskier"], false);
    let (_, md, _) = veer_in(&base_dir, &["audit", "agents", "--baseline", &base, "--format", "markdown"]);
    assert!(md.contains("No new risk"), "{md}");
    // A bare certificate (or an empty one, as the Action writes when the base has no files) is accepted.
    std::fs::write(head.parent().unwrap().join("empty.json"), r#"{"certificate":{}}"#).unwrap();
    let (code, _, err) = veer_in(&base_dir, &["audit", "agents", "--baseline", "../empty.json", "--fail-on-new"]);
    assert_eq!(code, 1, "everything is new versus an empty baseline: {err}");
}

#[test]
fn exit_codes_are_documented_and_stable() {
    let (code, out, _) = veer(&["--help"]);
    assert_eq!(code, 0);
    for line in ["0  success", "1  diagnostics", "2  usage or I/O", "3  runtime"] {
        assert!(out.contains(line), "--help must document `{line}`\n{out}");
    }
    let (_, out, _) = veer(&["audit", "--help"]);
    assert!(out.contains("Exit codes:") && out.contains("--baseline") && out.contains("--fail-on-new"), "{out}");

    // 0: clean.
    assert_eq!(veer(&["check", "examples/hello.veer"]).0, 0);
    // 1: diagnostics and violations.
    assert_eq!(veer(&["check", "tests/ui/max_ctx.veer"]).0, 1);
    assert_eq!(veer(&["audit", "tests/ui/flow_secret_branch.veer", "--format", "sarif"]).0, 1);
    // 2: usage and I/O.
    assert_eq!(veer(&["check", "no/such/file.veer"]).0, 2);
    assert_eq!(veer(&["check", "--bogus-flag", "examples/hello.veer"]).0, 2);
    assert_eq!(veer(&["check", "examples/hello.veer", "--format", "markdown"]).0, 2);
    assert_eq!(veer(&["audit", "examples/hello.veer", "--fail-on-new"]).0, 2, "--fail-on-new requires --baseline");
    assert_eq!(veer(&["audit", "examples/hello.veer", "--baseline", "no/such/base.json"]).0, 2);
    assert_eq!(veer(&["audit", "examples/hello.veer", "--baseline", "examples/hello.veer"]).0, 2, "malformed baseline");
    assert_eq!(veer(&["audit", "examples/hello.veer", "--json", "--format", "sarif"]).0, 2, "--json conflicts with --format");
    // 3: runtime error.
    let dir = scratch("exit_runtime");
    std::fs::write(dir.join("div.veer"), "fn main() {\n  let a = 0\n  print(1 / a)\n}\n").unwrap();
    assert_eq!(veer_in(&dir, &["run", "div.veer"]).0, 3);
}
