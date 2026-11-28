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

#[test]
fn audit_shows_the_exploit_path() {
    let (code, out, err) = veer(&["audit", "tests/ui/flow_injected_recipient.veer"]);
    assert_eq!(code, 1);
    assert!(out.contains("1. line 8    untrusted text enters here (`fetch`)"), "{out}");
    assert!(out.contains("it becomes argument `to` of `send_email`"), "{out}");
    assert!(err.contains("= path:") && err.contains("= help:"), "{err}");
    let (code, out, _) = veer(&["audit", "tests/ui/flow_injected_recipient.veer", "--json"]);
    assert_eq!(code, 1);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let sink = &v["functions"][0]["sinks"][0];
    assert_eq!(sink["ok"], false);
    let path = sink["path"].as_array().unwrap();
    assert!(path.len() >= 3, "{path:?}");
    assert_eq!(path[0]["step"], 1);
    assert_eq!(path[0]["line"], 8);
    assert_eq!(path[0]["col"], 14);
    assert_eq!(path[0]["file"], "tests/ui/flow_injected_recipient.veer");
    let d = &v["violation_details"][0];
    assert_eq!(d["code"], "V0400");
    assert_eq!(d["path"].as_array().unwrap().len(), path.len());
    // A certified program has no paths.
    let (_, out, _) = veer(&["audit", "examples/inbox_agent.veer", "--json"]);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert!(v["functions"][0]["sinks"].as_array().unwrap().iter().all(|s| s["path"].as_array().unwrap().is_empty()));
    assert!(v["violation_details"].as_array().unwrap().is_empty());
}

#[test]
fn unbounded_loop_has_a_dedicated_error() {
    let (code, _, err) = veer(&["check", "tests/ui/unbounded_while.veer"]);
    assert_eq!(code, 1);
    assert!(err.contains("[V0003]") && err.contains("for i in 0..MAX"), "{err}");
    assert!(!err.contains("expected an expression"), "{err}");
}

#[test]
fn variables_named_while_or_loop_still_parse() {
    let dir = std::env::temp_dir().join(format!("veer-while-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("w.veer");
    std::fs::write(&f, "fn f(x: int) -> int { return x }\nfn main() {\n  let while = 1\n  let loop = while + 1\n  print(f(while))\n  while + 1\n  print(loop)\n}\n").unwrap();
    let (code, out, err) = veer(&["check", f.to_str().unwrap()]);
    assert!(!err.contains("[V0003]"), "{err}");
    assert_eq!(code, 0, "{out}\n{err}");
    let _ = std::fs::remove_dir_all(&dir);
}
