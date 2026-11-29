use std::path::PathBuf;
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
    let dir = root().join("tests/ui");
    let mut n = 0;
    for e in std::fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        if p.extension().map(|x| x != "lum").unwrap_or(true) {
            continue;
        }
        let text = std::fs::read_to_string(&p).unwrap();
        let expect = text.lines().next().unwrap().trim_start_matches("// expect:").trim().to_string();
        let rel = format!("tests/ui/{}", p.file_name().unwrap().to_string_lossy());
        let (code, _, err) = lumvar(&["check", &rel]);
        assert_eq!(code, 1, "{rel} should fail\n{err}");
        assert!(err.contains(&format!("[{expect}]")), "{rel}: expected {expect}\n{err}");
        n += 1;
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
    for f in ["LUMVAR.md", "AGENTS.md", "CLAUDE.md", ".claude/skills/lumvar/SKILL.md", ".mcp.json", "main.lum"] {
        assert!(dir.join(f).exists(), "{f} missing");
    }
    let agents = std::fs::read_to_string(dir.join("AGENTS.md")).unwrap();
    assert!(agents.contains("Keep this.") && agents.contains("lumvar check"));
    assert!(std::fs::read_to_string(dir.join("CLAUDE.md")).unwrap().contains("@AGENTS.md"));
    let mcp: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir.join(".mcp.json")).unwrap()).unwrap();
    assert!(mcp["mcpServers"]["lumvar"]["args"].as_array().unwrap().iter().any(|a| a == "mcp"));
    // Running init twice keeps one Lumvar section.
    let (code, _, _) = lumvar(&["init", dir.to_str().unwrap()]);
    assert_eq!(code, 0);
    let agents = std::fs::read_to_string(dir.join("AGENTS.md")).unwrap();
    assert_eq!(agents.matches("<!-- lumvar:start -->").count(), 1);
    // The starter program checks and passes the audit.
    let main = dir.join("main.lum");
    let (code, _, err) = lumvar(&["check", main.to_str().unwrap()]);
    assert_eq!(code, 0, "{err}");
    let (code, _, err) = lumvar(&["audit", main.to_str().unwrap()]);
    assert_eq!(code, 0, "{err}");
    // It runs on the simulator with placeholder tools, and fails closed without them.
    let (code, _, err) = lumvar(&["run", main.to_str().unwrap(), "--stats", "--mock-tools"]);
    assert_eq!(code, 0, "{err}");
    let (code, _, err) = lumvar(&["run", main.to_str().unwrap()]);
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("not bound"), "{err}");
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
    let run = &replies[4]["result"]["structuredContent"];
    assert_eq!(run["ok"], true);
    assert!(!run["output"].as_array().unwrap().is_empty(), "print output is captured, not written to stdout");
    assert_eq!(replies[5]["error"]["code"], -32601);
}
