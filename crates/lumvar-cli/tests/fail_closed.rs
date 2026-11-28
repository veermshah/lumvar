//! `lumvar run` fails closed: unbound tools are errors unless `--mock-tools` is given,
//! tool arguments are JSON on stdin unless `--tool-env-args`, and tool calls time out.
use std::path::PathBuf;
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn lumvar(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_lumvar")).args(args).current_dir(root()).output().unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into(), String::from_utf8_lossy(&out.stderr).into())
}

#[test]
fn unbound_tool_fails_unless_mock_tools() {
    let (code, _, err) = lumvar(&["run", "examples/inbox_agent.lum"]);
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("tool `read_email` is not bound"), "{err}");
    assert!(err.contains("--mock-tools"), "{err}");
    let (code, _, err) = lumvar(&["run", "examples/inbox_agent.lum", "--mock-tools"]);
    assert_eq!(code, 0, "{err}");
}

#[cfg(unix)]
#[test]
fn tool_flags_control_arguments_and_timeout() {
    let dir = std::env::temp_dir().join(format!("lumvar-fail-closed-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("t.lum");
    std::fs::write(&file, "tool search(q: str<=32) -> str<=64\nfn main() {\n  let r = search(\"hello\")\n  print(r)\n}\n").unwrap();
    let f = file.to_str().unwrap();
    let env_cmd = r#"search=cat >/dev/null; printf '%s' "${LUMVAR_ARG_Q:-unset}""#;
    let (code, out, err) = lumvar(&["run", f, "--tool", "search=cat"]);
    assert_eq!((code, out.trim()), (0, r#"{"q":"hello"}"#), "{err}");
    let (code, out, err) = lumvar(&["run", f, "--tool", env_cmd]);
    assert_eq!((code, out.trim()), (0, "unset"), "{err}");
    let (code, out, err) = lumvar(&["run", f, "--tool-env-args", "--tool", env_cmd]);
    assert_eq!((code, out.trim()), (0, "hello"), "{err}");
    let t0 = std::time::Instant::now();
    let (code, _, err) = lumvar(&["run", f, "--tool-timeout", "1", "--tool", "search=sleep 30; echo late"]);
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("timed out after 1s"), "{err}");
    assert!(t0.elapsed() < std::time::Duration::from_secs(15));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn run_help_states_the_runtime_guarantees() {
    let (code, out, _) = lumvar(&["run", "--help"]);
    assert_eq!(code, 0);
    for s in ["--mock-tools", "--tool-env-args", "--tool-timeout", "fails closed", "Runtime guarantees"] {
        assert!(out.contains(s), "missing {s:?} in:\n{out}");
    }
}

/// Ctrl-C (SIGINT) or SIGTERM to `lumvar` kills the running tool's process group,
/// even though the tool runs in its own group so that timeouts can kill it.
#[cfg(unix)]
#[test]
fn interrupt_kills_the_running_tool() {
    for sig in ["INT", "TERM"] {
        let dir = std::env::temp_dir().join(format!("lumvar-interrupt-{}-{sig}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("t.lum");
        let pidf = dir.join("pid");
        std::fs::write(&file, "tool search(q: str<=32) -> str<=64\nfn main() {\n  let r = search(\"hello\")\n  print(r)\n}\n").unwrap();
        let tool = format!("search=echo $$ > {}; sleep 30; echo late", pidf.display());
        let mut child = Command::new(env!("CARGO_BIN_EXE_lumvar")).args(["run", file.to_str().unwrap(), "--tool", &tool]).current_dir(root()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().unwrap();
        let t0 = std::time::Instant::now();
        let pgid = loop {
            if let Some(p) = std::fs::read_to_string(&pidf).ok().and_then(|s| s.trim().parse::<i32>().ok()) {
                break p;
            }
            assert!(t0.elapsed() < std::time::Duration::from_secs(10), "tool never started");
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        let alive = |pgid: i32| Command::new("kill").args(["-0", "--", &format!("-{pgid}")]).stderr(std::process::Stdio::null()).status().unwrap().success();
        assert!(alive(pgid));
        Command::new("kill").args(["-s", sig, &child.id().to_string()]).status().unwrap();
        let st = child.wait().unwrap();
        assert!(!st.success(), "{sig}: lumvar should die from the signal");
        let t1 = std::time::Instant::now();
        while alive(pgid) {
            assert!(t1.elapsed() < std::time::Duration::from_secs(5), "{sig}: tool group {pgid} survived");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
