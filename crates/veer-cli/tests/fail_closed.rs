//! `veer run` fails closed: unbound tools are errors unless `--mock-tools` is given,
//! tool arguments are JSON on stdin unless `--tool-env-args`, and tool calls time out.
use std::path::PathBuf;
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn veer(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_veer")).args(args).current_dir(root()).output().unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into(), String::from_utf8_lossy(&out.stderr).into())
}

#[test]
fn unbound_tool_fails_unless_mock_tools() {
    let (code, _, err) = veer(&["run", "examples/inbox_agent.veer"]);
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("tool `read_email` is not bound"), "{err}");
    assert!(err.contains("--mock-tools"), "{err}");
    let (code, _, err) = veer(&["run", "examples/inbox_agent.veer", "--mock-tools"]);
    assert_eq!(code, 0, "{err}");
}

#[cfg(unix)]
#[test]
fn tool_flags_control_arguments_and_timeout() {
    let dir = std::env::temp_dir().join(format!("veer-fail-closed-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("t.veer");
    std::fs::write(&file, "tool search(q: str<=32) -> str<=64\nfn main() {\n  let r = search(\"hello\")\n  print(r)\n}\n").unwrap();
    let f = file.to_str().unwrap();
    let env_cmd = r#"search=cat >/dev/null; printf '%s' "${VEER_ARG_Q:-unset}""#;
    let (code, out, err) = veer(&["run", f, "--tool", "search=cat"]);
    assert_eq!((code, out.trim()), (0, r#"{"q":"hello"}"#), "{err}");
    let (code, out, err) = veer(&["run", f, "--tool", env_cmd]);
    assert_eq!((code, out.trim()), (0, "unset"), "{err}");
    let (code, out, err) = veer(&["run", f, "--tool-env-args", "--tool", env_cmd]);
    assert_eq!((code, out.trim()), (0, "hello"), "{err}");
    let t0 = std::time::Instant::now();
    let (code, _, err) = veer(&["run", f, "--tool-timeout", "1", "--tool", "search=sleep 30; echo late"]);
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("timed out after 1s"), "{err}");
    assert!(t0.elapsed() < std::time::Duration::from_secs(15));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn run_help_states_the_runtime_guarantees() {
    let (code, out, _) = veer(&["run", "--help"]);
    assert_eq!(code, 0);
    for s in ["--mock-tools", "--tool-env-args", "--tool-timeout", "fails closed", "Runtime guarantees"] {
        assert!(out.contains(s), "missing {s:?} in:\n{out}");
    }
}
