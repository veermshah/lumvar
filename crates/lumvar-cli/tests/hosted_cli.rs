//! `lumvar run` against hosted-model APIs, end to end through the CLI, with a
//! local mock server standing in for the provider.
use serde_json::json;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::{Arc, Mutex};

type Log = Arc<Mutex<Vec<(Vec<String>, serde_json::Value)>>>;

fn serve(replies: Vec<(u16, String)>) -> (String, Log) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = format!("http://{}", l.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(vec![]));
    let log = seen.clone();
    std::thread::spawn(move || {
        for (code, body) in replies {
            let (mut s, _) = l.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let (mut headers, mut len) = (vec![], 0);
            loop {
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                if line.to_ascii_lowercase().starts_with("content-length:") {
                    len = line[15..].trim().parse().unwrap();
                }
                headers.push(line.trim_end().to_ascii_lowercase());
            }
            let mut buf = vec![0; len];
            r.read_exact(&mut buf).unwrap();
            log.lock().unwrap().push((headers, serde_json::from_slice(&buf).unwrap()));
            write!(s, "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nRetry-After: 0\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        }
    });
    (addr, seen)
}

fn program(name: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("lumvar-hosted-{name}-{}.lum", std::process::id()));
    std::fs::write(
        &p,
        r#"
model claude = "claude-haiku-5-5"
prefix SYS: claude = "You label support tickets."
fn main() {
  let c = open SYS ++ "\nTicket: refund please\nLabel:"
  let (c, l) = gen c max 8 as choice["billing", "bug"]
  print(l)
  drop c
}
"#,
    )
    .unwrap();
    p
}

#[test]
fn run_engine_anthropic_with_stats() {
    let reply = json!({"content": [{"type": "text", "text": "{\"value\": \"billing\"}"}], "stop_reason": "end_turn", "usage": {"input_tokens": 9, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 520, "output_tokens": 4}}).to_string();
    let (addr, seen) = serve(vec![(429, "{}".into()), (200, reply)]);
    let file = program("ok");
    let out = Command::new(env!("CARGO_BIN_EXE_lumvar"))
        .args(["run", file.to_str().unwrap(), "--engine", "anthropic", "--endpoint", &addr, "--stats"])
        .env("ANTHROPIC_API_KEY", "sk-ant-test")
        .output()
        .unwrap();
    let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0), "{stdout}\n{stderr}");
    assert_eq!(stdout.trim(), "billing");
    assert!(stderr.contains("engine: anthropic"), "{stderr}");
    assert!(stderr.contains("cache read") && stderr.contains("520"), "{stderr}");
    assert!(stderr.contains("server output"), "{stderr}");
    assert!(stderr.contains("retries"), "{stderr}");
    let seen = seen.lock().unwrap();
    let (headers, body) = &seen[1];
    assert!(headers.iter().any(|h| h == "x-api-key: sk-ant-test"));
    assert_eq!(body["model"], "claude-haiku-5-5");
    assert_eq!(body["output_config"]["effort"], "low");
    assert_eq!(body["max_tokens"], 8 + 16 + 1024, "gen max, choice wrapper, default reasoning headroom");
    assert_eq!(body["system"][0]["text"], "You label support tickets.");
    let _ = std::fs::remove_file(file);
}

#[test]
fn run_engine_anthropic_needs_a_key() {
    let file = program("nokey");
    let out = Command::new(env!("CARGO_BIN_EXE_lumvar"))
        .args(["run", file.to_str().unwrap(), "--engine", "anthropic", "--endpoint", "http://127.0.0.1:9"])
        .env_remove("ANTHROPIC_API_KEY")
        .env_remove("LUMVAR_API_KEY")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("ANTHROPIC_API_KEY"));
    let _ = std::fs::remove_file(file);
}

#[test]
fn plan_marks_hosted_models() {
    let file = program("plan");
    let out = Command::new(env!("CARGO_BIN_EXE_lumvar")).args(["plan", file.to_str().unwrap()]).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}");
    assert!(stdout.contains("hosted API"), "{stdout}");
    let _ = std::fs::remove_file(file);
}

#[test]
fn run_engine_openai_with_stats() {
    let reply = json!({
        "choices": [{"message": {"content": "{\"value\": \"billing\"}"}}],
        "usage": {"prompt_tokens": 12, "completion_tokens": 5}
    })
    .to_string();
    let (addr, seen) = serve(vec![(200, reply)]);
    let file = program("openai-ok");
    let out = Command::new(env!("CARGO_BIN_EXE_lumvar"))
        .args(["run", file.to_str().unwrap(), "--engine", "openai", "--endpoint", &addr, "--stats"])
        .env("OPENAI_API_KEY", "sk-openai-test")
        .output()
        .unwrap();
    let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0), "{stdout}\n{stderr}");
    assert_eq!(stdout.trim(), "billing");
    assert!(stderr.contains("engine: openai-chat"), "{stderr}");
    let seen = seen.lock().unwrap();
    let (headers, body) = &seen[0];
    assert!(headers.iter().any(|h| h == "authorization: bearer sk-openai-test"));
    assert_eq!(body["response_format"]["type"], "json_schema");
    let _ = std::fs::remove_file(file);
}

#[test]
fn run_engine_openai_needs_a_key() {
    let file = program("openai-nokey");
    let out = Command::new(env!("CARGO_BIN_EXE_lumvar"))
        .args(["run", file.to_str().unwrap(), "--engine", "openai", "--endpoint", "http://127.0.0.1:9"])
        .env_remove("OPENAI_API_KEY")
        .env_remove("LUMVAR_API_KEY")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("OPENAI_API_KEY"));
    let _ = std::fs::remove_file(file);
}
