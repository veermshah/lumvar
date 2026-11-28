//! Hosted-model backends (OpenAI-compatible chat and Anthropic Messages)
//! against a local mock server: request shapes, structured outputs, usage
//! accounting, retries and failure after the retry limit. No real provider
//! is contacted.
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use lumvar_runtime::{http_engine_with, Dialect, Engine, HttpOptions, Interp};

enum Reply {
    /// Status, extra headers, JSON body.
    Json(u16, Vec<(&'static str, &'static str)>, Value),
    /// Read the request, then close the socket without answering.
    Drop,
}

#[derive(Debug)]
struct Seen {
    path: String,
    headers: Vec<(String, String)>,
    body: Value,
}

impl Seen {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

fn serve(replies: Vec<Reply>) -> (String, Arc<Mutex<Vec<Seen>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = format!("http://{}", l.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(vec![]));
    let log = seen.clone();
    std::thread::spawn(move || {
        for reply in replies {
            let (mut s, _) = l.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut first = String::new();
            r.read_line(&mut first).unwrap();
            let path = first.split_whitespace().nth(1).unwrap_or("").to_string();
            let mut headers = vec![];
            let mut len = 0;
            loop {
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                if let Some((k, v)) = line.trim_end().split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        len = v.trim().parse().unwrap();
                    }
                    headers.push((k.trim().to_string(), v.trim().to_string()));
                }
            }
            let mut buf = vec![0; len];
            r.read_exact(&mut buf).unwrap();
            log.lock().unwrap().push(Seen { path, headers, body: serde_json::from_slice(&buf).unwrap() });
            match reply {
                Reply::Drop => drop(s),
                Reply::Json(code, extra, body) => {
                    let body = body.to_string();
                    let mut head = format!("HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
                    for (k, v) in extra {
                        head.push_str(&format!("{k}: {v}\r\n"));
                    }
                    write!(s, "{head}\r\n{body}").unwrap();
                }
            }
        }
    });
    (addr, seen)
}

fn ok(v: Value) -> Reply {
    Reply::Json(200, vec![], v)
}

fn fast() -> HttpOptions {
    HttpOptions { retry_base: Duration::from_millis(1), timeout: Duration::from_secs(10), ..HttpOptions::default() }
}

const PROGRAM: &str = r#"
model m = "org/model-1" { layers: 2, kv_heads: 2, head_dim: 16 }
prefix SYS: m = "System."
schema Ans { ok: bool, why: str<=40 }
fn main() {
  let c = open SYS ++ "\nQ: hi"
  let (a, b) = fork c
  let (a, x) = gen a max 8
  let (b, y) = gen b max 32 as json<Ans>
  let (b, z) = gen b max 4 as choice["yes", "no"]
  print(x, y.ok, y.why, z)
  drop a, b
}
"#;

const ONE_GEN: &str = r#"
model m = "org/model-1" { layers: 2, kv_heads: 2, head_dim: 16 }
fn main() {
  let (c, x) = gen open m ++ "Q: hi" max 8
  print(x)
  drop c
}
"#;

fn run(src: &str, dialect: Dialect, key: Option<&str>, opts: HttpOptions, replies: Vec<Reply>) -> (Result<Vec<String>, String>, Vec<Seen>, lumvar_runtime::EngineStats) {
    let (prog, ck, _) = lumvar_types::frontend(src).unwrap();
    let (addr, seen) = serve(replies);
    let mut eng = http_engine_with(&addr, dialect, key.map(String::from), None, opts);
    let mut it = Interp::new(&prog, &ck, &mut eng);
    it.echo = false;
    let r = it.run("main", vec![]).map(|_| it.output.clone()).map_err(|e| e.message);
    drop(it);
    let stats = eng.stats();
    let seen = std::mem::take(&mut *seen.lock().unwrap());
    (r, seen, stats)
}

fn chat(text: &str, prompt: u64, completion: u64, cached: u64) -> Reply {
    ok(json!({"choices": [{"message": {"role": "assistant", "content": text}}], "usage": {"prompt_tokens": prompt, "completion_tokens": completion, "prompt_tokens_details": {"cached_tokens": cached}}}))
}

fn msg(text: &str, usage: Value) -> Reply {
    ok(json!({"type": "message", "role": "assistant", "content": [{"type": "text", "text": text}], "stop_reason": "end_turn", "usage": usage}))
}

// ---------------------------------------------------------------- OpenAI chat

#[test]
fn openai_chat_gen_choice_json_and_usage() {
    let (r, seen, s) = run(
        PROGRAM,
        Dialect::OpenAiChat,
        Some("sk-test"),
        fast(),
        vec![chat(" hello", 20, 3, 0), chat(r#"{"ok": true, "why": "fine"}"#, 30, 9, 16), chat(r#"{"value": "no"}"#, 40, 4, 24)],
    );
    assert_eq!(r.unwrap(), vec![" hello true fine no".to_string()]);
    // Plain gen: prefix as the system message, the rest as one user message.
    assert_eq!(seen[0].path, "/v1/chat/completions");
    assert_eq!(seen[0].header("authorization"), Some("Bearer sk-test"));
    let b = &seen[0].body;
    assert_eq!(b["model"], "org/model-1");
    assert_eq!(b["messages"][0], json!({"role": "system", "content": "System."}));
    assert_eq!(b["messages"][1], json!({"role": "user", "content": "\nQ: hi"}));
    assert_eq!(b["max_completion_tokens"], 8);
    assert_eq!(b["temperature"], 0.0);
    assert!(b.get("response_format").is_none());
    // json<Ans>: strict json_schema with the record as the root object.
    let rf = &seen[1].body["response_format"];
    assert_eq!(rf["type"], "json_schema");
    assert_eq!(rf["json_schema"]["strict"], true);
    assert_eq!(rf["json_schema"]["schema"]["properties"]["why"]["type"], "string");
    // choice[...]: an enum wrapped in an object (hosted APIs want an object root).
    let sch = &seen[2].body["response_format"]["json_schema"]["schema"];
    assert_eq!(sch["properties"]["value"]["enum"], json!(["yes", "no"]));
    assert_eq!(sch["required"], json!(["value"]));
    // The second user message carries the previous structured output.
    assert!(seen[2].body["messages"][1]["content"].as_str().unwrap().ends_with(r#"{"ok": true, "why": "fine"}"#));
    // Usage accounting.
    assert_eq!(s.engine, "openai-chat");
    assert_eq!(s.server_prompt_tokens, Some(90));
    assert_eq!(s.server_completion_tokens, Some(16));
    assert_eq!(s.server_cached_tokens, Some(40));
    assert_eq!(s.retries, Some(0));
}

#[test]
fn openai_chat_without_prefix_sends_one_user_message_and_temperature_flag() {
    let opts = HttpOptions { temperature: Some(0.7), ..fast() };
    let (r, seen, _) = run(ONE_GEN, Dialect::OpenAiChat, None, opts, vec![chat("hey", 5, 1, 0)]);
    assert_eq!(r.unwrap(), vec!["hey".to_string()]);
    let b = &seen[0].body;
    assert_eq!(b["messages"], json!([{"role": "user", "content": "Q: hi"}]));
    assert_eq!(b["temperature"], 0.7);
    assert_eq!(seen[0].header("authorization"), None);
}

#[test]
fn openai_chat_retries_429_then_succeeds() {
    let (r, seen, s) = run(
        ONE_GEN,
        Dialect::OpenAiChat,
        None,
        fast(),
        vec![Reply::Json(429, vec![("retry-after-ms", "5")], json!({"error": {"message": "slow down"}})), Reply::Drop, chat("hey", 5, 1, 0)],
    );
    assert_eq!(r.unwrap(), vec!["hey".to_string()]);
    assert_eq!(seen.len(), 3, "429, a dropped connection, then success");
    assert_eq!(s.retries, Some(2));
    assert_eq!(seen[0].body, seen[2].body, "retries resend the same request");
}

#[test]
fn openai_chat_fails_after_max_retries() {
    let err = json!({"error": {"message": "upstream down"}});
    let replies = (0..4).map(|_| Reply::Json(503, vec![], err.clone())).collect();
    let (r, seen, s) = run(ONE_GEN, Dialect::OpenAiChat, None, fast(), replies);
    let e = r.unwrap_err();
    assert!(e.contains("503") && e.contains("gave up after 3 retries"), "{e}");
    assert_eq!(seen.len(), 4, "one attempt plus three retries");
    assert_eq!(s.retries, Some(3));
}

#[test]
fn client_errors_are_not_retried() {
    let (r, seen, _) = run(ONE_GEN, Dialect::OpenAiChat, None, fast(), vec![Reply::Json(400, vec![], json!({"error": {"message": "bad model"}}))]);
    assert!(r.unwrap_err().contains("400"));
    assert_eq!(seen.len(), 1);
}

#[test]
fn openai_chat_refusal_is_an_error() {
    let refusal = ok(json!({"choices": [{"message": {"role": "assistant", "content": null, "refusal": "I can't help with that."}}], "usage": {"prompt_tokens": 5, "completion_tokens": 3}}));
    let (r, _, _) = run(ONE_GEN, Dialect::OpenAiChat, None, fast(), vec![refusal]);
    assert!(r.unwrap_err().contains("refused"));
}

// ---------------------------------------------------------------- Anthropic

#[test]
fn anthropic_gen_choice_json_caching_and_usage() {
    let opts = HttpOptions { temperature: None, effort: Some("low".into()), ..fast() };
    let (r, seen, s) = run(
        PROGRAM,
        Dialect::Anthropic,
        Some("sk-ant-test"),
        opts,
        vec![
            msg(" hello", json!({"input_tokens": 10, "cache_creation_input_tokens": 600, "cache_read_input_tokens": 0, "output_tokens": 2})),
            msg(r#"{"ok": true, "why": "fine"}"#, json!({"input_tokens": 12, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 600, "output_tokens": 9})),
            msg(r#"{"value": "yes"}"#, json!({"input_tokens": 20, "cache_creation_input_tokens": 30, "cache_read_input_tokens": 600, "output_tokens": 4})),
        ],
    );
    assert_eq!(r.unwrap(), vec![" hello true fine yes".to_string()]);
    let q = &seen[0];
    assert_eq!(q.path, "/v1/messages");
    assert_eq!(q.header("x-api-key"), Some("sk-ant-test"));
    assert_eq!(q.header("anthropic-version"), Some("2026-10-21"));
    assert_eq!(q.header("authorization"), None);
    let b = &q.body;
    // Stable prefix in `system` with an explicit breakpoint, plus automatic caching for the tail.
    assert_eq!(b["system"], json!([{"type": "text", "text": "System.", "cache_control": {"type": "ephemeral"}}]));
    assert_eq!(b["cache_control"], json!({"type": "ephemeral"}));
    assert_eq!(b["messages"], json!([{"role": "user", "content": "\nQ: hi"}]));
    assert_eq!(b["max_tokens"], 8);
    assert!(b.get("temperature").is_none(), "Anthropic rejects sampling parameters");
    assert_eq!(b["output_config"], json!({"effort": "low"}));
    // json<Ans> and choice[...] use structured outputs, not forced tool calls.
    let f1 = &seen[1].body["output_config"]["format"];
    assert_eq!(f1["type"], "json_schema");
    assert_eq!(f1["schema"]["properties"]["ok"]["type"], "boolean");
    assert_eq!(f1["schema"]["additionalProperties"], false);
    assert!(seen[1].body.get("tool_choice").is_none());
    let f2 = &seen[2].body["output_config"]["format"]["schema"];
    assert_eq!(f2["properties"]["value"]["enum"], json!(["yes", "no"]));
    // Usage: prompt = input + cache read + cache write.
    assert_eq!(s.engine, "anthropic");
    assert_eq!(s.server_prompt_tokens, Some(610 + 612 + 650));
    assert_eq!(s.server_cached_tokens, Some(1200));
    assert_eq!(s.server_cache_write_tokens, Some(630));
    assert_eq!(s.server_completion_tokens, Some(15));
    // Output tokens drive the store's decode count for plain and record outputs;
    // a wrapped choice is measured by its visible text ("yes", 3 bytes).
    assert_eq!(s.store.decode_tokens, 2 + 9 + 3);
    assert_eq!(seen[2].body["max_tokens"], 4 + 16, "room for the wrapper");
}

#[test]
fn anthropic_skips_thinking_blocks_and_bills_them() {
    let reply = ok(json!({
        "content": [{"type": "thinking", "thinking": "", "signature": "x"}, {"type": "text", "text": "hey"}],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 7, "output_tokens": 40}
    }));
    let opts = HttpOptions { reasoning_headroom: 64, temperature: None, ..fast() };
    let (r, seen, s) = run(ONE_GEN, Dialect::Anthropic, Some("k"), opts, vec![reply]);
    assert_eq!(r.unwrap(), vec!["hey".to_string()]);
    assert_eq!(seen[0].body["max_tokens"], 8 + 64);
    // No prefix: everything goes in the user message.
    assert!(seen[0].body.get("system").is_none());
    assert_eq!(s.server_completion_tokens, Some(40));
    // The context holds only the visible text (byte measure), not the thinking.
    assert_eq!(s.store.decode_tokens, 3);
}

#[test]
fn anthropic_budget_spent_on_thinking_is_a_clear_error() {
    let reply = ok(json!({"content": [{"type": "thinking", "thinking": "", "signature": "x"}], "stop_reason": "max_tokens", "usage": {"input_tokens": 7, "output_tokens": 8}}));
    let (r, _, _) = run(ONE_GEN, Dialect::Anthropic, Some("k"), fast(), vec![reply]);
    let e = r.unwrap_err();
    assert!(e.contains("--reasoning-headroom"), "{e}");
}

#[test]
fn anthropic_refusal_is_an_error() {
    let reply = ok(json!({"content": [], "stop_reason": "refusal", "stop_details": {"type": "refusal", "category": "cyber", "explanation": null}, "usage": {"input_tokens": 7, "output_tokens": 0}}));
    let (r, _, _) = run(ONE_GEN, Dialect::Anthropic, Some("k"), fast(), vec![reply]);
    assert!(r.unwrap_err().contains("refused"));
}

#[test]
fn anthropic_retries_overloaded_then_succeeds() {
    let overloaded = json!({"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}});
    let (r, seen, s) = run(
        ONE_GEN,
        Dialect::Anthropic,
        Some("k"),
        fast(),
        vec![Reply::Json(529, vec![], overloaded), Reply::Json(429, vec![("retry-after", "0")], json!({"type": "error"})), msg("hey", json!({"input_tokens": 5, "output_tokens": 1}))],
    );
    assert_eq!(r.unwrap(), vec!["hey".to_string()]);
    assert_eq!(seen.len(), 3);
    assert_eq!(s.retries, Some(2));
}

#[test]
fn anthropic_fails_after_max_retries_and_honours_x_should_retry() {
    let rate = json!({"type": "error", "error": {"type": "rate_limit_error", "message": "rate limited"}});
    let opts = HttpOptions { max_retries: 2, ..fast() };
    let replies = (0..3).map(|_| Reply::Json(429, vec![("retry-after", "0")], rate.clone())).collect();
    let (r, seen, _) = run(ONE_GEN, Dialect::Anthropic, Some("k"), opts, replies);
    assert!(r.unwrap_err().contains("gave up after 2 retries"));
    assert_eq!(seen.len(), 3);

    let (r, seen, _) = run(ONE_GEN, Dialect::Anthropic, Some("k"), fast(), vec![Reply::Json(500, vec![("x-should-retry", "false")], rate)]);
    assert!(r.unwrap_err().contains("500"));
    assert_eq!(seen.len(), 1, "x-should-retry: false stops retries");
}

#[test]
fn anthropic_list_and_scalar_outputs_are_wrapped_and_unwrapped() {
    let src = r#"
model m = "claude-haiku-5-5"
schema Tags { tags: [str<=12; <=3] }
fn main() {
  let (c, t) = gen open m ++ "Tag this." max 64 as json<Tags>
  print(t.tags)
  drop c
}
"#;
    let (r, seen, _) = run(src, Dialect::Anthropic, Some("k"), fast(), vec![msg(r#"{"tags": ["a", "b"]}"#, json!({"input_tokens": 5, "output_tokens": 9}))]);
    assert!(r.is_ok(), "{r:?}");
    let sch = &seen[0].body["output_config"]["format"]["schema"];
    assert_eq!(sch["properties"]["tags"]["type"], "array");
    // Array length bounds are not supported by structured outputs; the planner's byte bound still holds.
    assert!(sch["properties"]["tags"].get("maxItems").is_none());
}

// ---------------------------------------------------------------- hosted model declarations

#[test]
fn hosted_model_without_geometry_checks_tokens_and_skips_kv_budget() {
    let src = r#"
model claude = "claude-sonnet-5-5"
@budget(kv = 1KiB, prefill = 64)
fn ask(q: str<=40) -> str {
  let (c, a) = gen open claude ++ q max 16
  drop c
  return a
}
fn main() { print(ask("hi")) }
"#;
    let (prog, ck, _) = lumvar_types::frontend(src).expect("a hosted model may omit KV geometry");
    assert!(ck.models["claude"].hosted);
    let s = lumvar_syntax::Source::new("t.lum", src);
    let p = lumvar_plan::plan_fn(&prog, &ck, &s, "ask").unwrap();
    assert!(p.diags.iter().all(|d| !d.is_error()), "KV budget skipped, prefill budget within bounds");
    assert!(p.kv_budget_skipped);
    let why = p.kv_budget_note.as_deref().unwrap();
    assert!(why.contains("`claude`"), "{why}");
    assert!(p.render().contains("KV budget not checked"));

    // Token budgets still apply.
    let tight = src.replace("prefill = 64", "prefill = 8");
    let (prog, ck, _) = lumvar_types::frontend(&tight).unwrap();
    let p = lumvar_plan::plan_fn(&prog, &ck, &lumvar_syntax::Source::new("t.lum", &tight), "ask").unwrap();
    assert!(p.diags.iter().any(|d| d.code == "L0201"));

    // Partial geometry is still an error.
    let partial = r#"model m = "x" { layers: 2 }
fn main() {}"#;
    let Err(errs) = lumvar_types::frontend(partial) else { panic!("partial geometry is rejected") };
    assert!(errs.iter().any(|d| d.code == "L0118"));
}

fn codes(src: &str) -> Vec<&'static str> {
    match lumvar_types::frontend(src) {
        Ok((_, _, w)) => w.iter().map(|d| d.code).collect(),
        Err(e) => e.iter().map(|d| d.code).collect(),
    }
}

#[test]
fn a_field_block_without_geometry_is_still_v0118_unless_hosted_true() {
    assert!(codes("model m = \"x\" {}\nfn main() {}").contains(&"L0118"));
    assert!(codes("model m = \"x\" { max_ctx: 100 }\nfn main() {}").contains(&"L0118"));
    assert!(codes("model m = \"x\" { hosted: true, layers: 2 }\nfn main() {}").contains(&"L0118"));
    // `hosted: true` allows max_ctx on a hosted model, and L0202 fires.
    let src = "model m = \"claude-haiku-5-5\" { hosted: true, max_ctx: 10 }\nfn main() {\n  let c = open m ++ \"this text is longer than ten tokens\"\n  drop c\n}";
    let (prog, ck, _) = lumvar_types::frontend(src).unwrap();
    assert!(ck.models["m"].hosted);
    assert_eq!(ck.models["m"].max_ctx, Some(10));
    let p = lumvar_plan::plan_fn(&prog, &ck, &lumvar_syntax::Source::new("t.lum", src), "main").unwrap();
    assert!(p.diags.iter().any(|d| d.code == "L0202"));
}

#[test]
fn mixed_function_still_checks_kv_for_local_models() {
    let src = r#"
model claude = "claude-sonnet-5-5"
model llama = "meta-llama/Llama-3.1-8B-Instruct" { layers: 32, kv_heads: 8, head_dim: 128 }
@budget(kv = 1KiB)
fn both(q: str<=40) -> str {
  let (a, x) = gen open claude ++ q max 16
  let (b, y) = gen open llama ++ q max 16
  drop a, b
  return x + y
}
fn main() { print(both("hi")) }
"#;
    let (prog, ck, _) = lumvar_types::frontend(src).unwrap();
    let p = lumvar_plan::plan_fn(&prog, &ck, &lumvar_syntax::Source::new("t.lum", src), "both").unwrap();
    assert!(!p.kv_budget_skipped);
    assert!(p.diags.iter().any(|d| d.code == "L0200"), "the local model's KV still counts against the budget");
    assert!(p.kv_budget_note.as_deref().unwrap().contains("covers only"));
    // Within budget for the local model: no error, note still shown.
    let roomy = src.replace("kv = 1KiB", "kv = 1GiB");
    let (prog, ck, _) = lumvar_types::frontend(&roomy).unwrap();
    let p = lumvar_plan::plan_fn(&prog, &ck, &lumvar_syntax::Source::new("t.lum", &roomy), "both").unwrap();
    assert!(p.diags.iter().all(|d| !d.is_error()));
    assert!(p.peak_kv_bytes > 0.0);
}

const CHOICE: &str = r#"
model m = "org/model-1" { layers: 2, kv_heads: 2, head_dim: 16 }
fn main() {
  let (c, z) = gen open m ++ "Q: ok?" max 4 as choice["yes", "no"]
  print(z)
  drop c
}
"#;

#[test]
fn off_script_choice_fails_closed_on_both_hosted_dialects() {
    let (r, _, _) = run(CHOICE, Dialect::OpenAiChat, None, fast(), vec![chat(r#"{"value": "maybe"}"#, 5, 4, 0)]);
    let e = r.unwrap_err();
    assert!(e.contains("model answered `maybe`") && e.contains("yes, no"), "{e}");
    // Not even valid JSON: still rejected, never stored raw.
    let (r, _, _) = run(CHOICE, Dialect::OpenAiChat, None, fast(), vec![chat("sure thing", 5, 4, 0)]);
    assert!(r.unwrap_err().contains("model answered `sure thing`"));
    let (r, _, _) = run(CHOICE, Dialect::Anthropic, Some("k"), fast(), vec![msg(r#"{"value": "maybe"}"#, json!({"input_tokens": 5, "output_tokens": 6}))]);
    assert!(r.unwrap_err().contains("model answered `maybe`"));
}

#[test]
fn str_bounds_and_gen_budgets_are_enforced_on_hosted_output() {
    // why: str<=40 gets 50 bytes.
    let long = "x".repeat(50);
    let src = r#"
model m = "org/model-1" { layers: 2, kv_heads: 2, head_dim: 16 }
schema Ans { ok: bool, why: str<=40 }
fn main() {
  let (c, y) = gen open m ++ "Q" max 64 as json<Ans>
  print(y.why)
  drop c
}
"#;
    let body = format!(r#"{{"ok": true, "why": "{long}"}}"#);
    let (r, _, _) = run(src, Dialect::Anthropic, Some("k"), fast(), vec![msg(&body, json!({"input_tokens": 5, "output_tokens": 30}))]);
    assert!(r.unwrap_err().contains("str<=40"));
    // The provider reports more output tokens than the gen allows.
    let (r, _, _) = run(ONE_GEN, Dialect::OpenAiChat, None, fast(), vec![chat("hey", 5, 20, 0)]);
    assert!(r.unwrap_err().contains("over the gen budget of 8"));
    // Thinking hides the visible token count, so the byte measure applies.
    let reply = ok(json!({"content": [{"type": "thinking", "thinking": "", "signature": "s"}, {"type": "text", "text": "a much longer answer"}], "stop_reason": "end_turn", "usage": {"input_tokens": 5, "output_tokens": 300}}));
    let opts = HttpOptions { reasoning_headroom: 1024, ..fast() };
    let (r, _, _) = run(ONE_GEN, Dialect::Anthropic, Some("k"), opts, vec![reply]);
    assert!(r.unwrap_err().contains("over the gen budget of 8"));
}

#[test]
fn stop_and_temperature_are_only_sent_where_accepted() {
    let src = r#"
model m = "org/model-1" { layers: 2, kv_heads: 2, head_dim: 16 }
schema Ans { ok: bool }
fn main() {
  let (c, x) = gen open m ++ "Q:" max 16 stop "\n"
  let (c, y) = gen c max 16 as json<Ans>
  print(x, y.ok)
  drop c
}
"#;
    let opts = HttpOptions { temperature: None, ..fast() };
    let (r, seen, _) = run(src, Dialect::OpenAiChat, None, opts, vec![chat("one\ntwo", 5, 3, 0), chat(r#"{"ok": true}"#, 5, 4, 0)]);
    assert_eq!(r.unwrap(), vec!["one true".to_string()], "stop applied client-side");
    for q in &seen {
        assert!(q.body.get("temperature").is_none() && q.body.get("stop").is_none(), "{}", q.body);
    }
    let src = src.replace("stop \"\\n\"", "stop \"END\"");
    let (r, seen, _) = run(&src, Dialect::Anthropic, Some("k"), fast(), vec![msg("one", json!({"input_tokens": 5, "output_tokens": 1})), msg(r#"{"ok": true}"#, json!({"input_tokens": 5, "output_tokens": 4}))]);
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(seen[0].body["stop_sequences"], json!(["END"]));
    assert!(seen[1].body.get("stop_sequences").is_none(), "no stop sequences with a JSON constraint");
}

#[test]
fn retries_409_and_honours_x_should_retry_true() {
    let (r, seen, s) = run(
        ONE_GEN,
        Dialect::OpenAiChat,
        None,
        fast(),
        vec![Reply::Json(409, vec![], json!({})), Reply::Json(400, vec![("x-should-retry", "true")], json!({})), chat("hey", 5, 1, 0)],
    );
    assert_eq!(r.unwrap(), vec!["hey".to_string()]);
    assert_eq!(seen.len(), 3);
    assert_eq!(s.retries, Some(2));
}

#[test]
fn request_deadline_bounds_total_retry_time() {
    let opts = HttpOptions { deadline: Some(Duration::from_millis(300)), max_retries: 10, ..fast() };
    let replies = (0..3).map(|_| Reply::Json(429, vec![("retry-after", "1")], json!({}))).collect();
    let t = std::time::Instant::now();
    let (r, seen, _) = run(ONE_GEN, Dialect::OpenAiChat, None, opts, replies);
    let e = r.unwrap_err();
    assert!(e.contains("request deadline"), "{e}");
    assert_eq!(seen.len(), 1, "a 1 s retry-after does not fit a 0.3 s deadline");
    assert!(t.elapsed() < Duration::from_secs(1));
}
