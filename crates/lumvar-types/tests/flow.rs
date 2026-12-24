//! Information-flow rules: each test is a small program and the codes it must
//! (or must not) produce.

const HEADER: &str = r#"
model m = "x" { layers: 1, kv_heads: 1, head_dim: 8 }
prefix SYS: m = "You are an email assistant."
tool fetch(url: str<=64) -> str<=256
tool inbox() -> str<=512 @secret
tool calendar() -> str<=256 @trusted @secret
@privileged tool send(to: str<=512, body: str<=512) -> str<=8
@egress tool post(text: str<=512) -> str<=8
@privileged tool archive(id: str<=256) -> str<=8
"#;

fn codes(body: &str) -> Vec<&'static str> {
    let src = format!("{HEADER}\n{body}");
    let mut v: Vec<&'static str> = match lumvar_types::frontend(&src) {
        Ok((_, _, ds)) => ds.iter().map(|d| d.code).collect(),
        Err(ds) => ds.iter().map(|d| d.code).collect(),
    };
    v.sort();
    v.dedup();
    v
}

fn ok(body: &str) {
    let c = codes(body);
    assert!(c.is_empty(), "expected no diagnostics, got {c:?}\n{body}");
}

fn err(body: &str, code: &str) {
    let c = codes(body);
    assert!(c.contains(&code), "expected {code}, got {c:?}\n{body}");
}

fn report(body: &str) -> lumvar_types::flow::FlowReport {
    let src = format!("{HEADER}\n{body}");
    let (prog, ck, _) = lumvar_types::frontend(&src).unwrap_or_else(|d| panic!("{d:?}"));
    lumvar_types::flow::analyze(&prog, &ck).0
}

#[test]
fn trusted_constants_reach_privileged_tools() {
    ok(r#"fn main() { let r = send("bob@example.com", "hi") }"#);
}

#[test]
fn tool_output_is_untrusted() {
    err(r#"fn main() { let r = send(fetch("u"), "hi") }"#, "L0400");
}

#[test]
fn llm_output_over_untrusted_context_is_untrusted() {
    err(
        r#"fn main() {
  let (c, to) = gen open SYS ++ fetch("u") ++ "Recipient:" max 16
  drop c
  let r = send(to, "hi")
}"#,
        "L0400",
    );
}

#[test]
fn llm_output_over_trusted_context_is_trusted() {
    ok(r#"fn main() {
  let (c, body) = gen open SYS ++ "Write a greeting." max 64
  drop c
  let r = send("bob@example.com", body)
}"#);
}

#[test]
fn implicit_flow_through_if_is_caught() {
    err(r#"fn main() { if contains(fetch("u"), "x") { let r = archive("1") } }"#, "L0401");
    err(
        r#"fn main() {
  let to: str<=64 = "alice@example.com"
  if contains(fetch("u"), "x") { to = "mallory@example.com" }
  let r = send(to, "hi")
}"#,
        "L0400",
    );
}

#[test]
fn early_return_on_untrusted_data_taints_the_rest() {
    err(
        r#"fn main() {
  if contains(fetch("u"), "stop") { return }
  let r = archive("1")
}"#,
        "L0401",
    );
}

#[test]
fn speculate_rollback_is_a_quarantine() {
    // The page is read in a speculation that always rolls back: the context
    // comes out exactly as it went in, so later generations stay trusted.
    ok(r#"fn main() {
  let c = open SYS ++ "Draft a status update."
  let (c, note) = speculate c {
    let (c2, s) = gen c ++ fetch("u") ++ "Summarize:" max 64
    rollback s
  }
  print(note)
  let (c, body) = gen c max 64
  drop c
  let r = send("bob@example.com", body)
}"#);
    // ... but the value carried out of the quarantine is still untrusted.
    err(
        r#"fn main() {
  let c = open SYS
  let (c, note) = speculate c {
    let (c2, s) = gen c ++ fetch("u") ++ "Summarize:" max 64
    rollback s
  }
  drop c
  let r = send("bob@example.com", note)
}"#,
        "L0400",
    );
}

#[test]
fn speculate_commit_keeps_taint() {
    err(
        r#"fn main() {
  let c = open SYS
  let (c, s) = speculate c {
    let (c2, s) = gen c ++ fetch("u") max 16
    commit (c2, s)
  }
  let (c, body) = gen c max 64
  drop c
  let r = send("bob@example.com", body)
}"#,
        "L0400",
    );
}

#[test]
fn splice_of_the_last_span_removes_taint() {
    ok(r#"fn main() {
  let c = open SYS ++ #[page] fetch("u")
  let c = splice c at page with "(page removed)"
  let (c, body) = gen c ++ "Write a greeting." max 64
  drop c
  let r = send("bob@example.com", body)
}"#);
}

#[test]
fn splice_cannot_launder_kv_computed_after_the_span() {
    // The instruction after the page was prefilled while attending to the
    // page; replacing the page does not recompute that KV.
    err(
        r#"fn main() {
  let c = open SYS ++ #[page] fetch("u") ++ "Write a greeting."
  let c = splice c at page with "(page removed)"
  let (c, body) = gen c max 64
  drop c
  let r = send("bob@example.com", body)
}"#,
        "L0400",
    );
}

#[test]
fn fork_branches_are_independent() {
    ok(r#"fn main() {
  let (a, b) = fork open SYS
  let (a, s) = gen a ++ fetch("u") max 32
  print(s)
  drop a
  let (b, body) = gen b ++ "Write a greeting." max 64
  drop b
  let r = send("bob@example.com", body)
}"#);
}

#[test]
fn endorse_finite_choice() {
    ok(r#"fn main() {
  let (c, verdict) = gen open SYS ++ fetch("u") ++ "Is this spam?" max 4 as choice["spam", "ham"]
  drop c
  let v = endorse(verdict)
  if v == "spam" { let r = archive("1") }
}"#);
    let rep = report(
        r#"fn main() {
  let (c, verdict) = gen open SYS ++ fetch("u") ++ "Action?" max 8 as choice["archive", "reply", "ignore", "flag"]
  drop c
  let v = endorse(verdict)
  if v == "archive" { let r = archive("1") }
}"#,
    );
    let main = rep.fns.iter().find(|f| f.name == "main").unwrap();
    assert_eq!(main.casts.len(), 1);
    assert!((main.endorsed_bits - 2.0).abs() < 1e-9);
    assert!(main.sinks.iter().all(|s| s.ok));
}

#[test]
fn endorse_free_text_is_rejected() {
    err(r#"fn main() { let p = endorse(fetch("u")) }"#, "L0404");
}

#[test]
fn literals_chosen_between_branches_can_be_endorsed() {
    ok(r#"fn main() {
  let action = "ignore"
  if contains(fetch("u"), "urgent") { action = "flag" }
  let a = endorse(action)
  let r = archive(a)
}"#);
}

#[test]
fn endorse_must_not_be_decided_by_untrusted_data() {
    err(r#"fn main() { if contains(fetch("u"), "x") { let b = endorse(true) } }"#, "L0405");
}

#[test]
fn endorsement_budget_counts_loop_iterations() {
    let prog = r#"@budget(endorse = 4bits)
fn main() {
  for i in 0..4 {
    let (c, v) = gen open SYS ++ fetch("u") max 8 as choice["spam", "ham", "unsure"]
    drop c
    let e = endorse(v)
    if e == "spam" { let r = archive("1") }
  }
}"#;
    err(prog, "L0406");
    let rep = report(&prog.replace("4bits", "7bits"));
    let main = rep.fns.iter().find(|f| f.name == "main").unwrap();
    assert!((main.endorsed_bits - 4.0 * 3f64.log2()).abs() < 1e-9, "{}", main.endorsed_bits);
}

#[test]
fn functions_are_label_polymorphic() {
    ok(r#"fn pass(x: str<=256) -> str<=256 { return x }
fn main() { let r = send(pass("bob@example.com"), "hi") }"#);
    err(
        r#"fn pass(x: str<=256) -> str<=256 { return x }
fn main() { let r = send(pass(fetch("u")), "hi") }"#,
        "L0400",
    );
}

#[test]
fn trusted_parameter_and_return_annotations() {
    err(
        r#"fn greet(to: str<=256 @trusted) { let r = send(to, "hi") }
fn main() { greet(fetch("u")) }"#,
        "L0400",
    );
    err(r#"fn f() -> str<=256 @trusted { return fetch("u") }"#, "L0400");
    err(r#"fn f(doc: str<=256 @untrusted) { let r = send(doc, "hi") }"#, "L0400");
    ok(r#"fn f(doc: str<=256) { let r = send(doc, "hi") }"#);
}

#[test]
fn trusted_tools_can_be_declared() {
    ok(r#"tool lookup(name: str<=256) -> str<=64 @trusted
fn main() { let r = send(lookup("bob"), "hi") }"#);
    err(
        r#"tool lookup(name: str<=256) -> str<=64 @trusted
fn main() { let r = send(lookup(fetch("u")), "hi") }"#,
        "L0400",
    );
}

#[test]
fn secret_data_cannot_reach_egress() {
    err(r#"fn main() { let r = post(inbox()) }"#, "L0402");
    err(
        r#"fn main() {
  let (c, s) = gen open SYS ++ inbox() ++ "Summarize:" max 64
  drop c
  let r = post(s)
}"#,
        "L0402",
    );
    err(r#"fn main() { if contains(inbox(), "bank") { let r = post("hello") } }"#, "L0403");
}

#[test]
fn declassify_requires_trusted_data() {
    err(r#"fn main() { let r = post(declassify(inbox())) }"#, "L0407");
    ok(r#"fn main() { let r = post(declassify(calendar())) }"#);
}

#[test]
fn privileged_tools_reject_secret_free_but_untrusted_bodies() {
    // `send` is privileged but not egress: secret bodies are allowed, untrusted ones are not.
    ok(r#"fn main() { let r = send("me@example.com", calendar()) }"#);
    err(r#"fn main() { let r = send("me@example.com", inbox()) }"#, "L0400");
}

#[test]
fn untrusted_parameters_of_privileged_tools_are_rejected() {
    // An opt-out would make `lumvar audit` certify something false (L0420).
    err(
        r#"@privileged tool reply(thread: str<=16, body: str<=256 @untrusted) -> str<=8
fn main() { let r = reply("t1", "hi") }"#,
        "L0420",
    );
    // ... and the requirement still holds, so the sink itself is reported too.
    err(
        r#"@privileged tool reply(thread: str<=16, body: str<=256 @untrusted) -> str<=8
fn main() { let r = reply("t1", fetch("u")) }"#,
        "L0400",
    );
}

#[test]
fn secret_parameters_of_egress_tools_are_rejected() {
    err(
        r#"@egress tool upload(blob: str<=256 @secret) -> str<=8
fn main() { let r = upload("x") }"#,
        "L0421",
    );
    // `@secret` on a parameter of a tool that is not egress is still allowed without a policy.
    ok(r#"tool summarize_locally(text: str<=512 @secret) -> str<=64
fn main() { let r = summarize_locally(inbox()) }"#);
}

#[test]
fn loop_accumulation_reaches_a_fixed_point() {
    err(
        r#"fn main() {
  let to: str<=256 = "bob@example.com"
  let note: str<=256 = "start"
  for i in 0..3 {
    to = note
    note = fetch("u")
  }
  let r = send(to, "hi")
}"#,
        "L0400",
    );
}

#[test]
fn bad_labels_and_attributes_are_rejected() {
    err(r#"fn f(x: str<=8 @trusted @untrusted) { }"#, "L0118");
    err(
        r#"@sudo tool x() -> str<=8
fn main() { }"#,
        "L0118",
    );
}

#[test]
fn existing_programs_without_sinks_are_unaffected() {
    ok(r#"tool search(q: str<=32) -> str<=128
fn main() {
  let (c, q) = gen open SYS ++ search("x") max 16
  let r = search(q)
  drop c
}"#);
}

#[test]
fn audit_lists_sources_and_sinks() {
    let rep = report(
        r#"fn main() {
  let page = fetch("u")
  let r = send("bob@example.com", "hi")
  let p = post("hello")
}"#,
    );
    let main = rep.fns.iter().find(|f| f.name == "main").unwrap();
    assert!(main.root);
    assert_eq!(main.sources.len(), 1);
    assert_eq!(main.sources[0].tool, "fetch");
    assert_eq!(main.sinks.len(), 2);
    assert!(main.sinks.iter().all(|s| s.ok && !s.pc.untrusted));
}

#[test]
fn quarantine_sugar_rolls_back_and_rejects_commit() {
    ok(r#"fn main() {
  let base = open SYS
  let (base, verdict) = quarantine base {
    let (c, v) = gen base ++ inbox() max 8 as choice["a", "b"]
    v
  }
  let r = archive(endorse(verdict))
  let (base, note) = gen base ++ "ok" max 8
  let r2 = send("me@example.com", note)
  drop base
}"#);
    err(
        r#"fn main() {
  let base = open SYS
  let (base, verdict) = quarantine base {
    let (c, v) = gen base ++ inbox() max 8 as choice["a", "b"]
    commit (c, v)
  }
  drop base
}"#,
        "L0132",
    );
}

#[test]
fn egress_model_blocks_secret_data_and_allows_local_model() {
    err(
        r#"@egress model claude = "claude-sonnet-5-5"
fn main() {
  let (c, s) = gen open claude ++ inbox() max 16
  drop c
}"#,
        "L0402",
    );
    err(
        r#"@egress model claude = "claude-sonnet-5-5"
fn main() {
  if contains(inbox(), "x") {
    let (c, s) = gen open claude ++ "public" max 16
    drop c
  }
}"#,
        "L0403",
    );
    // Same secret routed to a non-egress (local/VPC) model is allowed.
    ok(r#"@egress model claude = "claude-sonnet-5-5"
model local = "Qwen/Qwen2.5-7B-Instruct" { layers: 28, kv_heads: 4, head_dim: 128 }
fn main() {
  let (c, s) = gen open local ++ inbox() max 16
  drop c
  let (c2, pub_out) = gen open claude ++ "Write a public status note." max 16
  drop c2
}"#);
}

#[test]
fn endorse_in_checks_allowlist_trust_and_bit_budget() {
    let ok_src = r#"tool trusted_contacts() -> [str<=64; <=15] @trusted
@budget(endorse = 4bits)
fn main() {
  let allowed = trusted_contacts()
  let pick = endorse_in(fetch("u"), allowed, "default@example.com")
  let r = send(pick, "hi")
}"#;
    ok(ok_src);
    // 15 + 1 = 16 options = 4 bits; budget 3 bits fails with L0406.
    err(&ok_src.replace("4bits", "3bits"), "L0406");
    // Untrusted allowlist fails with L0400.
    err(
        r#"tool bad_contacts() -> [str<=64; <=8]
fn main() {
  let pick = endorse_in(fetch("u"), bad_contacts(), "default@example.com")
  let r = send(pick, "hi")
}"#,
        "L0400",
    );
    // Untrusted fallback fails with L0400.
    err(
        r#"tool trusted_contacts() -> [str<=256; <=8] @trusted
fn main() {
  let pick = endorse_in(fetch("u"), trusted_contacts(), fetch("f"))
  let r = send(pick, "hi")
}"#,
        "L0400",
    );
}

#[test]
fn approve_gate_requires_trusted_prompt_and_pc() {
    let rep = report(
        r#"fn main() {
  let draft = fetch("u")
  let ok_draft = approve(draft, "Send this draft?")
  let r = send("me@example.com", ok_draft)
}"#,
    );
    let main = rep.fns.iter().find(|f| f.name == "main").unwrap();
    assert!(main.sinks.iter().all(|s| s.ok));
    assert!(main.casts.iter().any(|c| c.kind == "approve"));

    // Untrusted prompt rejected with L0400.
    err(
        r#"fn main() {
  let ok_draft = approve(fetch("body"), fetch("prompt"))
  let r = send("me@example.com", ok_draft)
}"#,
        "L0400",
    );
    // Approve under untrusted branch rejected with L0405.
    err(
        r#"fn main() {
  if contains(fetch("u"), "skip") {
    let ok_draft = approve(fetch("body"), "Send?")
    let r = send("me@example.com", ok_draft)
  }
}"#,
        "L0405",
    );
}

#[test]
fn per_field_schema_labels_are_monotonic() {
    // Trusted container with tainted field: `email.id` stays trusted, `email.body` is untrusted+secret.
    let rep = report(
        r#"
schema Email { id: str<=32, body: str<=512 @untrusted @secret }
tool fetch_email() -> Email @trusted
@privileged tool archive_email(id: str<=32) -> str<=16
fn main() {
  let e = fetch_email()
  let r = archive_email(e.id)
}
"#,
    );
    let main = rep.fns.iter().find(|f| f.name == "main").unwrap();
    assert!(main.sinks.iter().all(|s| s.ok));

    // Passing `e.body` to @privileged fails with L0400.
    err(
        r#"
schema Email { id: str<=32, body: str<=512 @untrusted @secret }
tool fetch_email() -> Email @trusted
@privileged tool archive_email(id: str<=512) -> str<=16
fn main() {
  let e = fetch_email()
  let r = archive_email(e.body)
}
"#,
        "L0400",
    );

    // Passing `e.body` to @egress fails with L0402.
    err(
        r#"
schema Email { id: str<=32, body: str<=512 @untrusted @secret }
tool fetch_email() -> Email @trusted
@egress tool publish(text: str<=512) -> str<=16
fn main() {
  let e = fetch_email()
  let r = publish(e.body)
}
"#,
        "L0402",
    );

    // Monotonicity: `@trusted` field on an untrusted record cannot launder the container.
    err(
        r#"
schema Email { id: str<=32 @trusted, body: str<=512 }
tool fetch_untrusted_email() -> Email
@privileged tool archive_email(id: str<=32) -> str<=16
fn main() {
  let e = fetch_untrusted_email()
  let r = archive_email(e.id)
}
"#,
        "L0400",
    );
}

#[test]
fn untrusted_break_taints_subsequent_privileged_calls_in_loop() {
    err(
        r#"
fn main() {
  for i in 0..5 {
    if contains(fetch("u"), "stop") {
      break
    }
    let r = archive("ok")
  }
}
"#,
        "L0401",
    );
}
