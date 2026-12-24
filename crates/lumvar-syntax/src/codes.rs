//! The single registry of every diagnostic Lumvar can emit.
//! The docs site's error index is generated from this table (`lumvar explain --all-markdown`).

/// Base URL of the documentation site. Every diagnostic links to
/// `{DOCS_BASE_URL}/errors/<code lowercased>/`. Change it here (and only here) if the site moves.
pub const DOCS_BASE_URL: &str = "https://lumvar.veermickey.com";

/// The documentation page for a diagnostic code, e.g. `.../errors/l0400/`.
pub fn docs_url(code: &str) -> String {
    format!("{DOCS_BASE_URL}/errors/{}/", code.to_lowercase())
}

/// Information-flow (security) codes: L0400 through L0429.
pub fn is_security(code: &str) -> bool {
    code.strip_prefix('L').and_then(|n| n.parse::<u32>().ok()).map(|n| (400..=429).contains(&n)).unwrap_or(false)
}

/// GitHub code scanning `security-severity` (a CVSS-like score, 0.0 to 10.0) for a security code.
pub fn security_severity(code: &str) -> Option<&'static str> {
    if !is_security(code) {
        return None;
    }
    Some(match code {
        "L0400" | "L0402" => "9.0",
        "L0401" | "L0407" => "8.0",
        "L0403" | "L0404" | "L0405" => "7.5",
        "L0406" => "6.0",
        _ => "7.0",
    })
}

pub struct CodeInfo {
    pub code: &'static str,
    pub title: &'static str,
    pub explanation: &'static str,
    pub example: &'static str,
}

macro_rules! codes {
    ($( $code:literal, $title:literal, $expl:literal, $ex:literal; )*) => {
        pub static CODES: &[CodeInfo] = &[ $( CodeInfo { code: $code, title: $title, explanation: $expl, example: $ex } ),* ];
    };
}

codes! {
"L0001", "invalid token",
"The lexer found a character or literal it does not understand, for example an unterminated string or a stray `$`.",
"let s = \"unterminated";

"L0002", "syntax error",
"The parser expected a different token here. The message says what was expected.",
"fn main( {";

"L0003", "loops must be bounded",
"Lumvar has no `while` or `loop`: every loop needs a trip count the compiler can see, because that is what lets the planner bound KV memory, prefill cost and endorsed bits. Write the loop as `for i in 0..MAX { ... }` with a constant `MAX` that is a safe upper bound, and leave early with `return` (or by branching on a flag) once the work is done. If the bound is genuinely unknown, the program is not one Lumvar can certify; pick a limit and handle running out of it explicitly.",
"fn main() {\n  let done = false\n  while !done { done = true }\n}";

"L0100", "unknown name",
"A variable, function, model, prefix, tool, schema or constant was used but never declared in scope.",
"fn main() { print(nope) }";

"L0101", "use of moved context",
"Contexts (`Ctx<M>`) are linear: every context operation (`++`, `gen`, `fork`, `splice`, `drop`, passing to a function) consumes its input and returns a new handle. Using the old handle afterwards would read KV-cache state that no longer exists, so it is rejected. Rebind the result instead: `let c = c ++ \"x\"`.",
"model m = \"x\" { layers: 1, kv_heads: 1, head_dim: 8 }\nfn main() {\n  let c = open m\n  let d = c ++ \"hi\"\n  let e = c ++ \"again\"   // c was moved into d\n  drop d, e\n}";

"L0102", "context is never consumed",
"Every context must be consumed exactly once: returned, passed on, committed, or released with `drop`. A context that silently goes out of scope would leak KV-cache memory on the serving engine, so Lumvar makes the release explicit.",
"model m = \"x\" { layers: 1, kv_heads: 1, head_dim: 8 }\nfn main() {\n  let c = open m   // never dropped\n}";

"L0103", "branches disagree about a context",
"After an `if`/`else`, every context that existed before must be in the same state (live or consumed) on both paths. Otherwise the program would not know, after the branch, whether the KV cache still exists.",
"model m = \"x\" { layers: 1, kv_heads: 1, head_dim: 8 }\nfn main() {\n  let c = open m\n  if true { drop c }\n}";

"L0104", "loop changes context state",
"A loop body must leave every outer context in the state it found it. To grow a context in a loop, consume and re-assign it: `c = c ++ \"step\"`.",
"model m = \"x\" { layers: 1, kv_heads: 1, head_dim: 8 }\nfn main() {\n  let c = open m\n  for i in 0..3 { drop c }\n}";

"L0105", "context cannot be duplicated",
"A context may not be stored twice, put in a non-destructured tuple, or used where a copy would be made. Use `fork` to get two handles that share the KV-cache prefix.",
"model m = \"x\" { layers: 1, kv_heads: 1, head_dim: 8 }\nfn main() { let c = open m\n let t = (c, 1) }";

"L0106", "model mismatch",
"Two contexts that must belong to the same model (for example the result of `commit` and the speculated context, or a function argument and parameter) were opened on different models.",
"model a = \"x\" { layers: 1, kv_heads: 1, head_dim: 8 }\nmodel b = \"y\" { layers: 1, kv_heads: 1, head_dim: 8 }\nfn f(c: Ctx<a>) { drop c }\nfn main() { f(open b) }";

"L0110", "type mismatch",
"An expression has a different type than the position requires.",
"fn main() { let x: int = \"text\" }";

"L0111", "wrong number of arguments",
"A function, tool, or builtin was called with the wrong number of arguments.",
"fn f(x: int) -> int { return x }\nfn main() { print(f(1, 2)) }";

"L0112", "string bound exceeded",
"Strings carry a static upper bound on their token count (`str<=N`). An expression whose bound is larger than the declared bound cannot be stored there. Increase the declared bound or shorten the expression.",
"fn f() -> str<=3 { return \"far too long\" }";

"L0113", "unbounded loop",
"Loops must have a statically known trip count (`for i in 0..N` with constant `N`, or iteration over a bounded list). This is what lets the planner bound KV memory and prefill cost.",
"fn f(n: int) { for i in 0..n { } }";

"L0114", "recursion is not allowed",
"Lumvar forbids recursive functions so that every program has a finite, statically analyzable context graph.",
"fn f() { f() }";

"L0115", "unknown field",
"The schema or model declaration has no field with this name.",
"schema S { a: int }\nfn g(s: S) -> int { return s.b }";

"L0116", "structured output does not fit",
"The smallest valid output for this `json<T>` schema or `choice[...]` needs more tokens than `max` allows, so the generation could never succeed.",
"schema S { name: str<=10, age: int }\nmodel m = \"x\" { layers: 1, kv_heads: 1, head_dim: 8 }\nfn main() { let (c, s) = gen open m max 2 as json<S>\n drop c }";

"L0117", "unbounded string appended to a context",
"Only strings with a static bound (`str<=N`) may be appended to a context, otherwise KV memory could not be bounded.",
"model m = \"x\" { layers: 1, kv_heads: 1, head_dim: 8 }\nfn f(s: str) { let c = open m ++ s\n drop c }";

"L0118", "invalid declaration",
"A model, schema, tool or attribute declaration is malformed, for example a model missing `layers`, an unknown KV format, or an unknown attribute.",
"model m = \"x\" { layers: 1 }";

"L0119", "duplicate definition",
"Two items, parameters, or fields have the same name.",
"fn f() {}\nfn f() {}";

"L0120", "unknown span",
"`splice c at name` requires that `name` labels a region (`#[name]`) that is present in the context `c`.",
"model m = \"x\" { layers: 1, kv_heads: 1, head_dim: 8 }\nfn main() { let c = open m ++ \"hi\"\n let c = splice c at doc with \"x\"\n drop c }";

"L0121", "duplicate span label",
"A context may contain each span label at most once, so that `splice` is unambiguous.",
"model m = \"x\" { layers: 1, kv_heads: 1, head_dim: 8 }\nfn main() { let c = open m ++ #[a] \"x\" ++ #[a] \"y\"\n drop c }";

"L0122", "unresolved import",
"`import \"./file.lum\"` resolves relative files on disk via the CLI loader. Inline sources (such as the playground or MCP inline checks) cannot resolve filesystem imports.",
"";

"L0130", "speculation must end in commit or rollback",
"Every path through a `speculate` block must end with `commit (ctx, value)` or `rollback value`. That is what makes speculation transactional.",
"model m = \"x\" { layers: 1, kv_heads: 1, head_dim: 8 }\nfn main() {\n  let c = open m\n  let (c, v) = speculate c { let x = 1 }\n  drop c\n}";

"L0131", "outer context used inside speculation",
"Inside `speculate`, only the speculated context and contexts created inside the block are accessible. Other outer contexts are frozen so that a rollback can restore the exact prior state.",
"";

"L0132", "statement not allowed here",
"`return` is not allowed inside `speculate`, and `commit`/`rollback` are only allowed inside `speculate`.",
"fn main() { rollback 1 }";

"L0200", "KV memory budget exceeded",
"The planner computed a worst-case peak KV-cache footprint larger than the function's `@budget(kv = ...)`. The plan output shows which contexts are live at the peak. Reduce `max`, drop contexts earlier, use `fork` to share prefixes, or use a smaller KV format.",
"";

"L0201", "prefill budget exceeded",
"The worst-case number of prompt tokens the engine must prefill exceeds `@budget(prefill = ...)`.",
"";

"L0202", "context length exceeded",
"Some context could grow longer than the model's `max_ctx`.",
"";

"L0203", "dollar cost budget exceeded",
"The planner's cache-aware worst-case dollar estimate exceeds `@budget(usd = ...)`, or no model in the function declares pricing (`input_usd`, `output_usd`).",
"";

"W0210", "splice forces re-prefill",
"Splicing a span that is followed by other content forces every following token to be re-prefilled on engines without position-corrected KV editing. The warning reports the worst-case token count.",
"";

"L0300", "tensor shape mismatch",
"The static shapes of tensors are incompatible, for example `[1, 256] @ [128, 64]`.",
"fn main() { let a = zeros([1, 4])\n let b = zeros([3, 2])\n let c = a @ b }";

"L0301", "accuracy bound violated",
"The compiler's sound, worst-case error bound for the returned tensor is larger than the function's `@accuracy(...)` contract. The error is tracked through every quantization, matmul, and elementwise op.",
"";

"L0302", "possible overflow in number format",
"A tensor whose static magnitude bound exceeds the largest finite value of a non-scaled format (for example 448 for fp8_e4m3) is being quantized. Scale it first or use a block-scaled format (mxfp4, nvfp4, int8).",
"fn main() { let t = rand_uniform([4], -1000.0, 1000.0, 1)\n let q = quant(t, fp8_e4m3) }";

"L0303", "unknown number format",
"Formats are: f32, bf16, f16, fp8_e4m3, fp8_e5m2, int8, mxfp4, mxfp4_oas, nvfp4.",
"";

"L0400", "untrusted data reaches a trusted position",
"Lumvar tracks where every value came from. Tool results are untrusted by default (they may contain text an attacker wrote, such as a web page or an email), and anything computed from untrusted data is untrusted too: a `gen` over a context that holds untrusted text, a string built from it, a branch taken because of it. A parameter of a `@privileged` tool, a parameter or return type marked `@trusted`, or a `let` annotated `@trusted` may only receive trusted data. This is what stops a prompt injection from choosing, say, the recipient of an email. Constrain the value to a fixed set of options and `endorse` it, or restructure the program so the trusted value comes from the user or the program itself.",
"tool fetch(url: str<=64) -> str<=256\n@privileged tool send(to: str<=64) -> str<=8\nmodel m = \"x\" { layers: 1, kv_heads: 1, head_dim: 8 }\nfn main() {\n  let page = fetch(\"https://example.com\")\n  let (c, to) = gen open m ++ page ++ \"Recipient:\" max 16\n  drop c\n  let r = send(to)   // `to` was chosen by text on the page\n}";

"L0401", "privileged action controlled by untrusted data",
"A `@privileged` tool is called inside an `if`, loop, or speculation whose path depends on untrusted data. Even if every argument is trusted, an attacker could decide *whether* the action happens. Decide on trusted data, or `endorse` a constrained choice first.",
"tool fetch(url: str<=64) -> str<=256\n@privileged tool delete_all() -> str<=8\nfn main() {\n  let page = fetch(\"https://example.com\")\n  if contains(page, \"please delete\") { let r = delete_all() }\n}";

"L0402", "secret data reaches a public position",
"Data from a tool declared `-> ... @secret` (and everything derived from it, including LLM output over a context that contains it) may not be passed to an `@egress` tool or to a parameter or return marked `@public`. This stops exfiltration: an injected instruction cannot make the agent send private data out. Use `declassify` on trusted data when releasing it is intended.",
"tool inbox() -> str<=512 @secret\n@egress tool post(text: str<=512) -> str<=8\nfn main() {\n  let mail = inbox()\n  let r = post(mail)\n}";

"L0403", "egress controlled by secret data",
"An `@egress` tool is called on a path that depends on secret data, so whether (or how often) it runs reveals that data.",
"tool inbox() -> str<=512 @secret\n@egress tool ping() -> str<=8\nfn main() {\n  if contains(inbox(), \"bank\") { let r = ping() }\n}";

"L0404", "cannot endorse a value of unbounded capacity",
"`endorse(x)` upgrades untrusted data to trusted. That is only safe when every value `x` could take is one the program is prepared to act on, so Lumvar requires `x` to range over a finite, statically known set: a `bool`, a `gen ... as choice[...]`, or a string literal chosen between branches. Free text and numbers cannot be endorsed; constrain them first.",
"tool fetch(url: str<=64) -> str<=256\nfn main() {\n  let page = fetch(\"https://example.com\")\n  let p = endorse(page)\n}";

"L0405", "endorse or declassify depends on untrusted data",
"Robust declassification: the decision to endorse or declassify must not itself be controlled by an attacker, so `endorse` and `declassify` are rejected on paths that depend on untrusted data.",
"tool fetch(url: str<=64) -> str<=256\nfn main() {\n  let page = fetch(\"https://example.com\")\n  if contains(page, \"x\") { let b = endorse(true) }\n}";

"L0406", "endorsement budget exceeded",
"`@budget(endorse = N bits)` bounds how much untrusted data can steer trusted decisions. Each `endorse` of a value with k possible values admits log2(k) bits, multiplied by how many times it can run (loop trip counts and calls). The total for this function exceeds the budget.",
"";

"L0407", "declassifying untrusted data",
"`declassify(x)` releases secret data as public. If `x` is also untrusted, an attacker could choose what is released (for example an injected instruction asking to summarize a different email), so only trusted values may be declassified.",
"tool inbox() -> str<=512 @secret\nfn main() {\n  let d = declassify(inbox())\n}";

"L0420", "untrusted parameter on a privileged tool",
"A parameter of a `@privileged` tool (declared in the program or in `lumvar.policy.toml`) is annotated `@untrusted`. That opt-out would let text an attacker wrote reach a privileged action while `lumvar audit` certifies that no untrusted data influences one, so it is always rejected, with or without a policy. Keep the parameter trusted and `endorse` a constrained choice, or split the tool so that the part taking free text is not privileged.",
"@privileged tool archive(id: str<=64 @untrusted) -> str<=8\nfn main() { let r = archive(\"1\") }";

"L0421", "secret parameter on an egress tool",
"A parameter of an `@egress` tool (declared in the program or in `lumvar.policy.toml`) is annotated `@secret`. That opt-out would let secret data leave the program while `lumvar audit` certifies that none reaches egress, so it is always rejected. `declassify` trusted data when releasing it is intended.",
"@egress tool post(text: str<=64 @secret) -> str<=8\nfn main() { let r = post(\"hi\") }";

"L0422", "inline label loosens the policy",
"`lumvar.policy.toml` is owned by the security team and merges with the labels written in the program by taking the stricter of the two: code may tighten a label, never loosen it. This label would loosen one, for example `-> str<=256 @trusted` on a tool the policy says returns untrusted data, `@public` on a result the policy says is secret, or `@untrusted` / `@secret` on a parameter the policy lists in `trusted_params` / `public_params`. Remove the label, or ask the policy owner to change the policy.\n\nWith `[tools.read_email]` in the policy (`returns` defaults to untrusted), this is rejected:\n\n    tool read_email(i: int) -> str<=1024 @trusted @secret",
"";

"L0423", "tool not listed in the policy",
"The policy's `[defaults] unlisted_tools = \"deny\"` (the default) requires every tool the program declares to have a `[tools.NAME]` entry saying what it returns and whether it is a privileged or egress sink. A new tool cannot be added without the policy owner's review. Add the entry to `lumvar.policy.toml`, or set `unlisted_tools = \"egress\"` to treat unlisted tools as egress sinks with untrusted results. When several policy files apply, a tool listed only by a nearer file is still denied by an outer file that denies unlisted tools.",
"";

"L0424", "trusted entry parameter under an untrusted-entry policy",
"The policy sets `[defaults] entry_params = \"untrusted\"` (the default): arguments of an entry function (`main`, the function given with `--entry`, or any function nothing calls) come from outside the program (the host, `lumvar run --arg doc=@file.txt`), so they start untrusted. Annotating one `@trusted` would loosen that. Remove the annotation and `endorse` a constrained choice where a trusted value is needed, or ask the policy owner to set `entry_params = \"trusted\"`. On a function that other functions call, `@trusted` is a requirement checked at each call site and is allowed.",
"";

"L0425", "policy names an unknown parameter",
"A `trusted_params` or `public_params` list in `lumvar.policy.toml` names a parameter the tool does not have, usually because the tool's signature changed after the policy was written. A stale entry protects nothing, so the policy must be updated to the tool's current parameters.",
"";
}

pub fn lookup(code: &str) -> Option<&'static CodeInfo> {
    CODES.iter().find(|c| c.code == code)
}
