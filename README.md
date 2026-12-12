# Lumvar

[![CI](https://github.com/veermshah/lumvar/actions/workflows/ci.yml/badge.svg)](https://github.com/veermshah/lumvar/actions/workflows/ci.yml)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue)](LICENSE)
[![Release](https://img.shields.io/github/v/release/veermshah/veer-site?label=release)](https://github.com/veermshah/veer-site/releases)

A programming language for LLM agents whose compiler proves prompt-injection safety and static KV-cache memory budgets before execution.

![lumvar check rejecting untrusted dataflow into send_email, then passing after quarantine](docs/media/lumvar-check.gif)

**16K lines of Rust in 7 crates, 150 tests plus noninterference property tests, v0.3.0 on npm and PyPI.**

[Docs](https://lumvar.veermickey.com) | [Write-up](https://blog.veermickey.com)

**A programming language for LLM agents. The compiler proves, before anything runs, that untrusted text cannot choose privileged actions or leak secrets (prompt-injection safety), and how much KV-cache memory, prefill and decode a program can use.**

Lumvar is meant to be written by coding agents. Start a project for yours in one command:

```sh
npx lumvar init        # or: uvx lumvar init
```

That adds `AGENTS.md`, `CLAUDE.md`, `LUMVAR.md` (the [whole language in one file](docs/agent-guide.md)), a Claude Code skill, an MCP server entry in `.mcp.json`, and a starter `main.lum`. Then ask your agent to build something in Lumvar; it checks its own work with `lumvar check --json` and `lumvar audit`, or through the MCP tools.

📖 Docs and downloads: **https://lumvar.veermickey.com** (site source: [veermshah/veer-site](https://github.com/veermshah/veer-site))

```lumvar
model llama = "meta-llama/Llama-3.1-8B-Instruct" { layers: 32, kv_heads: 8, head_dim: 128, kv: fp8_e4m3 }
prefix SYS: llama = "You are a careful senior code reviewer."

@budget(kv = 2GiB, prefill = 12000)
fn review(doc: str<=4096) -> str<=384 {
  let c = open SYS ++ "\n<document>\n" ++ #[doc] doc ++ "\n</document>\n"
  let (a, b) = fork c                                   // shared prefix, proven zero-copy
  let (a, summary) = gen a ++ "Summarize the change:" max 128
  drop a
  let b = splice b at doc with "<document elided>"      // typed KV-cache edit
  let (b, patch) = speculate b {                         // transactional commit/rollback
    let (b, p) = gen b ++ "Propose a one-line patch:" max 64
    if contains(p, "fix") { commit (b, p) } else { rollback "no patch" }
  }
  drop b
  return summary + " | patch: " + patch
}
```

Here is what the compiler does with an agent that drafts an email reply and sends it. It is `examples/inbox_agent.lum` cut down and with the quarantine removed. The full file also declares the example's model, prefix, `read_email` and `send_email`, so the line numbers below count those lines:

```lumvar
fn main() {
  let base = open TRIAGE
  let (base, reply) = gen base ++ "\n<email>\n" ++ read_email(0) ++ "\n</email>\nDraft a reply:" max 128
  let r = send_email("me@example.com", reply)
  drop base
}
```

`lumvar check` (v0.3.0) rejects it before anything runs. The first of its two errors:

```text
error[L0400]: argument `body` of `send_email` may be controlled by untrusted data (`send_email` is privileged)
   --> inbox_leak.lum:10:40
   |
10 |   let r = send_email("me@example.com", reply)
   |                                        ^^^^^ 4. it becomes argument `body` of `send_email`
    = path: how the data gets here, step by step
   ::: inbox_leak.lum:9:52
   |
 9 |   let (base, reply) = gen base ++ "\n<email>\n" ++ read_email(0) ++ "\n</email>\nDraft a reply:" max 128
   |                                                    ^^^^^^^^^^^^^ 1. untrusted text enters here (`read_email`)
   |                       ^^^ 2. the model reads it, so its reply depends on it (`gen`)
   |              ^^^^^ 3. it flows into `reply`
    = note: a prompt injection in that data could choose this value
```

The second error, L0402, flags that the secret email text would leave through `send_email`, which is an egress tool.

## Why

LLM programs (agents, RAG, tree search) are bottlenecked by KV-cache memory and prefill, but serving engines only *guess* at reuse (LRU over radix trees), editing an agent's history silently re-prefills thousands of tokens, and quantization accuracy is checked by running evals. Lumvar makes the structure explicit:

- **Linear contexts.** `Ctx<M>` values are consumed by every operation (`++`, `gen`, `fork`, `splice`, `speculate`, `drop`). Leaks, use-after-free, and ambiguous edits are compile errors.
- **Static KV planner.** An abstract interpreter proves sound upper bounds on peak KV bytes, prefill and decode tokens, context length, and splice re-prefill cost, and emits the context DAG plus reuse hints. `@budget(kv = …, prefill = …)` is a compile-time contract.
- **Prompt-injection safety by construction.** Every value is labelled trusted/untrusted and public/secret. Tool output is untrusted; `@privileged` tools only accept trusted data and `@egress` tools never receive secrets. Labels follow the KV cache (a `splice` cannot launder what later tokens attended to; `speculate { ... rollback }` is a static quarantine), and `endorse` admits a constrained `choice` under a bit budget. `lumvar audit` prints the certificate. See [docs/information-flow.md](docs/information-flow.md).
- **The runtime fails closed.** `lumvar run` errors on an unbound tool (opt into placeholders with `--mock-tools`), on a `choice` output the server returned outside its options, and on an `endorse`d value outside the set the compiler proved; tool arguments go to stdin as JSON (environment variables only with `--tool-env-args`), and each tool call has a timeout (`--tool-timeout`, default 60s). The model server is not trusted to honor constraints. See [Runtime guarantees](docs/information-flow.md#runtime-guarantees).
- **Security-owned policy.** `lumvar.policy.toml` lets AppSec, not the code author, decide which tools are sources, privileged actions or egress channels. It is deny-by-default (unlisted tools do not compile, entry input is untrusted), merges with inline labels by keeping the stricter of the two, and `lumvar audit` names the policy's path and sha256 in every certificate. See [docs/policy.md](docs/policy.md).
- **Precision types.** `Tensor<[64, 32], nvfp4, abs<=…, err<=…>` carries a proven error bound through quantization, matmul, and activations. `@accuracy(rel <= 0.25)` is a compile-time contract across FP8, INT8, MXFP4, and NVFP4.

See the [research survey](https://lumvar.veermickey.com/research/) for the papers behind each feature (SGLang, KVFlow, Leyline, AAFLOW+, transactional KV for speculative decoding, MXFP4/NVFP4 error analyses).

## Agent tooling

| command | for |
|---|---|
| `lumvar init [DIR]` | set a project up for coding agents (see above). Re-running it refreshes `LUMVAR.md` and merges, never clobbers, `AGENTS.md`, `CLAUDE.md` and `.mcp.json` |
| `lumvar check FILE --json` | diagnostics with code, position, notes and explanation, plus plans, as JSON |
| `lumvar guide` | print the compact language guide (`docs/agent-guide.md`, every program in it is tested) |
| `lumvar mcp` | MCP server on stdio with tools `lumvar_check`, `lumvar_audit`, `lumvar_plan`, `lumvar_run` (sim engine), `lumvar_explain`, `lumvar_guide`. Claude Code: `claude mcp add lumvar -- npx -y lumvar mcp` |

## Install

```sh
npm i -g lumvar                 # prebuilt binary via npm
pip install lumvar              # or: uv tool install lumvar
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/veermshah/veer-site/releases/latest/download/lumvar-cli-installer.sh | sh
```

## Run on your models

The same checked program runs on Claude, OpenAI-compatible chat APIs, or your own SGLang, vLLM or llama.cpp server, with retries, timeouts, prompt caching and provider token usage shown next to the static plan:

```sh
ANTHROPIC_API_KEY=... lumvar run triage.lum --engine anthropic --stats
OPENAI_API_KEY=... lumvar run triage.lum --engine http --dialect openai-chat --endpoint https://api.openai.com --stats
```

Hosted models can be declared without KV geometry (`model claude = "claude-sonnet-5-5"`): token budgets are still proven, KV-byte budgets count only models with declared geometry, and off-script or over-budget output fails closed. Setup, flags and how `--stats` reads: [docs/providers.md](docs/providers.md).
## Security policy

Put the policy next to your agent and require security review for it:

```toml
# lumvar.policy.toml               (CODEOWNERS: **/lumvar.policy.toml @your-org/appsec)
[defaults]
unlisted_tools = "deny"            # a new tool needs an entry here first
entry_params = "untrusted"         # `lumvar run --arg doc=@file.txt` is not trusted input

[tools.read_email]
secret = true                      # returns untrusted unless the policy says otherwise

[tools.send_email]
sink = "both"                      # privileged and egress
```

```sh
lumvar check agent.lum              # merges every lumvar.policy.toml from the file's dir up to the repo root
lumvar check agent.lum --require-policy   # in CI: fail if no policy applies
lumvar audit agent.lum --json       # the certificate records the policy path and sha256
lumvar check agent.lum --strict     # no policy: unlabelled tool arguments are egress sinks
```

Code may tighten the policy (add `@privileged`, mark a result `@secret`) but never loosen it: `@trusted` on a tool the policy says is untrusted is L0422. Regardless of any policy, an `@untrusted` parameter on a privileged tool (L0420) and a `@secret` parameter on an egress tool (L0421) are rejected, since they made the audit certificate false. [examples/lumvar.policy.toml](examples/lumvar.policy.toml) is the policy the examples are checked against.

## Layout

| crate | role |
|---|---|
| `lumvar-syntax` | lexer, parser, AST, diagnostics, error-code registry |
| `lumvar-numerics` | number formats, bit-exact quantization simulators, sound error-bound algebra |
| `lumvar-types` | type checker: linearity, token bounds, spans (must/may), speculation, tensor bounds, information flow |
| `lumvar-plan` | static planner (abstract interpretation over paged KV segments) |
| `lumvar-runtime` | paged context store, `sim`, self-hosted (SGLang, vLLM, llama.cpp) and hosted (Anthropic, OpenAI-compatible chat) engines, interpreter |
| `lumvar-cli` | the `lumvar` binary: `check`, `plan`, `run`, `types`, `audit`, `explain`, `init`, `guide`, `mcp` |

## Develop

```sh
cargo test --workspace                 # unit, soundness and noninterference property tests, CLI, HTTP mock
cargo run -p lumvar-cli -- run examples/review.lum --stats --mock-tools
cargo run -p lumvar-cli -- audit examples/inbox_agent.lum
python3 scripts/gen_site.py            # regenerate cookbook + error pages in ../lumvar-site
python3 scripts/check_docs.py          # compile every program in the docs
```

## CI

`lumvar check` and `lumvar audit` take files or directories and `--format human|json|sarif` (audit also `markdown`). `lumvar audit --format json` includes a deterministic certificate (source hashes, every sink and `endorse`/`declassify` site), and `--baseline old.json --fail-on-new` fails a pull request that makes the program riskier. The root `action.yml` wires this into GitHub code scanning; see [docs/ci.md](docs/ci.md).

## Releasing

Push a version tag; the release workflow builds macOS (arm64, x64), Windows (x64, MSI), and Linux (x64, arm64) binaries and publishes them, with shell and PowerShell installers, to the public [lumvar-site releases](https://github.com/veermshah/veer-site/releases):

```sh
# bump `version` in Cargo.toml, then
git tag v0.1.0 && git push origin v0.1.0
```

Requires the `GH_RELEASES_TOKEN` repository secret (a token with `repo` access to `veermshah/veer-site`). Or run the *Scheduled release* workflow by hand with a `bump` of patch, minor or major: it bumps `Cargo.toml`, tags and pushes for you.

## Publishing to npm and PyPI

When a release succeeds, `.github/workflows/publish.yml` downloads its archives, repackages them with `scripts/package.py` (an npm package `lumvar` with one optional dependency per platform, `lumvar-darwin-arm64` and friends, and one PyPI wheel per platform), smoke-tests them, and publishes. It needs credentials once:

- **npm:** a repository secret `NPM_TOKEN` (an npm granular access token with read and write access to packages). After the first publish you can switch to npm trusted publishing for each package (repository `veermshah/lumvar`, workflow `publish.yml`, environment `npm`) and delete the token.
- **PyPI:** add a pending trusted publisher at pypi.org for project `lumvar` (owner `veermshah`, repository `veer`, workflow `publish.yml`, environment `pypi`). No token needed. A `PYPI_API_TOKEN` secret works too.

To publish an existing release again, run *Publish packages* by hand with its version.

## License

Lumvar is licensed under the [GNU Affero General Public License v3.0 or later](LICENSE), with the [Lumvar Program and Output Exception](LICENSE-EXCEPTION.md).

- **Your programs are yours.** Code you write in Lumvar, and everything Lumvar outputs (diagnostics, plans, audit certificates, files from `lumvar init`), can be used and sold under any license you choose.
- **Lumvar itself stays open.** If you modify Lumvar or build a product on top of it, including a hosted service, you must publish that work's source under the AGPL too.

### Commercial licensing

Commercial licenses for using or embedding Lumvar without the AGPL's obligations are available from Veer Shah. Contact: [veermickey@gmail.com](mailto:veermickey@gmail.com).

Contributions are accepted under the contributor license agreement in [CONTRIBUTING.md](CONTRIBUTING.md).

The license texts are templates and not legal advice.
