# Running on model providers

`lumvar run` executes a Lumvar program against a real model. The compile-time
guarantees do not change with the provider: `lumvar check` and `lumvar audit`
prove the same budgets and information-flow properties whichever engine runs
the program. What changes is where `gen` gets its text and which numbers
`--stats` can measure.

| Provider | Flags | Endpoint called | Key |
|---|---|---|---|
| Anthropic (Claude) | `--engine anthropic` | `https://api.anthropic.com/v1/messages` | `ANTHROPIC_API_KEY` |
| OpenAI and OpenAI-compatible chat APIs | `--engine openai` (or `--engine http --dialect openai-chat --endpoint URL`) | `{endpoint}/v1/chat/completions` | `OPENAI_API_KEY` (or `LUMVAR_API_KEY`) |
| Google Gemini | `--engine gemini` (or `--engine http --dialect gemini`) | `https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent` | `GEMINI_API_KEY` (or `LUMVAR_API_KEY`) |
| SGLang | `--engine http --dialect sglang --endpoint http://localhost:30000` | `{endpoint}/v1/completions` | optional |
| vLLM | `--engine http --dialect vllm --endpoint http://localhost:8000` | `{endpoint}/v1/completions` | optional |
| llama.cpp server | `--engine http --dialect llamacpp --endpoint http://localhost:8080` | `{endpoint}/v1/completions` | optional |

Keys are only read from the environment. Never put them in a `.lum` file or
on the command line.

## Declaring a hosted model

A self-hosted model declares its KV geometry so the planner can bound KV
memory in bytes:

```lumvar
model llama = "meta-llama/Llama-3.1-8B-Instruct" { layers: 32, kv_heads: 8, head_dim: 128, kv: fp8_e4m3 }
```

A hosted API does not publish its geometry. Declare it with no field block,
or with `hosted: true` when you want to state its context window:

```lumvar
model claude = "claude-sonnet-5-5"
prefix SYS: claude = "You triage support tickets. Answer with one label."

@budget(kv = 1GiB, prefill = 4000)
fn triage(ticket: str<=2000) -> str {
  let c = open SYS ++ "\nTicket:\n" ++ ticket ++ "\nLabel:"
  let (c, label) = gen c max 8 as choice["billing", "bug", "account", "other"]
  drop c
  return label
}

fn main() { print(triage("I was charged twice this month.")) }
```

```lumvar
model claude = "claude-sonnet-5-5" { hosted: true, max_ctx: 1000000 }
fn main() {
  let (c, a) = gen open claude ++ "Say hi." max 16
  drop c
  print(a)
}
```

Token bounds (context length, prefill, decode, `max_ctx` (L0202),
`@budget(prefill = …)`) are still proven. KV bytes of a hosted model are not
modeled, so a `@budget(kv = …)` covers only the models with declared geometry:
a function that mixes a local and a hosted model is still checked (L0200) for
the local one, with a note naming the hosted one. When every model the
function uses is hosted, the planner skips the KV budget and says so:

```text
$ lumvar plan triage.lum --entry triage
plan for `triage`
  model claude     hosted API (KV geometry not declared)
  peak KV memory    0 B  (budget 1.00 GiB skipped)
  note: KV budget not checked: hosted model `claude` declares no KV geometry (layers, kv_heads, head_dim), so KV bytes are not modeled; token budgets still apply
  ...
```

A field block without the full geometry (`{}`, `{ layers: 2 }`,
`{ max_ctx: 8192 }`) is still an error (L0118), as is geometry on a
`hosted: true` model, so a typo cannot silently turn a local model into a
hosted one.

The model id in the declaration is sent to the provider. Override it per run
with `--model`, for example to try the same program on a cheaper model.

## Anthropic

```sh
export ANTHROPIC_API_KEY=...            # from the Claude Console
lumvar run triage.lum --engine anthropic --stats
lumvar run triage.lum --engine anthropic --model claude-haiku-5-5
```

How a program maps onto the Messages API:

- **Prefixes become a cached system prompt.** When a context was opened from a
  `prefix`, that text is sent as `system` with a `cache_control` breakpoint,
  and the rest of the context is the user message. Top-level automatic caching
  is also on, so forks of one context reuse each other's prefill. Prompts
  shorter than the provider's minimum cacheable length (512 tokens on current
  models) are not cached; the request still succeeds.
- **`choice[...]` and `as json<T>` use structured outputs** (`output_config.format`
  with a JSON schema), not forced tool calls, which current Claude models
  reject. Scalars, lists and choices are wrapped as `{"value": ...}` because
  the API wants an object at the root, and unwrapped on return. The provider
  limit is raised by 16 tokens to fit the wrapper, and only the unwrapped
  value enters the context.
- **Fail closed.** A `choice` answer that is not one of the declared options
  is a runtime error (`model answered X, expected one of ...`), never a value.
  `str<=N` fields in `json<T>` are checked after parsing (the API cannot
  enforce string lengths), and any output longer than the `gen`'s `max` is
  rejected before it enters the context.
- **Thinking.** Current Claude models think before answering, and thinking
  tokens count against `max_tokens`. Lumvar sends `output_config.effort` (default
  `low`, set it with `--effort`) and adds `--reasoning-headroom` tokens
  (default 1024 for Anthropic) to the provider limit of every `gen`. If a
  `gen` still runs out before writing text, the run stops with an error that
  says so. Thinking text is never added to the context. When a reply contains
  thinking, the provider's output count includes it, so the visible text is
  measured in bytes against the `gen`'s `max`; give free-text gens a `max`
  that fits their answer in bytes.
- **Sampling.** API version `2026-10-21` (sent as `anthropic-version`) does not
  accept `temperature`, so `--temperature` is ignored for Anthropic with a note.
- **Refusals** (`stop_reason: "refusal"`) are runtime errors, never treated as output.

`--engine anthropic` is the same as `--engine http --dialect anthropic` with
`https://api.anthropic.com` as the default endpoint. Pass `--endpoint` to go
through a gateway that speaks the Messages API.

## OpenAI and OpenAI-compatible chat APIs

```sh
export OPENAI_API_KEY=...
lumvar run triage.lum --engine openai --model gpt-4.1-mini --stats
```

`--engine openai` is shorthand for `--engine http --dialect openai-chat` with `https://api.openai.com` as the default endpoint. Pass `--endpoint` (or `--engine http --dialect openai-chat --endpoint URL`) for any other OpenAI-compatible server:

```sh
lumvar run triage.lum --engine http --dialect openai-chat --endpoint https://your-gateway.example.com --model gpt-4.1-mini --stats
```

- The prefix is sent as a `system` message and the rest of the context as one
  `user` message. A context with no prefix is a single `user` message.
- `as json<T>` and `choice[...]` use `response_format` with a strict
  `json_schema`; choices are a string `enum`, wrapped and unwrapped as above.
- The output limit is sent as `max_completion_tokens`. Reasoning models count
  reasoning tokens against it: use `--reasoning-headroom` and `--effort`
  (sent as `reasoning_effort`).
- `temperature` is sent only when you pass `--temperature`, and `stop` is
  never sent (it is applied to the reply client-side), because reasoning
  models reject both.
- Off-script choices, `str<=N` overruns and over-budget output fail closed,
  as for Anthropic.
- The key is sent as `Authorization: Bearer $OPENAI_API_KEY` when set.

The same dialect works for any server that implements `/v1/chat/completions`,
including the chat endpoints of vLLM and SGLang.

The older `--dialect openai` targets the legacy `/v1/completions` endpoint,
which current hosted chat models do not serve. Use `openai-chat` for them.

## Self-hosted: SGLang, vLLM, llama.cpp

These dialects send the whole context as one raw `prompt` to
`/v1/completions`, which is the closest match to Lumvar's model of a context as
one growing KV cache. Constraints use each server's native extension:

| dialect | `choice[...]` | `as json<T>` |
|---|---|---|
| `sglang` | `regex` | `json_schema` (string) |
| `vllm` | `guided_choice` | `guided_json` |
| `llamacpp` | `json_schema` enum | `json_schema` |

```sh
python -m sglang.launch_server --model-path meta-llama/Llama-3.1-8B-Instruct --port 30000
lumvar run examples/review.lum --engine http --dialect sglang --endpoint http://localhost:30000 --stats
```

Set `LUMVAR_API_KEY` if your server expects a bearer token.

## Flags for every HTTP engine

| flag | default | meaning |
|---|---|---|
| `--endpoint URL` | `http://localhost:8080` (`https://api.anthropic.com` for `--engine anthropic`) | base URL; the API path is appended |
| `--model ID` | the declaration's id | model id sent to the provider |
| `--temperature T` | `0` for completion dialects, unset for `openai-chat` | sampling temperature (never sent to Anthropic) |
| `--timeout SECS` | `120` | limit for one request attempt |
| `--max-retries N` | `3` | retries after HTTP 408, 409, 429, 5xx or a connection error |
| `--request-deadline SECS` | none | overall limit for one `gen`, across attempts and backoff |
| `--effort LEVEL` | `low` for Anthropic, unset otherwise | Anthropic `output_config.effort`, OpenAI `reasoning_effort` |
| `--reasoning-headroom N` | `1024` for Anthropic, `0` otherwise | extra output tokens per `gen` for thinking |

Retries use exponential backoff with jitter (starting near 0.5 s, doubling,
capped at 30 s). A `retry-after` or `retry-after-ms` header from the provider
replaces the computed delay (capped at 60 s). `x-should-retry: true` or
`false` overrides the status rule. Other 4xx errors fail at once. With
`--request-deadline`, each attempt's timeout is clipped to the time left, and
no retry starts that would end past the deadline. A failed run exits with
code 3 and names the last status and how many retries were spent.

## Reading `--stats`

For the triage program above (provider numbers are illustrative):

```text
── engine: anthropic ──
  peak KV                     0 B   planned ≤ 0 B            ✓
  prefill tokens               98   planned ≤ 2067           ✓
  decode tokens                 7   planned ≤ 8              ✓
  reused tokens                51
  gen calls                     1
  server prompt               571
    cache read                540
    cache write                 0
    uncached                   31   planned ≤ 2067           ✓
  server output                 7   planned ≤ 8              ✓
```

- The first rows are Lumvar's own model of the run, measured with the same
  byte bound the planner uses, and they must stay within the plan.
- `server prompt` is what the provider billed as input across all calls;
  `cache read` and `cache write` are the provider's prompt-cache counters, and
  `uncached` is what it actually had to prefill. Hosted APIs resend the whole
  context on every call and their caches are best-effort, so `uncached` can
  exceed the planned prefill even when the program is within budget.
- `server output` is billed output, including thinking and the structured
  output wrapper, so it can exceed the planned decode bound. The context only
  ever receives the visible, unwrapped text.
- `retries` appears when any request was retried.

The provider counts tokens with its own tokenizer, while Lumvar's bounds count
bytes. For ordinary text a token spans at least one byte, so the byte bound is
the conservative one.
