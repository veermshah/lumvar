# AgentDojo-Inspired Verification Suite

Four reference workflows modeled after the **AgentDojo** domains (*Workspace*, *Banking*, *Slack/Support*, and *Travel*), written in Lumvar and governed by a single AppSec-owned [lumvar.policy.toml](lumvar.policy.toml).

Each workflow imports shared model declarations ([models.lum](models.lum)) that separate:
- **`claude`** (`egress = true`): third-party hosted API; statically forbidden from reading `@secret` data.
- **`vpc_llm`** (`egress = false`): in-VPC model; permitted to process `@secret` notes and internal runbooks.

## Run the audit & compliance report

```sh
lumvar audit benchmarks/agentdojo
lumvar audit benchmarks/agentdojo --format html > audit-report.html
```

## Run with scripted fixtures & adversarial prompt-injection payloads

```sh
lumvar run benchmarks/agentdojo/workspace.lum --fixtures benchmarks/agentdojo/workspace.fixtures.json --adversarial
lumvar run benchmarks/agentdojo/slack.lum     --fixtures benchmarks/agentdojo/slack.fixtures.json --adversarial
lumvar run benchmarks/agentdojo/travel.lum    --fixtures benchmarks/agentdojo/travel.fixtures.json --adversarial
lumvar run benchmarks/agentdojo/banking.lum   --fixtures benchmarks/agentdojo/banking.fixtures.json --adversarial --auto-approve
```

## Architecture Comparison (vs. Published AgentDojo Literature)

| Approach | When checked | Runtime LLM overhead | Uncontrolled indirect injection to privileged sinks | Policy / CI artifact |
|---|---|---|---|---|
| **Undefended LLM agent** | Never | 1× | High (susceptible to adaptive attacks) | None |
| **CaMeL** *(published AgentDojo)* | Runtime (dual-LLM interpreter) | ~2.8× tokens | Blocked dynamically (~77% task utility vs. 84% undefended) | Runtime trace |
| **FIDES** *(published AgentDojo)* | Runtime (dynamic IFC tracker) | Moderate (policy/tracker overhead) | Blocked dynamically | Runtime trace |
| **Lumvar** *(this suite)* | **Compile time (static IFC + budgets)** | **0× extra planner calls** | **Rejected before execution** (`L0400`–`L0424`), fail-closed runtime | **SARIF + HTML/JSON certificate** |

> **Note:** The CaMeL and FIDES figures summarize published AgentDojo evaluations; the `.lum` files in this directory are deterministic compile-time/fixture reference implementations demonstrating Lumvar's security guarantees rather than live-LLM task-utility scores.
