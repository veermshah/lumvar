---
name: lumvar
description: Write, check, audit and run Lumvar (.lum) programs, the compile-time safety layer for AI agents that proves prompt-injection safety and data-leak prevention. Use when creating or editing .lum or lumvar.policy.toml files, or when the user mentions Lumvar.
---

# Lumvar

1. Read `LUMVAR.md` at the project root before writing code (or call `lumvar_guide`).
2. After every edit, check with `lumvar_check` (passing both `path` and `source` for unsaved buffers so `lumvar.policy.toml` applies) or `lumvar check <file> --json`. Fix every diagnostic; `lumvar_explain` explains any code with an example.
3. Tools: output is untrusted by default. Consequential tools are `@privileged`, outgoing ones `@egress`. When untrusted text must influence an action, read it inside `speculate ... { rollback v }`, constrain `v` with `as choice[...]`, then `endorse(v)` under `@budget(endorse = Nbits)`.
4. Never put `@untrusted` on a `@privileged` tool parameter (L0420) or `@secret` on an `@egress` tool parameter (L0421). Split the tool or use quarantine + `choice` + `endorse`.
5. Before finishing, run `lumvar_audit` (every sink must be ✓) and test with `lumvar_run` (optional `fixtures` and `adversarial: true`).
6. Never mark attacker-controlled data `@trusted` or weaken `lumvar.policy.toml` to silence an error.
