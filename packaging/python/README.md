# Lumvar

Lumvar is a compile-time safety layer for AI agents: if a prompt injection can trick your agent into calling a sensitive tool or leaking private data, it won't compile.

It is built to work smoothly with coding agents (Claude Code, Cursor, Codex, Windsurf). Set up a project in one command:

```sh
uvx lumvar init        # or: pipx run lumvar init
```

This adds `AGENTS.md`, `CLAUDE.md`, `LUMVAR.md` (the whole language in one file), skills and rules for Claude Code and Cursor, MCP server configs, a starter policy (`lumvar.policy.toml`), and a starter agent.

```sh
pip install lumvar                        # or: uv tool install lumvar
lumvar check main.lum --json              # diagnostics for agents and CI
lumvar audit main.lum                     # prompt-injection audit certificate
lumvar run main.lum --stats --mock-tools  # deterministic simulator, no key needed
lumvar run main.lum --engine anthropic    # or: --engine openai
lumvar mcp                                # stdio MCP server
```

Docs and playground: https://lumvar.veermickey.com

The wheels contain a prebuilt native binary for macOS (arm64, x64), Linux glibc (x64, arm64) and Windows x64. `python -m lumvar` works too.

License: Apache-2.0.

mcp-name: io.github.veermshah/lumvar
