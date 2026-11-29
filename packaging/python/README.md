# Lumvar

Lumvar is a programming language for LLM agents. The compiler proves, before anything runs, that untrusted text (web pages, emails, tool output) cannot choose privileged actions or leak secrets, and how much KV-cache memory and how many tokens a program can use.

It is built to be written by coding agents. Set up a project for your agent in one command:

```sh
uvx lumvar init        # or: pipx run lumvar init
```

This adds `AGENTS.md`, `CLAUDE.md`, `LUMVAR.md` (the whole language in one file), a Claude Code skill, an MCP server entry, and a starter `main.lum`. Then ask your agent to build something in Lumvar.

```sh
pip install lumvar     # or: uv tool install lumvar
lumvar check main.lum --json   # diagnostics for agents and CI
lumvar audit main.lum          # prompt-injection certificate
lumvar run main.lum --stats --mock-tools   # deterministic simulator, no GPU needed
lumvar mcp                     # MCP server: lumvar_check, lumvar_audit, lumvar_run, ...
```

Docs, playground and the agent guide: https://lumvar.veermickey.com

The wheels contain a prebuilt native binary for macOS (arm64, x64), Linux glibc (x64, arm64) and Windows x64. `python -m lumvar` works too.

License: AGPL-3.0-or-later with the Lumvar Program and Output Exception: programs you write in Lumvar, and everything Lumvar outputs, are yours under any license. Commercial licenses for Lumvar itself are available; see https://lumvar.veermickey.com.
