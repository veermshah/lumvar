# Lumvar for VS Code & Cursor

Provides `.lum` syntax highlighting (including `@privileged`, `@egress`, `@untrusted`, `@secret`, `quarantine`, `endorse`, `endorse_in`, and `approve`) and connects to `lumvar lsp` for live diagnostics, hover signatures, and formatting.

## Local install

```sh
cp -r editors/vscode-lumvar ~/.vscode/extensions/lumvar-0.5.0
```

## Using `lumvar lsp` in other editors

- **Neovim (`nvim-lspconfig`):** launch `cmd = { "lumvar", "lsp" }` for filetype `lumvar` (`*.lum`).
- **Zed / Helix:** configure `lumvar lsp` over stdio as the language server for `.lum` files.
- **Formatting:** `lumvar fmt` (or `lumvar fmt --check` in CI).
