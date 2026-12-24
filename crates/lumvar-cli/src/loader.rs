//! Multi-file loader for `import "./path.lum"` declarations.
//!
//! Resolves imports relative to the importing file, detects cycles, deduplicates
//! diamond imports by canonical path, and appends imported sources *after* the
//! root file while blanking out `import` spans with spaces (preserving newlines).
//! That guarantees every byte offset and line number in the root file stays exact.

use lumvar_syntax::ast::Item;
use lumvar_syntax::Source;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

fn blank_span(bytes: &mut [u8], start: usize, end: usize) {
    let hi = end.min(bytes.len());
    for b in &mut bytes[start.min(hi)..hi] {
        if *b != b'\n' {
            *b = b' ';
        }
    }
}

fn blank_imports(text: &str, items: &[Item]) -> String {
    let mut bytes = text.as_bytes().to_vec();
    for it in items {
        if let Item::Import(d) = it {
            blank_span(&mut bytes, d.span.start, d.span.end);
            // Also blank an optional trailing semicolon on the same import statement.
            if bytes.get(d.span.end) == Some(&b';') {
                bytes[d.span.end] = b' ';
            }
        }
    }
    String::from_utf8(bytes).expect("blanking ASCII spans preserves UTF-8")
}

fn load_rec(
    path: &Path,
    visiting: &mut Vec<PathBuf>,
    visited: &mut HashSet<PathBuf>,
    imported_chunks: &mut Vec<(String, String)>,
    is_root: bool,
) -> Result<String, String> {
    let canon = std::fs::canonicalize(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if visiting.contains(&canon) {
        let mut chain: Vec<String> = visiting.iter().map(|p| p.display().to_string()).collect();
        chain.push(canon.display().to_string());
        return Err(format!("import cycle: {}", chain.join(" -> ")));
    }
    if !is_root && visited.contains(&canon) {
        return Ok(String::new());
    }
    let text = std::fs::read_to_string(&canon)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;

    let prog = match lumvar_syntax::parse(&text) {
        Ok(p) => p,
        Err(_) => {
            // Preserve raw source so the compiler emits the syntax error cleanly.
            visited.insert(canon);
            return Ok(text);
        }
    };

    let imports: Vec<String> = prog
        .items
        .iter()
        .filter_map(|it| if let Item::Import(d) = it { Some(d.path.clone()) } else { None })
        .collect();
    let cleaned = blank_imports(&text, &prog.items);
    let base_dir = canon.parent().unwrap_or_else(|| Path::new("."));

    visiting.push(canon.clone());
    for rel in imports {
        let target = base_dir.join(&rel);
        let target_canon = std::fs::canonicalize(&target).map_err(|e| {
            format!("cannot resolve import `{rel}` from {}: {e}", path.display())
        })?;
        if !visited.contains(&target_canon) {
            let chunk = load_rec(&target, visiting, visited, imported_chunks, false)?;
            if !chunk.is_empty() {
                imported_chunks.push((rel, chunk));
            }
        }
    }
    visiting.pop();
    visited.insert(canon);

    if is_root {
        let mut combined = cleaned;
        for (rel, chunk) in imported_chunks.drain(..) {
            combined.push_str("\n// --- imported: ");
            combined.push_str(&rel);
            combined.push_str(" ---\n");
            combined.push_str(&chunk);
        }
        Ok(combined)
    } else {
        Ok(cleaned)
    }
}

/// Load a `.lum` file and recursively inline any `import "./..."` dependencies.
pub fn load_source(path: &Path, display: String) -> Result<Source, String> {
    let mut visiting = Vec::new();
    let mut visited = HashSet::new();
    let mut chunks = Vec::new();
    let text = load_rec(path, &mut visiting, &mut visited, &mut chunks, true)?;
    Ok(Source::new(display, text))
}
