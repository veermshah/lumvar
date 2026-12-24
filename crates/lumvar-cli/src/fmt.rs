//! Canonical, comment-preserving formatter for `.lum` source files.
//!
//! Normalizes line endings (`\n`), trims trailing whitespace, collapses runs of
//! multiple blank lines to a single blank line, ensures one trailing newline,
//! and applies deterministic 2-space indentation tracking `{}` and `[]` depth
//! while ignoring string literals and `//` line comments.

/// Scan a line outside strings and `//` comments to count leading closing
/// delimiters and net delimiter delta.
fn scan_delims(line: &str) -> (usize, isize) {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut in_str = false;
    let mut leading_close = 0usize;
    let mut seen_non_close = false;
    let mut delta = 0isize;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            break;
        }
        if b == b'"' {
            in_str = true;
            seen_non_close = true;
            i += 1;
            continue;
        }
        match b {
            b'}' | b']' => {
                if !seen_non_close {
                    leading_close += 1;
                }
                delta -= 1;
            }
            b'{' | b'[' => {
                seen_non_close = true;
                delta += 1;
            }
            b' ' | b'\t' => {}
            _ => {
                seen_non_close = true;
            }
        }
        i += 1;
    }
    (leading_close, delta)
}

/// Format a Lumvar source file into canonical style (idempotent).
pub fn format_source(input: &str) -> String {
    let normalized = input.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = String::with_capacity(normalized.len() + 1);
    let mut depth: isize = 0;
    let mut blank_run = 0usize;
    let mut emitted_any = false;

    for raw in normalized.split('\n') {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            if emitted_any {
                blank_run += 1;
            }
            continue;
        }
        if blank_run > 0 {
            out.push('\n');
            blank_run = 0;
        }
        let (leading_close, delta) = scan_delims(trimmed);
        let line_depth = (depth - leading_close as isize).max(0) as usize;
        for _ in 0..line_depth {
            out.push_str("  ");
        }
        out.push_str(trimmed);
        out.push('\n');
        emitted_any = true;
        depth = (depth + delta).max(0);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formatter_is_idempotent_and_preserves_strings_and_comments() {
        let messy = "\r\n// header\r\n\r\n\r\nfn   main() {\r\n      let s = \"keep { braces } // inside\"   \r\n  if true {\r\nlet x = 1\r\n   } else {\r\nlet x = 2\r\n}\r\n}\r\n\r\n";
        let once = format_source(messy);
        let twice = format_source(&once);
        assert_eq!(once, twice);
        assert!(once.contains("\"keep { braces } // inside\""));
        assert!(once.contains("// header\n"));
        assert!(once.contains("  if true {\n    let x = 1\n  } else {\n    let x = 2\n  }\n"));
        assert!(!once.contains("\r"));
        assert!(!once.contains("\n\n\n"));
        assert!(once.ends_with('\n'));
    }
}
