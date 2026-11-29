use crate::span::{Source, Span};
use std::fmt::Write;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

/// A compiler diagnostic. `code` refers to an entry in [`crate::codes::CODES`].
#[derive(Clone, Debug)]
pub struct Diagnostic {
    pub code: &'static str,
    pub severity: Severity,
    pub message: String,
    pub span: Span,
    pub labels: Vec<(Span, String)>,
    pub notes: Vec<String>,
    /// Numbered steps showing how data reaches this error (information-flow
    /// diagnostics). Empty for every other diagnostic.
    pub path: Vec<(Span, String)>,
    /// Concrete fixes, rendered as `= help:` lines. May span several lines.
    pub help: Vec<String>,
}

impl Diagnostic {
    pub fn error(code: &'static str, span: Span, message: impl Into<String>) -> Self {
        debug_assert!(crate::codes::lookup(code).is_some(), "unregistered code {code}");
        Diagnostic { code, severity: Severity::Error, message: message.into(), span, labels: vec![], notes: vec![], path: vec![], help: vec![] }
    }
    pub fn warning(code: &'static str, span: Span, message: impl Into<String>) -> Self {
        let mut d = Self::error(code, span, message);
        d.severity = Severity::Warning;
        d
    }
    pub fn label(mut self, span: Span, msg: impl Into<String>) -> Self {
        self.labels.push((span, msg.into()));
        self
    }
    pub fn note(mut self, msg: impl Into<String>) -> Self {
        self.notes.push(msg.into());
        self
    }
    /// Append one step of the exploit path (rendered numbered, in order).
    pub fn step(mut self, span: Span, msg: impl Into<String>) -> Self {
        self.path.push((span, msg.into()));
        self
    }
    pub fn help(mut self, msg: impl Into<String>) -> Self {
        self.help.push(msg.into());
        self
    }
    pub fn is_error(&self) -> bool {
        self.severity == Severity::Error
    }

    /// Render as plain text, rustc-style.
    pub fn render(&self, src: &Source) -> String {
        let mut out = String::new();
        let sev = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        // One gutter width for the whole diagnostic: the widest line number shown.
        let shown = std::iter::once(self.span).chain(self.labels.iter().map(|l| l.0)).chain(self.path.iter().map(|p| p.0));
        let w = shown.map(|s| (src.line_col(s.start).0 + 1).to_string().len()).max().unwrap_or(1);
        let pad = " ".repeat(w);
        // The last step usually is the error itself: label the main snippet with it
        // instead of repeating that snippet at the end of the path.
        let (main_msg, path) = match self.path.split_last() {
            Some(((sp, msg), rest)) if *sp == self.span => (format!("{}. {msg}", self.path.len()), rest),
            _ => (String::new(), &self.path[..]),
        };
        let _ = writeln!(out, "{sev}[{}]: {}", self.code, self.message);
        let (line, col) = src.line_col(self.span.start);
        let _ = writeln!(out, "{pad} --> {}:{}:{}", src.name, line + 1, col + 1);
        render_snippet(&mut out, src, self.span, &main_msg, w);
        for (span, msg) in &self.labels {
            let (l, c) = src.line_col(span.start);
            let _ = writeln!(out, "{pad} ::: {}:{}:{}", src.name, l + 1, c + 1);
            render_snippet(&mut out, src, *span, msg, w);
        }
        if !path.is_empty() {
            let _ = writeln!(out, "{pad}  = path: how the data gets here, step by step");
            render_path(&mut out, src, path, w);
        }
        for n in &self.notes {
            let _ = writeln!(out, "{pad}  = note: {n}");
        }
        for h in &self.help {
            let mut lines = h.lines();
            if let Some(first) = lines.next() {
                let _ = writeln!(out, "{pad}  = help: {first}");
            }
            for l in lines {
                let _ = writeln!(out, "{pad}          {l}");
            }
        }
        let _ = writeln!(out, "{pad}  = help: run `lumvar explain {}` for details", self.code);
        out
    }
}

fn caret_width(src: &Source, span: Span, line: usize, text: &str) -> usize {
    let (_, c) = src.line_col(span.start);
    let (el, ec) = src.line_col(span.end);
    if el == line {
        ec.saturating_sub(c).max(1)
    } else {
        text.chars().count().saturating_sub(c).max(1)
    }
}

fn render_snippet(out: &mut String, src: &Source, span: Span, msg: &str, w: usize) {
    let (line, col) = src.line_col(span.start);
    let text = src.line_text(line);
    let width = caret_width(src, span, line, text);
    let pad = " ".repeat(w);
    let _ = writeln!(out, "{pad} |");
    let _ = writeln!(out, "{:>w$} | {text}", line + 1);
    let _ = writeln!(out, "{pad} | {}{} {msg}", " ".repeat(col), "^".repeat(width));
}

/// Render numbered path steps. Consecutive steps on the same source line share
/// one snippet, with one caret line per step. A step with an empty span stands
/// for steps that were omitted and gets no snippet.
fn render_path(out: &mut String, src: &Source, steps: &[(Span, String)], w: usize) {
    let pad = " ".repeat(w);
    let mut i = 0;
    while i < steps.len() {
        if steps[i].0.start == steps[i].0.end {
            let _ = writeln!(out, "{pad} | {}. {}", i + 1, steps[i].1);
            i += 1;
            continue;
        }
        let (line, col) = src.line_col(steps[i].0.start);
        let mut j = i + 1;
        while j < steps.len() && steps[j].0.start != steps[j].0.end && src.line_col(steps[j].0.start).0 == line {
            j += 1;
        }
        let text = src.line_text(line);
        let _ = writeln!(out, "{pad} ::: {}:{}:{}", src.name, line + 1, col + 1);
        let _ = writeln!(out, "{pad} |");
        let _ = writeln!(out, "{:>w$} | {text}", line + 1);
        for (k, (span, msg)) in steps[i..j].iter().enumerate() {
            let (_, c) = src.line_col(span.start);
            let width = caret_width(src, *span, line, text);
            let _ = writeln!(out, "{pad} | {}{} {}. {msg}", " ".repeat(c), "^".repeat(width), i + k + 1);
        }
        i = j;
    }
}

pub fn render_all(diags: &[Diagnostic], src: &Source) -> String {
    diags.iter().map(|d| d.render(src)).collect::<Vec<_>>().join("\n")
}
