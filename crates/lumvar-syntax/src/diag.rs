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

// ------------------------------------------------------------------ machine-readable form

/// A 1-based source region. Columns count Unicode code points; `end_column` is exclusive.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Region {
    pub start_line: usize,
    pub start_column: usize,
    pub end_line: usize,
    pub end_column: usize,
}

impl Region {
    pub fn of(src: &Source, span: Span) -> Region {
        let (sl, sc) = src.line_col(span.start);
        let (el, ec) = src.line_col(span.end.max(span.start));
        Region { start_line: sl + 1, start_column: sc + 1, end_line: el + 1, end_column: ec + 1 }
    }
}

/// A secondary location attached to a diagnostic.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LabelRecord {
    #[serde(flatten)]
    pub region: Region,
    pub message: String,
}

/// A diagnostic resolved against its source file, ready to serialize (JSON, SARIF).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DiagRecord {
    pub file: String,
    pub code: String,
    pub severity: String,
    pub title: String,
    pub message: String,
    #[serde(flatten)]
    pub region: Region,
    pub labels: Vec<LabelRecord>,
    pub notes: Vec<String>,
    /// How the offending data reaches this diagnostic, source first (information-flow codes only).
    pub path: Vec<LabelRecord>,
    /// The concrete fixes, then a pointer to `lumvar explain`, one per line.
    pub help: String,
    pub docs_url: String,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warning => "warning",
        }
    }
}

impl Diagnostic {
    /// Resolve spans to 1-based lines and columns in `src`.
    pub fn to_record(&self, src: &Source) -> DiagRecord {
        DiagRecord {
            file: src.name.clone(),
            code: self.code.to_string(),
            severity: self.severity.as_str().to_string(),
            title: crate::codes::lookup(self.code).map(|c| c.title).unwrap_or("").to_string(),
            message: self.message.clone(),
            region: Region::of(src, self.span),
            labels: self.labels.iter().map(|(sp, m)| LabelRecord { region: Region::of(src, *sp), message: m.clone() }).collect(),
            notes: self.notes.clone(),
            path: self.path.iter().map(|(sp, m)| LabelRecord { region: Region::of(src, *sp), message: m.clone() }).collect(),
            help: self.help.iter().map(String::as_str).chain(std::iter::once(format!("run `lumvar explain {}` for details", self.code).as_str())).collect::<Vec<_>>().join("\n"),
            docs_url: crate::codes::docs_url(self.code),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_positions_are_one_based() {
        let src = Source::new("a.lum", "fn main() {\n  let x = 1\n}\n");
        let d = Diagnostic::error("L0100", Span::new(16, 17), "unknown name `x`").label(Span::new(0, 2), "here");
        let r = d.to_record(&src);
        assert_eq!(r.region, Region { start_line: 2, start_column: 5, end_line: 2, end_column: 6 });
        assert_eq!(r.labels[0].region.start_line, 1);
        assert_eq!(r.labels[0].region.start_column, 1);
        assert_eq!(r.docs_url, "https://lumvar.veermickey.com/errors/l0100/");
        assert_eq!(r.severity, "error");
        assert_eq!(r.title, "unknown name");
    }
}
