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
}

impl Diagnostic {
    pub fn error(code: &'static str, span: Span, message: impl Into<String>) -> Self {
        debug_assert!(crate::codes::lookup(code).is_some(), "unregistered code {code}");
        Diagnostic { code, severity: Severity::Error, message: message.into(), span, labels: vec![], notes: vec![] }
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
        let _ = writeln!(out, "{sev}[{}]: {}", self.code, self.message);
        let (line, col) = src.line_col(self.span.start);
        let _ = writeln!(out, "  --> {}:{}:{}", src.name, line + 1, col + 1);
        render_snippet(&mut out, src, self.span, "");
        for (span, msg) in &self.labels {
            let (l, c) = src.line_col(span.start);
            let _ = writeln!(out, "  ::: {}:{}:{}", src.name, l + 1, c + 1);
            render_snippet(&mut out, src, *span, msg);
        }
        for n in &self.notes {
            let _ = writeln!(out, "   = note: {n}");
        }
        let _ = writeln!(out, "   = help: run `veer explain {}` for details", self.code);
        out
    }
}

fn render_snippet(out: &mut String, src: &Source, span: Span, msg: &str) {
    let (line, col) = src.line_col(span.start);
    let (end_line, end_col) = src.line_col(span.end);
    let text = src.line_text(line);
    let width = if end_line == line { (end_col.saturating_sub(col)).max(1) } else { (text.chars().count().saturating_sub(col)).max(1) };
    let num = format!("{}", line + 1);
    let pad = " ".repeat(num.len());
    let _ = writeln!(out, "{pad} |");
    let _ = writeln!(out, "{num} | {text}");
    let _ = writeln!(out, "{pad} | {}{} {msg}", " ".repeat(col), "^".repeat(width));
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
            help: format!("run `veer explain {}` for details", self.code),
            docs_url: crate::codes::docs_url(self.code),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_positions_are_one_based() {
        let src = Source::new("a.veer", "fn main() {\n  let x = 1\n}\n");
        let d = Diagnostic::error("V0100", Span::new(16, 17), "unknown name `x`").label(Span::new(0, 2), "here");
        let r = d.to_record(&src);
        assert_eq!(r.region, Region { start_line: 2, start_column: 5, end_line: 2, end_column: 6 });
        assert_eq!(r.labels[0].region.start_line, 1);
        assert_eq!(r.labels[0].region.start_column, 1);
        assert_eq!(r.docs_url, "https://veer-lang.vercel.app/errors/v0100/");
        assert_eq!(r.severity, "error");
        assert_eq!(r.title, "unknown name");
    }
}
