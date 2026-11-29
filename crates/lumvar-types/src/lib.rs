//! Type checking for Lumvar: linear contexts, token bounds, spans, speculation,
//! and the precision (number format + error bound) layer.

pub mod check;
pub mod flow;
pub mod policy;
pub mod ty;

pub use check::{check, Accuracy, Budget, Checked, ConstVal, FnInfo, ModelInfo, PrefixInfo, Sig};
pub use ty::Ty;

use lumvar_syntax::ast::Program;
use lumvar_syntax::Diagnostic;

/// Parse and check a source file. Warnings are returned alongside a successful result.
pub fn frontend(src: &str) -> Result<(Program, Checked, Vec<Diagnostic>), Vec<Diagnostic>> {
    frontend_with(src, &policy::FlowOptions::default())
}

/// [`frontend`] with a security policy and/or strict mode applied to the information-flow analysis.
pub fn frontend_with(src: &str, opts: &policy::FlowOptions) -> Result<(Program, Checked, Vec<Diagnostic>), Vec<Diagnostic>> {
    let prog = lumvar_syntax::parse(src).map_err(|d| vec![d])?;
    let (checked, mut diags) = check(&prog);
    if !diags.iter().any(|d| d.is_error()) {
        // Information flow is only meaningful on a well-typed program.
        diags.extend(flow::analyze_with(&prog, &checked, opts).1);
    }
    if diags.iter().any(|d| d.is_error()) {
        Err(diags)
    } else {
        Ok((prog, checked, diags))
    }
}
