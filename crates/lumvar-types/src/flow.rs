//! Static information-flow control for LLM programs.
//!
//! Every value carries a label from the four-point lattice
//! `{trusted, untrusted} x {public, secret}` (integrity x confidentiality).
//! The analysis is a flow-sensitive abstract interpretation over the
//! type-checked program, in the style of Volpano, Smith and Irvine (1996) and
//! Hunt and Sands (2006), specialised to Lumvar's linear KV contexts:
//!
//! * A context is a chain of segments. Each segment's label is *cumulative*:
//!   the KV entries of a token are computed while attending to every earlier
//!   token, so a segment is at least as tainted as everything before it.
//! * `gen` treats the model as an arbitrary (adversarial) function of its
//!   context: the output, and the KV it appends, get the label of the whole
//!   context (the rule CaMeL and Fides use dynamically).
//! * `splice` replaces a span, but the KV of every *later* segment was computed
//!   while attending to the old content, so later segments keep its taint. A
//!   splice only removes taint when the spliced span is the last segment.
//! * `speculate { ... rollback v }` restores the exact prior KV state, so the
//!   context leaves the block with its original label; only `v` (and the
//!   decision to roll back) can carry taint out. This is a static,
//!   type-checked quarantine (the dual-LLM pattern).
//! * Control flow raises the program-counter label `pc`: values assigned,
//!   contexts extended and tools called under an untrusted branch are tainted.
//!
//! Sinks are declared on tools: `@privileged` (all arguments must be trusted
//! and the call must not be controlled by untrusted data) and `@egress` (no
//! secret data, and not controlled by secret data). `endorse(x)` upgrades a
//! value with a finite, statically known set of possible values (a
//! `choice[...]`, a `bool`, or literals chosen between branches); the number
//! of bits admitted this way is counted and can be bounded with
//! `@budget(endorse = N bits)`.

use crate::check::{const_eval, Checked, ConstVal};
pub use crate::policy::FlowOptions;
use crate::policy::{ToolPolicy, Trust, Unlisted, POLICY_FILE};
use crate::ty::Ty;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use lumvar_syntax::ast::*;
use lumvar_syntax::{Diagnostic, Span};

/// A point in the label lattice, plus (for diagnostics) where the taint came from.
///
/// `u_path` / `s_path` point into the analysis' path arena: a short chain of
/// steps from the source to here (see [`PathStep`]). They are provenance only,
/// so equality ignores them and the fixpoints are unaffected.
#[derive(Clone, Copy, Debug, Default)]
pub struct Label {
    pub untrusted: bool,
    pub secret: bool,
    /// First untrusted source that flowed here.
    pub u_src: Option<Span>,
    /// First secret source that flowed here.
    pub s_src: Option<Span>,
    /// How the untrusted taint got here (diagnostics only).
    pub u_path: Option<PathId>,
    /// How the secret taint got here (diagnostics only).
    pub s_path: Option<PathId>,
}

impl PartialEq for Label {
    fn eq(&self, o: &Label) -> bool {
        self.untrusted == o.untrusted && self.secret == o.secret && self.u_src == o.u_src && self.s_src == o.s_src
    }
}
impl Eq for Label {}

impl Label {
    pub const BOTTOM: Label = Label { untrusted: false, secret: false, u_src: None, s_src: None, u_path: None, s_path: None };

    pub fn join(self, o: Label) -> Label {
        Label {
            untrusted: self.untrusted || o.untrusted,
            secret: self.secret || o.secret,
            u_src: if self.untrusted { self.u_src.or(o.u_src) } else { o.u_src.or(self.u_src) },
            s_src: if self.secret { self.s_src.or(o.s_src) } else { o.s_src.or(self.s_src) },
            u_path: if self.untrusted { self.u_path.or(o.u_path) } else { o.u_path.or(self.u_path) },
            s_path: if self.secret { self.s_path.or(o.s_path) } else { o.s_path.or(self.s_path) },
        }
    }

    /// Just the lattice point (sources dropped).
    pub fn point(self) -> (bool, bool) {
        (self.untrusted, self.secret)
    }

    pub fn describe(self) -> &'static str {
        match (self.untrusted, self.secret) {
            (false, false) => "trusted, public",
            (true, false) => "untrusted, public",
            (false, true) => "trusted, secret",
            (true, true) => "untrusted, secret",
        }
    }
}

/// Index of a node in the path arena of one [`analyze`] run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PathId(u32);

/// Most steps kept for one path, counting the source and the sink. Longer
/// paths keep the source and the most recent steps.
pub const MAX_PATH_STEPS: usize = 8;

/// One step of an exploit path: what happened to the tainted data, and where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathStep {
    pub span: Span,
    pub what: String,
}

struct PathNode {
    span: Span,
    what: String,
    parent: Option<PathId>,
    /// For an elision step: how many steps it stands for (0 for a real step).
    omitted: usize,
}

/// Hash-consed provenance chains. Each node is one step; a label points at the
/// newest step of its chain. Interning keeps the arena small when loops and
/// branches recompute the same flows.
#[derive(Default)]
struct Paths {
    nodes: Vec<PathNode>,
    index: HashMap<(Span, String, Option<PathId>), PathId>,
}

impl Paths {
    fn intern(&mut self, span: Span, what: String, parent: Option<PathId>) -> PathId {
        self.intern_node(span, what, parent, 0)
    }

    fn intern_node(&mut self, span: Span, what: String, parent: Option<PathId>, omitted: usize) -> PathId {
        let key = (span, what, parent);
        if let Some(id) = self.index.get(&key) {
            return *id;
        }
        let id = PathId(self.nodes.len() as u32);
        self.nodes.push(PathNode { span, what: key.1.clone(), parent, omitted });
        self.index.insert(key, id);
        id
    }

    fn node(&self, id: PathId) -> &PathNode {
        &self.nodes[id.0 as usize]
    }

    /// The node ids of a chain, source first.
    fn chain_ids(&self, id: Option<PathId>) -> Vec<PathId> {
        let mut out = Vec::new();
        let mut cur = id;
        while let Some(i) = cur {
            out.push(i);
            cur = self.node(i).parent;
        }
        out.reverse();
        out
    }

    /// The steps of a chain, source first. An elision step has an empty span
    /// (at the first step it stands for).
    fn chain(&self, id: Option<PathId>) -> Vec<PathStep> {
        self.chain_ids(id).into_iter().map(|i| PathStep { span: self.node(i).span, what: self.node(i).what.clone() }).collect()
    }

    /// Add a step, unless the chain already passes through `span` (loops, re-binding).
    /// A full chain keeps its source, one elision step counting what was dropped,
    /// and the most recent steps; one slot is left for the sink, which the
    /// diagnostic adds.
    fn extend(&mut self, p: PathId, span: Span, what: &str) -> PathId {
        let ids = self.chain_ids(Some(p));
        if ids.iter().any(|&i| self.node(i).span == span) {
            return p;
        }
        if ids.len() < MAX_PATH_STEPS - 1 {
            return self.intern(span, what.to_string(), Some(p));
        }
        let (prev, rest) = if self.node(ids[1]).omitted > 0 { (Some(ids[1]), &ids[2..]) } else { (None, &ids[1..]) };
        let keep = MAX_PATH_STEPS - 4;
        let dropped = &rest[..rest.len() - keep];
        let omitted = prev.map(|e| self.node(e).omitted).unwrap_or(0) + dropped.len();
        let at = prev.or(dropped.first().copied()).map(|i| self.node(i).span.start).unwrap_or(0);
        let src = self.node(ids[0]);
        let (src_span, src_what) = (src.span, src.what.clone());
        let mut id = self.intern(src_span, src_what, None);
        id = self.intern_node(Span::new(at, at), format!("... {omitted} step(s) omitted"), Some(id), omitted);
        for &i in &rest[rest.len() - keep..] {
            let n = self.node(i);
            let (sp, w) = (n.span, n.what.clone());
            id = self.intern(sp, w, Some(id));
        }
        self.intern(span, what.to_string(), Some(id))
    }
}

#[derive(Clone, Debug, PartialEq)]
struct Seg {
    name: Option<String>,
    kv: Label,
}

#[derive(Clone, Debug, PartialEq)]
enum FVal {
    /// Any non-context value. `choices` is the finite set of strings it may hold, if known.
    Data { label: Label, choices: Option<BTreeSet<String>> },
    Ctx(Vec<Seg>),
    Tuple(Vec<FVal>),
}

impl FVal {
    fn data(label: Label) -> FVal {
        FVal::Data { label, choices: None }
    }

    fn label(&self) -> Label {
        match self {
            FVal::Data { label, .. } => *label,
            FVal::Ctx(segs) => segs.iter().fold(Label::BOTTOM, |a, s| a.join(s.kv)),
            FVal::Tuple(vs) => vs.iter().fold(Label::BOTTOM, |a, v| a.join(v.label())),
        }
    }

    /// Join `l` into every leaf (data and context segments).
    fn taint(mut self, l: Label) -> FVal {
        self.taint_mut(l, true);
        self
    }

    /// Join `l` into data leaves only (the assignment rule; contexts get `pc` from the operations that extend them).
    fn taint_data(mut self, l: Label) -> FVal {
        self.taint_mut(l, false);
        self
    }

    fn taint_mut(&mut self, l: Label, ctx: bool) {
        match self {
            FVal::Data { label, .. } => *label = label.join(l),
            FVal::Ctx(segs) => {
                if ctx {
                    for s in segs {
                        s.kv = s.kv.join(l);
                    }
                }
            }
            FVal::Tuple(vs) => vs.iter_mut().for_each(|v| v.taint_mut(l, ctx)),
        }
    }

    /// Apply `f` to every label in the value (data leaves and context segments).
    fn map_labels(&mut self, f: &mut dyn FnMut(Label) -> Label) {
        match self {
            FVal::Data { label, .. } => *label = f(*label),
            FVal::Ctx(segs) => segs.iter_mut().for_each(|s| s.kv = f(s.kv)),
            FVal::Tuple(vs) => vs.iter_mut().for_each(|v| v.map_labels(f)),
        }
    }

    fn segs(&self) -> Vec<Seg> {
        match self {
            FVal::Ctx(s) => s.clone(),
            other => vec![Seg { name: None, kv: other.label() }],
        }
    }

    fn join(&self, o: &FVal) -> FVal {
        match (self, o) {
            (FVal::Data { label: a, choices: ca }, FVal::Data { label: b, choices: cb }) => FVal::Data {
                label: a.join(*b),
                choices: match (ca, cb) {
                    (Some(x), Some(y)) => Some(x.union(y).cloned().collect()),
                    _ => None,
                },
            },
            (FVal::Ctx(a), FVal::Ctx(b)) => {
                let same_shape = a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.name == y.name);
                if same_shape {
                    FVal::Ctx(a.iter().zip(b).map(|(x, y)| Seg { name: x.name.clone(), kv: x.kv.join(y.kv) }).collect())
                } else {
                    // Different shapes: keep the span names both sides have, every
                    // segment at the total join (sound, and stable under loops).
                    let total = self.label().join(o.label());
                    let names_b: BTreeSet<_> = b.iter().filter_map(|s| s.name.clone()).collect();
                    let mut segs = vec![Seg { name: None, kv: total }];
                    for s in a {
                        if let Some(n) = &s.name {
                            if names_b.contains(n) {
                                segs.push(Seg { name: Some(n.clone()), kv: total });
                            }
                        }
                    }
                    FVal::Ctx(segs)
                }
            }
            (FVal::Tuple(a), FVal::Tuple(b)) if a.len() == b.len() => FVal::Tuple(a.iter().zip(b).map(|(x, y)| x.join(y)).collect()),
            _ => self.clone().taint(o.label()),
        }
    }
}

fn last_kv(segs: &[Seg]) -> Label {
    segs.iter().fold(Label::BOTTOM, |a, s| a.join(s.kv))
}

// ------------------------------------------------------------------ report

/// A call to a `@privileged` or `@egress` tool, with the labels that reach it.
#[derive(Clone, Debug)]
pub struct SinkUse {
    pub tool: String,
    pub span: Span,
    pub privileged: bool,
    pub egress: bool,
    pub pc: Label,
    pub args: Vec<(String, Label)>,
    pub ok: bool,
    /// For a violation: how the offending data reaches this call (source first, sink last).
    pub path: Vec<PathStep>,
}

/// A call to a tool whose results are untrusted or secret.
#[derive(Clone, Debug)]
pub struct SourceUse {
    pub tool: String,
    pub span: Span,
    pub label: Label,
}

/// An `endorse` or `declassify` site.
#[derive(Clone, Debug)]
pub struct CastUse {
    pub kind: &'static str,
    pub span: Span,
    /// Number of values the endorsed expression can take (endorse only).
    pub options: Option<usize>,
    /// log2(options) when the value was untrusted, else 0.
    pub bits: f64,
    /// Upper bound on how many times this site runs per call of the entry function.
    pub times: u64,
    /// Call sites from the audited entry function down to this cast.
    pub calls: Vec<Span>,
    /// Whether untrusted data reaches this site (endorse only).
    pub untrusted: bool,
    /// The finite set of strings the endorsed value ranges over, if known
    /// (endorse only). The runtime checks membership when `untrusted`.
    pub choices: Option<Vec<String>>,
}

/// What one entry function can do with untrusted and secret data.
#[derive(Clone, Debug)]
pub struct FnAudit {
    pub name: String,
    /// Not called by any other function.
    pub root: bool,
    pub sinks: Vec<SinkUse>,
    pub sources: Vec<SourceUse>,
    pub casts: Vec<CastUse>,
    /// Total bits of untrusted influence admitted by `endorse` (sum of bits x times).
    pub endorsed_bits: f64,
    pub budget_bits: Option<u64>,
}

/// One effective label and where it came from: `"policy"`, `"inline"`,
/// `"policy+inline"`, `"policy default"`, `"strict"` or `"default"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Origin {
    pub value: bool,
    pub from: &'static str,
}

/// The effective labels of a parameter of a tool.
#[derive(Clone, Debug)]
pub struct ParamLabels {
    pub name: String,
    /// Must receive trusted data.
    pub trusted: Origin,
    /// Must receive public data.
    pub public: Origin,
}

/// The effective labels of a tool after merging the policy with inline labels.
#[derive(Clone, Debug)]
pub struct ToolLabels {
    pub name: String,
    pub privileged: Origin,
    pub egress: Origin,
    pub returns_untrusted: Origin,
    pub returns_secret: Origin,
    pub params: Vec<ParamLabels>,
}

#[derive(Clone, Debug, Default)]
pub struct FlowReport {
    pub fns: Vec<FnAudit>,
    /// Effective labels of every declared tool, in declaration order.
    pub tools: Vec<ToolLabels>,
}

// ------------------------------------------------------------------ analysis

#[derive(Clone, Copy, Debug, Default)]
struct Req {
    trusted: bool,
    public: bool,
}

#[derive(Clone, Debug)]
struct ToolFlow {
    privileged: bool,
    egress: bool,
    /// Egress only because strict mode treats undeclared tools as egress sinks.
    strict_egress: bool,
    params: Vec<(String, Req)>,
    ret: Label,
}

fn has(t: &TypeExpr, n: &str) -> bool {
    t.labels.iter().any(|l| l.name == n)
}

#[derive(Clone, PartialEq, Debug)]
struct St {
    scopes: Vec<HashMap<String, FVal>>,
    pc: Label,
    /// Raised when the rest of the function only runs because some branch did not return/commit.
    sticky: Label,
    diverged: bool,
}

impl St {
    fn eff_pc(&self) -> Label {
        self.pc.join(self.sticky)
    }
}

/// Pointwise join of two states with the same scope structure; values that
/// differ between the paths are additionally tainted with `extra` (the label
/// of the branch decision).
fn merge(a: &St, b: &St, extra: Label) -> St {
    let mut out = a.clone();
    for (i, sa) in a.scopes.iter().enumerate() {
        let Some(sb) = b.scopes.get(i) else { continue };
        for (k, va) in sa {
            if let Some(vb) = sb.get(k) {
                if va != vb {
                    out.scopes[i].insert(k.clone(), va.join(vb).taint(extra));
                }
            }
        }
    }
    out.sticky = a.sticky.join(b.sticky);
    out
}

struct Frame {
    returns: Vec<FVal>,
    ret_ty: Option<TypeExpr>,
}

struct Exit {
    st: St,
    committed: Option<FVal>,
    value: FVal,
}

struct An<'a> {
    prog: &'a Program,
    ck: &'a Checked,
    tools: HashMap<String, ToolFlow>,
    egress_models: HashMap<String, &'static str>,
    /// Per-field labels declared on schemas: (schema_name, field_name) -> Label.
    schema_fields: HashMap<(String, String), Label>,
    diags: Vec<Diagnostic>,
    reported: HashSet<(&'static str, Span)>,
    frames: Vec<Frame>,
    specs: Vec<Vec<Exit>>,
    /// Active `for` loops: (accumulated break pc, states exiting via `break`).
    loop_breaks: Vec<(Label, Vec<St>)>,
    calls: Vec<Span>,
    mult: u64,
    sinks: BTreeMap<(Vec<Span>, Span), SinkUse>,
    sources: BTreeMap<(Vec<Span>, Span), SourceUse>,
    casts: BTreeMap<(Vec<Span>, Span), CastUse>,
    /// Parameters of functions that are not entry points but start untrusted under
    /// a policy when analysed on their own: name span -> (parameter, function).
    helper_params: HashMap<Span, (String, String)>,
    paths: Paths,
}

/// Run the information-flow analysis on a type-checked program, with inline labels only.
pub fn analyze(prog: &Program, ck: &Checked) -> (FlowReport, Vec<Diagnostic>) {
    analyze_with(prog, ck, &FlowOptions::default())
}

fn origin(policy: bool, inline: bool, value: bool) -> Origin {
    let from = match (policy, inline) {
        (true, true) => "policy+inline",
        (true, false) => "policy",
        (false, true) => "inline",
        (false, false) => "default",
    };
    Origin { value, from }
}

/// Compute each tool's effective labels: the stricter of the policy (if any)
/// and the labels written in the program. Attempts to loosen are diagnostics.
fn tool_labels(
    prog: &Program,
    opts: &FlowOptions,
) -> (HashMap<String, ToolFlow>, Vec<ToolLabels>, Vec<Diagnostic>) {
    let policy = opts.policy.as_ref();
    let strict = opts.strict();
    let mut tools = HashMap::new();
    let mut out = Vec::new();
    let mut diags = Vec::new();
    for it in &prog.items {
        let Item::Tool(t) = it else { continue };
        let n = t.name.name.as_str();
        let listed = policy.and_then(|p| p.tools.get(n));
        // What the policy says about this tool, if it covers it at all.
        let pol: Option<ToolPolicy> = match (policy, listed) {
            (_, Some(tp)) => Some(tp.clone()),
            (Some(p), None) => {
                if p.unlisted_tools() == Unlisted::Deny {
                    diags.push(
                        Diagnostic::error("L0423", t.name.span, format!("tool `{n}` is not listed in the policy, and the policy denies unlisted tools"))
                            .note(format!("the policy owner must add `[tools.{n}]` to {POLICY_FILE} to say what it returns and whether it is a sink")),
                    );
                }
                // Unlisted (denied or not): an egress sink with untrusted, public results.
                Some(ToolPolicy::unlisted_egress())
            }
            (None, None) => None,
        };
        if policy.is_some_and(|p| p.denied.contains(n)) {
            diags.push(
                Diagnostic::error("L0423", t.name.span, format!("tool `{n}` is listed by one policy file but not by another that denies unlisted tools"))
                    .note(format!("a nearer {POLICY_FILE} cannot admit a tool the outer policy denies; the outer policy's owner must add `[tools.{n}]`")),
            );
        }
        let pol_from = |explicit: bool| {
            if listed.is_some() && explicit {
                "policy"
            } else {
                "policy default"
            }
        };
        let attr = |a: &str| t.attrs.iter().any(|x| x.name.name == a);
        let label_span = |te: &TypeExpr, l: &str| {
            te.labels
                .iter()
                .find(|x| x.name == l)
                .map(|x| x.span)
                .unwrap_or(te.span)
        };

        // Sinks: the union of policy and inline.
        let (in_priv, in_egr) = (attr("privileged"), attr("egress"));
        let pol_sink = pol.as_ref().map(|p| p.sink.unwrap_or_default());
        let p_priv = pol_sink.is_some_and(|s| s.privileged());
        let p_egr = pol_sink.is_some_and(|s| s.egress());
        let privileged = p_priv || in_priv;
        let declared_egress = p_egr || in_egr;
        // Strict mode: an undeclared tool with an argument not marked `@secret` is an egress sink.
        let strict_egress = strict
            && pol.is_none()
            && !declared_egress
            && t.params.iter().any(|p| !has(&p.ty, "secret"));
        let egress = declared_egress || strict_egress;
        let sink_from = |p_val: bool, in_val: bool| match (&pol, in_val) {
            (Some(_), true) => {
                if p_val {
                    "policy+inline"
                } else {
                    "inline"
                }
            }
            (Some(p), false) => pol_from(p.sink.is_some()),
            (None, true) => "inline",
            (None, false) => "default",
        };
        let priv_o = Origin {
            value: privileged,
            from: sink_from(p_priv, in_priv),
        };
        let egr_o = Origin {
            value: egress,
            from: if strict_egress {
                "strict"
            } else {
                sink_from(p_egr, in_egr)
            },
        };

        // Results: untrusted unless both sides allow trusted; secret if either side says so.
        let in_ret_u = if has(&t.ret, "untrusted") {
            Some(true)
        } else if has(&t.ret, "trusted") {
            Some(false)
        } else {
            None
        };
        let in_ret_s = if has(&t.ret, "secret") {
            Some(true)
        } else if has(&t.ret, "public") {
            Some(false)
        } else {
            None
        };
        let (ret_u, ret_u_o, ret_s, ret_s_o);
        match &pol {
            Some(p) => {
                let pu = p.returns.unwrap_or(Trust::Untrusted) == Trust::Untrusted;
                let ps = p.secret.unwrap_or(false);
                if pu && in_ret_u == Some(false) {
                    diags.push(
                        Diagnostic::error("L0422", label_span(&t.ret, "trusted"), format!("`@trusted` would loosen the policy: it says `{n}` returns untrusted data"))
                            .note("code may tighten the policy's labels but never loosen them; ask the policy owner to set `returns = \"trusted\"` if this tool's output really cannot be influenced by an attacker"),
                    );
                }
                if ps && in_ret_s == Some(false) {
                    diags.push(
                        Diagnostic::error("L0422", label_span(&t.ret, "public"), format!("`@public` would loosen the policy: it says `{n}` returns secret data"))
                            .note("code may tighten the policy's labels but never loosen them"),
                    );
                }
                ret_u = pu || in_ret_u == Some(true);
                ret_s = ps || in_ret_s == Some(true);
                let merged = |pv: bool, explicit: bool, inl: Option<bool>| {
                    let value = pv || inl == Some(true);
                    let from = match inl {
                        Some(i) if i == value && pv == value => "policy+inline",
                        Some(true) if !pv => "inline",
                        _ => pol_from(explicit),
                    };
                    Origin { value, from }
                };
                ret_u_o = merged(pu, p.returns.is_some(), in_ret_u);
                ret_s_o = merged(ps, p.secret.is_some(), in_ret_s);
            }
            None => {
                ret_u = in_ret_u.unwrap_or(true);
                ret_s = in_ret_s == Some(true);
                ret_u_o = origin(false, in_ret_u.is_some(), ret_u);
                ret_s_o = origin(false, in_ret_s.is_some(), ret_s);
            }
        }

        // Policy parameter lists must name real parameters.
        if let (Some(tp), Some(_)) = (listed, policy) {
            for pn in tp.trusted_params.iter().chain(&tp.public_params) {
                if !t.params.iter().any(|p| &p.name.name == pn) {
                    diags.push(Diagnostic::error("L0425", t.name.span, format!("the policy names parameter `{pn}` of `{n}`, which has no such parameter")).note("a stale policy entry protects nothing; update the policy to the tool's current signature"));
                }
            }
        }

        let mut params = Vec::new();
        let mut plabels = Vec::new();
        for p in &t.params {
            let pn = p.name.name.as_str();
            let p_tr = listed.is_some_and(|tp| tp.trusted_params.iter().any(|x| x == pn));
            let p_pub = listed.is_some_and(|tp| tp.public_params.iter().any(|x| x == pn));
            let (in_tr, in_untr, in_pub, in_sec) = (
                has(&p.ty, "trusted"),
                has(&p.ty, "untrusted"),
                has(&p.ty, "public"),
                has(&p.ty, "secret"),
            );
            if privileged && in_untr {
                let whose = if p_priv && !in_priv {
                    format!("the policy declares `{n}` privileged")
                } else {
                    "declared privileged here".to_string()
                };
                diags.push(
                    Diagnostic::error("L0420", label_span(&p.ty, "untrusted"), format!("parameter `{pn}` of privileged tool `{n}` cannot accept untrusted data"))
                        .label(t.name.span, whose)
                        .note("an `@untrusted` parameter would let a prompt injection steer a privileged action while `lumvar audit` certifies that it cannot; `endorse` a constrained choice instead, or split the tool so the untrusted part is not privileged"),
                );
            } else if p_tr && in_untr {
                diags.push(Diagnostic::error("L0422", label_span(&p.ty, "untrusted"), format!("`@untrusted` would loosen the policy: it requires trusted data for parameter `{pn}` of `{n}`")).note("code may tighten the policy's labels but never loosen them"));
            }
            if declared_egress && in_sec {
                let whose = if p_egr && !in_egr {
                    format!("the policy declares `{n}` egress")
                } else {
                    "declared egress here".to_string()
                };
                diags.push(
                    Diagnostic::error("L0421", label_span(&p.ty, "secret"), format!("parameter `{pn}` of egress tool `{n}` cannot accept secret data"))
                        .label(t.name.span, whose)
                        .note("a `@secret` parameter would let secret data leave through this tool while `lumvar audit` certifies that it cannot; `declassify` trusted data if releasing it is intended"),
                );
            } else if p_pub && in_sec {
                diags.push(Diagnostic::error("L0422", label_span(&p.ty, "secret"), format!("`@secret` would loosen the policy: it requires public data for parameter `{pn}` of `{n}`")).note("code may tighten the policy's labels but never loosen them"));
            }
            // Requirements are never dropped by an opt-out label: the diagnostics above
            // reject the opt-out, and the sink check still reports what flows in.
            let trusted = in_tr || privileged || p_tr;
            let strict_pub = strict_egress && !in_sec;
            let public = in_pub || declared_egress || p_pub || strict_pub;
            let tr_o = if privileged {
                origin(p_priv || p_tr, in_priv || in_tr, true)
            } else {
                origin(p_tr, in_tr || in_untr, trusted)
            };
            let pub_o = if declared_egress {
                Origin {
                    value: true,
                    from: egr_o.from,
                }
            } else if strict_pub && !in_pub && !p_pub {
                Origin {
                    value: true,
                    from: "strict",
                }
            } else {
                origin(p_pub, in_pub || in_sec, public)
            };
            params.push((pn.to_string(), Req { trusted, public }));
            plabels.push(ParamLabels {
                name: pn.to_string(),
                trusted: tr_o,
                public: pub_o,
            });
        }
        let ret = Label {
            untrusted: ret_u,
            secret: ret_s,
            ..Label::BOTTOM
        };
        tools.insert(
            n.to_string(),
            ToolFlow {
                privileged,
                egress,
                strict_egress,
                params,
                ret,
            },
        );
        out.push(ToolLabels {
            name: n.to_string(),
            privileged: priv_o,
            egress: egr_o,
            returns_untrusted: ret_u_o,
            returns_secret: ret_s_o,
            params: plabels,
        });
    }
    (tools, out, diags)
}

/// Run the information-flow analysis with a policy and/or strict mode.
pub fn analyze_with(
    prog: &Program,
    ck: &Checked,
    opts: &FlowOptions,
) -> (FlowReport, Vec<Diagnostic>) {
    let (tools, tool_report, tool_diags) = tool_labels(prog, opts);
    let entry_untrusted = opts
        .policy
        .as_ref()
        .is_some_and(|p| p.entry_params() == Trust::Untrusted);
    let mut egress_models = HashMap::new();
    for (mname, minfo) in &ck.models {
        let pol_eg = opts.policy.as_ref().and_then(|p| p.model_egress(mname, minfo.hosted)).unwrap_or(false);
        let inline_eg = minfo.egress;
        let from = match (pol_eg, inline_eg) {
            (true, true) => Some("policy+inline"),
            (true, false) => Some("policy"),
            (false, true) => Some("inline"),
            (false, false) => None,
        };
        if let Some(origin) = from {
            egress_models.insert(mname.clone(), origin);
        }
    }
    let mut schema_fields = HashMap::new();
    for it in &prog.items {
        if let Item::Schema(s) = it {
            for (fname, fty) in &s.fields {
                let u = has(fty, "untrusted");
                let sec = has(fty, "secret");
                if u || sec {
                    let fl = Label {
                        untrusted: u,
                        secret: sec,
                        u_src: u.then_some(fname.span),
                        s_src: sec.then_some(fname.span),
                        u_path: None,
                        s_path: None,
                    };
                    schema_fields.insert((s.name.name.clone(), fname.name.clone()), fl);
                }
            }
        }
    }
    let mut an = An {
        prog,
        ck,
        tools,
        egress_models,
        schema_fields,
        diags: vec![],
        reported: HashSet::new(),
        frames: vec![],
        specs: vec![],
        loop_breaks: vec![],
        calls: vec![],
        mult: 1,
        sinks: BTreeMap::new(),
        sources: BTreeMap::new(),
        casts: BTreeMap::new(),
        helper_params: HashMap::new(),
        paths: Paths::default(),
    };
    an.diags.extend(tool_diags);
    // Functions that some other function calls are not roots.
    let mut called = HashSet::new();
    for it in &prog.items {
        if let Item::Fn(f) = it {
            let mut cs = Vec::new();
            crate::check::collect_calls_block(&f.body, &mut cs);
            for (n, _) in cs {
                if n != f.name.name {
                    called.insert(n);
                }
            }
        }
    }
    // Entry points: functions nobody calls, `main`, and the requested `--entry`,
    // since each can receive input from outside the program.
    let is_entry = |n: &str| !called.contains(n) || n == "main" || opts.entry.as_deref() == Some(n);
    if entry_untrusted {
        for name in &ck.fn_order {
            if let Some(f) = an.fn_decl(name).filter(|_| !is_entry(name)) {
                for p in f.params.iter().filter(|p| !has(&p.ty, "trusted") && !has(&p.ty, "untrusted")) {
                    an.helper_params.insert(p.name.span, (p.name.name.clone(), name.clone()));
                }
            }
        }
    }
    let mut report = FlowReport { tools: tool_report, ..Default::default() };
    for name in &ck.fn_order {
        let Some(f) = an.fn_decl(name) else { continue };
        an.sinks.clear();
        an.sources.clear();
        an.casts.clear();
        an.mult = 1;
        let root = is_entry(name);
        if entry_untrusted && root {
            for p in &f.params {
                if has(&p.ty, "trusted") {
                    let sp = p.ty.labels.iter().find(|l| l.name == "trusted").map(|l| l.span).unwrap_or(p.ty.span);
                    an.diags.push(
                        Diagnostic::error("L0424", sp, format!("entry parameter `{}` of `{name}` cannot be marked `@trusted`: the policy treats entry input as untrusted", p.name.name))
                            .note("entry arguments come from outside the program (the host, `lumvar run --arg`, a file); `endorse` a constrained choice, or ask the policy owner to set `entry_params = \"trusted\"`"),
                    );
                }
            }
        }
        let args: Vec<FVal> = f.params.iter().map(|p| initial(&p.ty, p.name.span, entry_untrusted)).collect();
        an.run_fn(f, args, None, Label::BOTTOM);
        let casts: Vec<CastUse> = an.casts.values().cloned().collect();
        let endorsed_bits: f64 = casts.iter().map(|c| c.bits * c.times as f64).sum();
        let budget_bits = ck.fns.get(name).and_then(|i| i.budget.endorse_bits);
        if let Some(b) = budget_bits {
            if endorsed_bits > b as f64 + 1e-9 {
                let mut d = Diagnostic::error("L0406", f.name.span, format!("`{name}` admits up to {} bits of untrusted influence through `endorse`, budget is {b}", fmt_bits(endorsed_bits)));
                for c in casts.iter().filter(|c| c.bits > 0.0) {
                    d = d.label(c.span, format!("{} bit(s) x {}", fmt_bits(c.bits), c.times));
                }
                an.push(d);
            }
        }
        report.fns.push(FnAudit {
            name: name.clone(),
            root,
            sinks: an.sinks.values().cloned().collect(),
            sources: an.sources.values().cloned().collect(),
            casts,
            endorsed_bits,
            budget_bits,
        });
    }
    report.fns.sort_by_key(|f| f.name.clone());
    (report, an.diags)
}

pub fn fmt_bits(b: f64) -> String {
    if (b - b.round()).abs() < 1e-9 {
        format!("{}", b.round() as i64)
    } else {
        format!("{b:.2}")
    }
}

/// The value a parameter starts with when its function is analysed as an entry point:
/// trusted and public unless the type says otherwise. With `entry_untrusted`
/// (a policy's `entry_params = "untrusted"`), only a `@trusted` parameter starts
/// trusted; on a function that other functions call, that annotation is a
/// requirement checked at every call site.
fn initial(t: &TypeExpr, name: Span, entry_untrusted: bool) -> FVal {
    let untrusted = has(t, "untrusted") || (entry_untrusted && !has(t, "trusted"));
    let u_src = if has(t, "untrusted") { Some(t.span) } else if untrusted { Some(name) } else { None };
    let l = Label { untrusted, secret: has(t, "secret"), u_src, s_src: if has(t, "secret") { Some(t.span) } else { None }, ..Label::BOTTOM };
    match &t.kind {
        TypeExprKind::Ctx(_) => FVal::Ctx(vec![Seg { name: None, kv: l }]),
        TypeExprKind::Tuple(ts) if !ts.is_empty() => FVal::Tuple(ts.iter().map(|x| initial(x, name, false).taint(l)).collect()),
        _ => FVal::data(l),
    }
}

impl<'a> An<'a> {
    fn fn_decl(&self, name: &str) -> Option<&'a FnDecl> {
        self.prog.items.iter().find_map(|i| match i {
            Item::Fn(f) if f.name.name == name => Some(f),
            _ => None,
        })
    }

    fn push(&mut self, mut d: Diagnostic) {
        if !self.reported.insert((d.code, d.span)) {
            return;
        }
        if matches!(d.code, "L0400" | "L0401") {
            // The source is a label, or the first step of the exploit path.
            if let Some((p, f)) = d.labels.iter().chain(d.path.iter()).find_map(|(s, _)| self.helper_params.get(s)).cloned() {
                d = d.note(format!("`{p}` is a parameter of `{f}`, which is not an entry point, so the policy starts it untrusted when `{f}` is checked on its own; mark it `{p}: ... @trusted` to require trusted data at every call site instead"));
            }
        }
        if let Some(c) = self.calls.last() {
            d = d.label(*c, "in this call");
        }
        self.diags.push(d);
    }

    fn key(&self, s: Span) -> (Vec<Span>, Span) {
        (self.calls.clone(), s)
    }

    // ---------------------------------------------------------------- provenance

    fn ext(&mut self, p: Option<PathId>, src: Option<Span>, root: &str, span: Span, what: &str) -> Option<PathId> {
        let p = match p {
            Some(p) => p,
            None => self.paths.intern(src?, root.to_string(), None),
        };
        Some(self.paths.extend(p, span, what))
    }

    /// Record a step on the untrusted (`u`) and/or secret (`s`) path of `l`, for the dimensions `l` has.
    fn step_dims(&mut self, mut l: Label, u: bool, s: bool, span: Span, what: &str) -> Label {
        if u && l.untrusted {
            l.u_path = self.ext(l.u_path, l.u_src, "untrusted data enters here", span, what);
        }
        if s && l.secret {
            l.s_path = self.ext(l.s_path, l.s_src, "secret data enters here", span, what);
        }
        l
    }

    fn step(&mut self, l: Label, span: Span, what: &str) -> Label {
        self.step_dims(l, true, true, span, what)
    }

    /// Record a step on every label in `v`. The message is only built when `v` is tainted.
    fn step_val(&mut self, mut v: FVal, span: Span, what: impl FnOnce() -> String) -> FVal {
        let l = v.label();
        if !l.untrusted && !l.secret {
            return v;
        }
        let what = what();
        v.map_labels(&mut |l| self.step(l, span, &what));
        v
    }

    /// The steps from the source of one taint dimension of `l` to `sink`.
    fn path_to(&self, l: Label, secret: bool, sink: Span, last: String) -> Vec<PathStep> {
        let p = if secret { l.s_path } else { l.u_path };
        let mut chain = self.paths.chain(p);
        if chain.is_empty() {
            return chain;
        }
        if chain.last().map(|s| s.span) != Some(sink) {
            chain.push(PathStep { span: sink, what: last });
        }
        chain
    }

    /// Attach the exploit path to `d`, or fall back to a plain "enters here" label when there is none.
    fn with_path(&self, mut d: Diagnostic, l: Label, secret: bool, sink: Span, last: String) -> Diagnostic {
        let steps = self.path_to(l, secret, sink, last);
        if steps.is_empty() {
            let (src, what) = if secret { (l.s_src, "secret data enters here") } else { (l.u_src, "untrusted data enters here") };
            if let Some(s) = src {
                d = d.label(s, what);
            }
            return d;
        }
        for st in steps {
            d = d.step(st.span, st.what);
        }
        d
    }

    /// Check a value against the labels written on a type (`@trusted`, `@public`), recursively through tuples.
    fn check_req(&mut self, v: &FVal, t: &TypeExpr, span: Span, what: &str) {
        let l = v.label();
        if has(t, "trusted") && l.untrusted {
            let d = Diagnostic::error("L0400", span, format!("{what} is marked `@trusted` but may be controlled by untrusted data"));
            let d = self.with_path(d, l, false, span, format!("it reaches {what}, which must be trusted"));
            self.push(d.help(help_untrusted_value()));
        }
        if has(t, "public") && l.secret {
            let d = Diagnostic::error("L0402", span, format!("{what} is marked `@public` but may contain secret data"));
            let d = self.with_path(d, l, true, span, format!("it reaches {what}, which must be public"));
            self.push(d.help(help_secret_value(l.untrusted)));
        }
        if let (TypeExprKind::Tuple(ts), FVal::Tuple(vs)) = (&t.kind, v) {
            for (te, x) in ts.iter().zip(vs) {
                self.check_req(x, te, span, what);
            }
        }
    }

    /// Apply the labels a type declares as assumptions (`@untrusted`, `@secret`).
    fn assume(&self, v: FVal, t: &TypeExpr) -> FVal {
        let l = Label { untrusted: has(t, "untrusted"), secret: has(t, "secret"), u_src: Some(t.span), s_src: Some(t.span), ..Label::BOTTOM };
        let l = Label { u_src: if l.untrusted { l.u_src } else { None }, s_src: if l.secret { l.s_src } else { None }, ..l };
        let v = v.taint(l);
        match (&t.kind, v) {
            (TypeExprKind::Tuple(ts), FVal::Tuple(vs)) if ts.len() == vs.len() => FVal::Tuple(vs.into_iter().zip(ts).map(|(x, te)| self.assume(x, te)).collect()),
            (_, v) => v,
        }
    }

    fn run_fn(&mut self, f: &FnDecl, args: Vec<FVal>, call: Option<Span>, pc: Label) -> FVal {
        let mut scope = HashMap::new();
        for (p, v) in f.params.iter().zip(args) {
            let mut v = self.assume(v, &p.ty);
            let pname = &p.name.name;
            if call.is_none() {
                // An entry parameter declared `@untrusted` / `@secret` is a source.
                let ur = format!("untrusted input enters here (parameter `{pname}`)");
                let sr = format!("secret input enters here (parameter `{pname}`)");
                v.map_labels(&mut |mut l| {
                    if l.untrusted && l.u_path.is_none() {
                        l.u_path = l.u_src.map(|s| self.paths.intern(s, ur.clone(), None));
                    }
                    if l.secret && l.s_path.is_none() {
                        l.s_path = l.s_src.map(|s| self.paths.intern(s, sr.clone(), None));
                    }
                    l
                });
            } else {
                v = self.step_val(v, p.name.span, || format!("it is passed in as parameter `{pname}` of `{}`", f.name.name));
            }
            scope.insert(pname.clone(), v);
        }
        if let Some(c) = call {
            self.calls.push(c);
        }
        self.frames.push(Frame { returns: vec![], ret_ty: f.ret.clone() });
        let mut st = St { scopes: vec![scope], pc, sticky: Label::BOTTOM, diverged: false };
        self.block_stmts(&mut st, &f.body);
        let fr = self.frames.pop().unwrap();
        if call.is_some() {
            self.calls.pop();
        }
        let mut it = fr.returns.into_iter();
        match it.next() {
            None => FVal::data(Label::BOTTOM),
            Some(first) => it.fold(first, |a, b| a.join(&b)),
        }
    }

    fn block(&mut self, st: &mut St, b: &Block) {
        st.scopes.push(HashMap::new());
        self.block_stmts(st, b);
        st.scopes.pop();
    }

    fn block_stmts(&mut self, st: &mut St, b: &Block) {
        for s in &b.stmts {
            if st.diverged {
                break;
            }
            self.stmt(st, s);
        }
    }

    fn bind(&mut self, st: &mut St, pat: &Pattern, v: FVal) {
        match pat {
            Pattern::Ident(id) => {
                let v = self.step_val(v, id.span, || format!("it flows into `{}`", id.name));
                st.scopes.last_mut().unwrap().insert(id.name.clone(), v);
            }
            Pattern::Wildcard(_) => {}
            Pattern::Tuple(ps, _) => match v {
                FVal::Tuple(vs) if vs.len() == ps.len() => {
                    for (p, x) in ps.iter().zip(vs) {
                        self.bind(st, p, x);
                    }
                }
                other => {
                    let l = other.label();
                    for p in ps {
                        self.bind(st, p, FVal::data(l));
                    }
                }
            },
        }
    }

    fn assign(&mut self, st: &mut St, pat: &Pattern, v: FVal) {
        match pat {
            Pattern::Ident(id) => {
                let v = self.step_val(v, id.span, || format!("it flows into `{}`", id.name));
                for s in st.scopes.iter_mut().rev() {
                    if let Some(slot) = s.get_mut(&id.name) {
                        *slot = v;
                        return;
                    }
                }
            }
            Pattern::Wildcard(_) => {}
            Pattern::Tuple(ps, _) => match v {
                FVal::Tuple(vs) if vs.len() == ps.len() => {
                    for (p, x) in ps.iter().zip(vs) {
                        self.assign(st, p, x);
                    }
                }
                other => {
                    let l = other.label();
                    for p in ps {
                        self.assign(st, p, FVal::data(l));
                    }
                }
            },
        }
    }

    fn stmt(&mut self, st: &mut St, s: &Stmt) {
        match &s.kind {
            StmtKind::Let { pat, ty, value } => {
                let mut v = self.eval(st, value).taint_data(st.eff_pc());
                if let Some(t) = ty {
                    self.check_req(&v, t, value.span, "this binding");
                    v = self.assume(v, t);
                }
                self.bind(st, pat, v);
            }
            StmtKind::Assign { pat, value } => {
                let v = self.eval(st, value).taint_data(st.eff_pc());
                self.assign(st, pat, v);
            }
            StmtKind::Expr(e) => {
                self.eval(st, e);
            }
            StmtKind::Drop(es) => {
                for e in es {
                    self.eval(st, e);
                }
            }
            StmtKind::Return(e) => {
                let v = match e {
                    Some(e) => self.eval(st, e),
                    None => FVal::data(Label::BOTTOM),
                };
                let v = v.taint(st.eff_pc());
                if let Some(rt) = self.frames.last().and_then(|f| f.ret_ty.clone()) {
                    self.check_req(&v, &rt, e.as_ref().map(|e| e.span).unwrap_or(s.span), "the return value");
                }
                if let Some(fr) = self.frames.last_mut() {
                    fr.returns.push(v);
                }
                st.diverged = true;
            }
            StmtKind::Break => {
                if let Some((brk_pc, exits)) = self.loop_breaks.last_mut() {
                    let pc = st.eff_pc();
                    *brk_pc = brk_pc.join(pc);
                    let mut snap = st.clone();
                    snap.sticky = snap.sticky.join(pc);
                    exits.push(snap);
                }
                st.diverged = true;
            }
            StmtKind::If { cond, then, els } => {
                let cl = self.eval(st, cond).label();
                let cl = self.step(cl, cond.span, "it decides which branch of this `if` runs");
                let outer_pc = st.pc;
                let branch_pc = st.eff_pc().join(cl);
                let mut a = st.clone();
                a.pc = outer_pc.join(cl);
                self.block(&mut a, then);
                let mut b = st.clone();
                b.pc = outer_pc.join(cl);
                if let Some(e) = els {
                    self.block(&mut b, e);
                }
                *st = match (a.diverged, b.diverged) {
                    (true, true) => a,
                    (true, false) | (false, true) => {
                        let mut live = if a.diverged { b } else { a };
                        // The rest of the function only runs because the other branch was not taken.
                        live.sticky = live.sticky.join(branch_pc);
                        live
                    }
                    (false, false) => merge(&a, &b, branch_pc),
                };
                st.pc = outer_pc;
            }
            StmtKind::For { var, iter, body } => {
                let (il, trips) = match iter {
                    ForIter::Range(a, b) => {
                        let la = self.eval(st, a).label();
                        let lb = self.eval(st, b).label();
                        let trips = match (const_eval(&self.ck.consts, a), const_eval(&self.ck.consts, b)) {
                            (Some(ConstVal::Int(x)), Some(ConstVal::Int(y))) => (y - x).max(0) as u64,
                            _ => 1,
                        };
                        (la.join(lb), trips)
                    }
                    ForIter::Each(e) => {
                        let l = self.eval(st, e).label();
                        let trips = match self.ck.ty(e) {
                            Ty::List(_, n) => *n,
                            _ => 1,
                        };
                        (l, trips)
                    }
                };
                let il = self.step(il, for_iter_span(iter), "it decides how often this loop runs");
                let outer_pc = st.pc;
                let outer_scopes = st.scopes.len();
                let saved_mult = self.mult;
                self.mult = self.mult.saturating_mul(trips.max(1));
                self.loop_breaks.push((Label::BOTTOM, Vec::new()));
                let mut cur = st.clone();
                let mut brk_pc = Label::BOTTOM;
                for _ in 0..64 {
                    let mut b = cur.clone();
                    b.pc = outer_pc.join(il).join(brk_pc);
                    b.scopes.push(HashMap::new());
                    let lv = FVal::data(il.join(b.eff_pc()));
                    self.bind(&mut b, &Pattern::Ident(var.clone()), lv);
                    self.block_stmts(&mut b, body);
                    b.scopes.pop();
                    if b.diverged {
                        // The loop may exit via return/break; whatever follows depends on that decision.
                        b = cur.clone();
                        b.sticky = b.sticky.join(il.join(outer_pc));
                    }
                    b.pc = outer_pc;
                    let mut next = merge(&cur, &b, il);
                    let (new_brk_pc, exits) = {
                        let top = self.loop_breaks.last_mut().unwrap();
                        (top.0, std::mem::take(&mut top.1))
                    };
                    for mut ex in exits {
                        ex.scopes.truncate(outer_scopes);
                        ex.pc = outer_pc;
                        ex.diverged = false;
                        next = merge(&next, &ex, il.join(new_brk_pc));
                    }
                    let same_brk = new_brk_pc == brk_pc;
                    brk_pc = new_brk_pc;
                    if next == cur && same_brk {
                        break;
                    }
                    cur = next;
                }
                self.loop_breaks.pop();
                self.mult = saved_mult;
                cur.pc = outer_pc;
                *st = cur;
            }
            StmtKind::Commit(e) => {
                let v = self.eval(st, e);
                let pc = st.eff_pc();
                let (c, x) = match v {
                    FVal::Tuple(mut vs) if vs.len() == 2 => {
                        let x = vs.pop().unwrap();
                        (vs.pop().unwrap(), x)
                    }
                    other => (FVal::Ctx(other.segs()), FVal::data(other.label())),
                };
                if let Some(ex) = self.specs.last_mut() {
                    ex.push(Exit { st: st.clone(), committed: Some(c.taint(pc)), value: x.taint(pc) });
                }
                st.diverged = true;
            }
            StmtKind::Rollback(e) => {
                let v = self.eval(st, e).taint(st.eff_pc());
                if let Some(ex) = self.specs.last_mut() {
                    ex.push(Exit { st: st.clone(), committed: None, value: v });
                }
                st.diverged = true;
            }
        }
    }

    fn lookup(&self, st: &St, name: &str) -> Option<FVal> {
        st.scopes.iter().rev().find_map(|s| s.get(name).cloned())
    }

    fn eval(&mut self, st: &mut St, e: &Expr) -> FVal {
        match &e.kind {
            ExprKind::Int(_) | ExprKind::Float(_) | ExprKind::Bool(_) => FVal::data(Label::BOTTOM),
            ExprKind::Str(s) => FVal::Data { label: Label::BOTTOM, choices: Some(BTreeSet::from([s.clone()])) },
            ExprKind::Var(id) => self.lookup(st, &id.name).unwrap_or(FVal::data(Label::BOTTOM)),
            ExprKind::Binary(_, a, b) => {
                let l = self.eval(st, a).label().join(self.eval(st, b).label());
                FVal::data(l)
            }
            ExprKind::Unary(_, x) => FVal::data(self.eval(st, x).label()),
            ExprKind::Field(x, field) => {
                let base = self.eval(st, x).label();
                let joined = match self.ck.ty(x) {
                    Ty::Record(sname) => match self.schema_fields.get(&(sname.clone(), field.name.clone())).copied() {
                        Some(fl) => {
                            let next = base.join(fl);
                            let msg = format!("field `{sname}.{}` is {}", field.name, fl.describe());
                            self.step_dims(next, !base.untrusted, !base.secret, field.span, &msg)
                        }
                        None => base,
                    },
                    _ => base,
                };
                FVal::data(joined)
            }
            ExprKind::Index(a, b) => {
                let l = self.eval(st, a).label().join(self.eval(st, b).label());
                FVal::data(l)
            }
            ExprKind::Tuple(es) => {
                if es.is_empty() {
                    FVal::data(Label::BOTTOM)
                } else {
                    FVal::Tuple(es.iter().map(|x| self.eval(st, x)).collect())
                }
            }
            ExprKind::List(_) => FVal::data(Label::BOTTOM),
            ExprKind::Call(name, args) => self.call(st, name, args, e.span),
            ExprKind::Open(_) => FVal::Ctx(vec![Seg { name: None, kv: st.eff_pc() }]),
            ExprKind::Append { ctx, label, text } => {
                let mut segs = self.eval(st, ctx).segs();
                let t = self.eval(st, text).label();
                let prev = last_kv(&segs);
                let kv = prev.join(t).join(st.eff_pc());
                let kv = self.step_dims(kv, !prev.untrusted, !prev.secret, text.span, "it is appended to the context (`++`)");
                segs.push(Seg { name: label.as_ref().map(|l| l.name.clone()), kv });
                FVal::Ctx(segs)
            }
            ExprKind::Fork(c) => {
                let c = FVal::Ctx(self.eval(st, c).segs());
                FVal::Tuple(vec![c.clone(), c])
            }
            ExprKind::Gen { ctx, max, constraint, stop } => {
                let mut segs = self.eval(st, ctx).segs();
                self.eval(st, max);
                let sl = match stop {
                    Some(s) => self.eval(st, s).label(),
                    None => Label::BOTTOM,
                };
                // The model is an arbitrary function of its whole context.
                let ctx_label = last_kv(&segs);
                let pc = st.eff_pc();
                let kv = ctx_label.join(pc).join(sl);
                let kw = e.kw.unwrap_or(e.span);
                let model_name = match self.ck.ty(ctx) {
                    Ty::Ctx { model, .. } => Some(model.clone()),
                    _ => None,
                };
                if let Some(mname) = model_name.filter(|m| self.egress_models.contains_key(m)) {
                    let mut ok = true;
                    let mut viol_path: Option<Vec<PathStep>> = None;
                    if ctx_label.secret {
                        ok = false;
                        let last = format!("it is sent to egress model `{mname}` (`gen`)");
                        viol_path.get_or_insert_with(|| self.path_to(ctx_label, true, kw, last.clone()));
                        let d = Diagnostic::error("L0402", kw, format!("secret data reaches egress model `{mname}` (`gen`)"));
                        let d = self.with_path(d, ctx_label, true, kw, last);
                        self.push(
                            d.note("sending secret data to an external model provider leaks it outside the trust boundary")
                                .help("route secret data to a non-egress (local/VPC) model, keep the secret out of this context, or `declassify(...)` trusted data first"),
                        );
                    }
                    if pc.secret {
                        ok = false;
                        let last = format!("so whether egress model `{mname}` runs reveals it");
                        viol_path.get_or_insert_with(|| self.path_to(pc, true, kw, last.clone()));
                        let d = Diagnostic::error("L0403", kw, format!("whether egress model `{mname}` runs depends on secret data"));
                        let d = self.with_path(d, pc, true, kw, last);
                        self.push(d.help("decide on public data before calling the egress model, or route the branch to a local/VPC model"));
                    }
                    let key = self.key(e.span);
                    let entry = self.sinks.entry(key).or_insert(SinkUse {
                        tool: format!("model:{mname}"),
                        span: kw,
                        privileged: false,
                        egress: true,
                        pc: Label::BOTTOM,
                        args: vec![("context".into(), Label::BOTTOM)],
                        ok: true,
                        path: vec![],
                    });
                    entry.pc = entry.pc.join(pc);
                    entry.args[0].1 = entry.args[0].1.join(ctx_label);
                    entry.ok &= ok;
                    if entry.path.is_empty() {
                        entry.path = viol_path.unwrap_or_default();
                    }
                }
                let kv = self.step(kv, kw, "the model reads it, so its reply depends on it (`gen`)");
                segs.push(Seg { name: None, kv });
                let choices = match constraint {
                    Some(Constraint::Choice(opts)) => Some(opts.iter().cloned().collect()),
                    _ => None,
                };
                FVal::Tuple(vec![FVal::Ctx(segs), FVal::Data { label: kv, choices }])
            }
            ExprKind::Splice { ctx, span_name, new_label, text } => {
                let mut segs = self.eval(st, ctx).segs();
                let t = self.eval(st, text).label().join(st.eff_pc());
                let t = self.step(t, text.span, "it is spliced into the context");
                match segs.iter().position(|s| s.name.as_deref() == Some(span_name.name.as_str())) {
                    Some(i) => {
                        let before = last_kv(&segs[..i]);
                        let kv = before.join(t);
                        segs[i] = Seg { name: new_label.as_ref().map(|l| l.name.clone()), kv };
                        // Later KV was computed while attending to the old span: it keeps that
                        // taint (already folded in, cumulatively) and gains the new text's.
                        for s in &mut segs[i + 1..] {
                            let old = s.kv;
                            s.kv = self.step_dims(old, true, true, span_name.span, "it survives the splice: later KV was computed while attending to it").join(kv);
                        }
                    }
                    None => {
                        let total = last_kv(&segs).join(t);
                        for s in &mut segs {
                            s.kv = total;
                        }
                        if let Some(l) = new_label {
                            segs.push(Seg { name: Some(l.name.clone()), kv: total });
                        }
                    }
                }
                FVal::Ctx(segs)
            }
            ExprKind::Speculate { ctx, body } => {
                let c = FVal::Ctx(self.eval(st, ctx).segs());
                let ExprKind::Var(name) = &ctx.kind else { return c };
                let depth = st.scopes.len();
                let entry = st.clone();
                self.specs.push(Vec::new());
                let mut inner = st.clone();
                inner.scopes.push(HashMap::from([(name.name.clone(), c.clone())]));
                inner.sticky = entry.sticky;
                self.block_stmts(&mut inner, body);
                let exits = self.specs.pop().unwrap();
                if exits.is_empty() {
                    return FVal::Tuple(vec![c, FVal::data(Label::BOTTOM)]);
                }
                let decision = exits.iter().fold(Label::BOTTOM, |a, ex| a.join(ex.st.eff_pc()));
                let mut ctx_out: Option<FVal> = None;
                let mut val_out: Option<FVal> = None;
                let mut st_out: Option<St> = None;
                for ex in exits {
                    // Rollback restores the exact prior KV state whatever path led there. A
                    // committed context already carries the decision's label, so mixing
                    // commit and rollback paths still taints the result through the join.
                    let cv = ex.committed.unwrap_or_else(|| c.clone());
                    ctx_out = Some(match ctx_out {
                        None => cv,
                        Some(p) => p.join(&cv),
                    });
                    val_out = Some(match val_out {
                        None => ex.value,
                        Some(p) => p.join(&ex.value),
                    });
                    let mut s = ex.st;
                    s.scopes.truncate(depth);
                    st_out = Some(match st_out {
                        None => s,
                        Some(p) => merge(&p, &s, decision),
                    });
                }
                let mut s = st_out.unwrap();
                s.pc = entry.pc;
                s.sticky = entry.sticky;
                s.diverged = false;
                *st = s;
                FVal::Tuple(vec![ctx_out.unwrap(), val_out.unwrap()])
            }
        }
    }

    fn call(&mut self, st: &mut St, name: &Ident, args: &[Expr], span: Span) -> FVal {
        let n = name.name.as_str();
        if let Some(f) = self.fn_decl(n).filter(|_| self.ck.fns.contains_key(n)) {
            let mut vals = Vec::new();
            for (a, p) in args.iter().zip(&f.params) {
                let v = self.eval(st, a);
                self.check_req(&v, &p.ty, a.span, &format!("argument `{}` of `{n}`", p.name.name));
                vals.push(v);
            }
            let r = self.run_fn(f, vals, Some(span), st.eff_pc());
            return self.step_val(r, span, || format!("it comes back from `{n}`"));
        }
        if let Some(tf) = self.tools.get(n).cloned() {
            let pc = st.eff_pc();
            let mut joined = Label::BOTTOM;
            let mut arg_labels = Vec::new();
            let mut ok = true;
            let mut viol_path: Option<Vec<PathStep>> = None;
            for (ai, (a, (pname, req))) in args.iter().zip(&tf.params).enumerate() {
                let l = self.eval(st, a).label();
                joined = joined.join(l);
                arg_labels.push((pname.clone(), l));
                if req.trusted && l.untrusted {
                    ok = false;
                    let why = if tf.privileged { format!("`{n}` is privileged") } else { format!("parameter `{pname}` is `@trusted`") };
                    let last = format!("it becomes argument `{pname}` of `{n}`");
                    viol_path.get_or_insert_with(|| self.path_to(l, false, a.span, last.clone()));
                    let d = Diagnostic::error("L0400", a.span, format!("argument `{pname}` of `{n}` may be controlled by untrusted data ({why})"));
                    let d = self.with_path(d, l, false, a.span, last);
                    self.push(d.note("a prompt injection in that data could choose this value").help(help_untrusted_arg(n, &tf.params, ai)));
                }
                if req.public && l.secret {
                    ok = false;
                    let why = if tf.strict_egress { format!("strict mode treats undeclared tool `{n}` as egress") } else if tf.egress { format!("`{n}` is egress") } else { format!("parameter `{pname}` is `@public`") };
                    let last = if tf.egress { format!("it becomes argument `{pname}` of `{n}`, which sends it out") } else { format!("it becomes argument `{pname}` of `{n}`") };
                    viol_path.get_or_insert_with(|| self.path_to(l, true, a.span, last.clone()));
                    let d = Diagnostic::error("L0402", a.span, format!("argument `{pname}` of `{n}` may contain secret data ({why})"));
                    let d = self.with_path(d, l, true, a.span, last);
                    self.push(d.note("this would let an attacker exfiltrate it").help(help_secret_arg(n, &tf.params, ai, l.untrusted)));
                }
            }
            if tf.privileged && pc.untrusted {
                ok = false;
                let last = format!("so it decides whether privileged `{n}` runs");
                viol_path.get_or_insert_with(|| self.path_to(pc, false, span, last.clone()));
                let d = Diagnostic::error("L0401", span, format!("whether privileged tool `{n}` runs depends on untrusted data"));
                let d = self.with_path(d, pc, false, span, last);
                self.push(d.note("even with trusted arguments, an attacker could decide whether the action happens").help(help_untrusted_pc(n)));
            }
            if tf.egress && pc.secret {
                ok = false;
                let last = format!("so whether egress `{n}` runs reveals it");
                viol_path.get_or_insert_with(|| self.path_to(pc, true, span, last.clone()));
                let d = Diagnostic::error("L0403", span, format!("whether egress tool `{n}` runs depends on secret data"));
                let d = self.with_path(d, pc, true, span, last);
                self.push(d.help(help_secret_pc(n, pc.untrusted)));
            }
            let key = self.key(span);
            if tf.privileged || tf.egress {
                let entry = self.sinks.entry(key.clone()).or_insert(SinkUse { tool: n.to_string(), span, privileged: tf.privileged, egress: tf.egress, pc: Label::BOTTOM, args: arg_labels.iter().map(|(p, _)| (p.clone(), Label::BOTTOM)).collect(), ok: true, path: vec![] });
                entry.pc = entry.pc.join(pc);
                for (slot, (_, l)) in entry.args.iter_mut().zip(&arg_labels) {
                    slot.1 = slot.1.join(*l);
                }
                entry.ok &= ok;
                if entry.path.is_empty() {
                    entry.path = viol_path.unwrap_or_default();
                }
            }
            let mut src = Label { u_src: if tf.ret.untrusted { Some(span) } else { None }, s_src: if tf.ret.secret { Some(span) } else { None }, ..tf.ret };
            if src.untrusted {
                src.u_path = Some(self.paths.intern(span, format!("untrusted text enters here (`{n}`)"), None));
            }
            if src.secret {
                src.s_path = Some(self.paths.intern(span, format!("secret data enters here (`{n}`)"), None));
            }
            if (tf.ret.untrusted || tf.ret.secret) && !(tf.privileged || (tf.egress && !tf.strict_egress)) {
                self.sources.entry(key).or_insert(SourceUse { tool: n.to_string(), span, label: src });
            }
            return FVal::data(src.join(joined));
        }
        match n {
            "endorse_in" if args.len() == 3 => {
                let vx = self.eval(st, &args[0]);
                let vlist = self.eval(st, &args[1]);
                let vfall = self.eval(st, &args[2]);
                let pc = st.eff_pc();
                if pc.untrusted {
                    let d = Diagnostic::error("L0405", span, "`endorse_in` runs on a path that depends on untrusted data");
                    let d = self.with_path(d, pc, false, span, "so it decides whether this `endorse_in` runs".to_string());
                    self.push(d.note("robust declassification: an attacker must not decide what gets upgraded").help("move `endorse_in` out of the branch so a trusted path executes it"));
                }
                let ll = vlist.label();
                if ll.untrusted {
                    let d = Diagnostic::error("L0400", args[1].span, "allowlist argument of `endorse_in` must be trusted");
                    let d = self.with_path(d, ll, false, args[1].span, "it defines the allowed values for `endorse_in`".to_string());
                    self.push(d.note("an attacker who controls the allowlist could admit arbitrary values"));
                }
                let fl = vfall.label();
                if fl.untrusted {
                    let d = Diagnostic::error("L0400", args[2].span, "fallback argument of `endorse_in` must be trusted");
                    let d = self.with_path(d, fl, false, args[2].span, "it is used as the fallback value for `endorse_in`".to_string());
                    self.push(d.note("the fallback is returned on mismatch and must come from trusted input"));
                }
                let bound_n = match self.ck.ty(&args[1]) {
                    Ty::List(_, n) => *n as usize,
                    _ => 0,
                };
                let opts = bound_n + 1;
                let l = vx.label();
                let bits = if l.untrusted { (opts.max(1) as f64).log2() } else { 0.0 };
                let key = self.key(span);
                let mult = self.mult;
                let calls = key.0.clone();
                let c = self.casts.entry(key).or_insert(CastUse { kind: "endorse_in", span, options: Some(opts), bits: 0.0, times: mult, calls, untrusted: false, choices: None });
                c.bits = c.bits.max(bits);
                c.times = c.times.max(mult);
                c.untrusted |= l.untrusted;
                let out_l = l.join(ll).join(fl);
                FVal::Data { label: Label { untrusted: false, u_src: None, u_path: None, ..out_l }, choices: None }
            }
            "approve" if args.len() == 2 => {
                let vx = self.eval(st, &args[0]);
                let vp = self.eval(st, &args[1]);
                let pc = st.eff_pc();
                if pc.untrusted {
                    let d = Diagnostic::error("L0405", span, "`approve` runs on a path that depends on untrusted data");
                    let d = self.with_path(d, pc, false, span, "so it decides whether this `approve` runs".to_string());
                    self.push(d.note("an attacker must not decide whether a human approval prompt is skipped or triggered"));
                }
                let pl = vp.label();
                if pl.untrusted {
                    let d = Diagnostic::error("L0400", args[1].span, "prompt argument of `approve` must be trusted (an attacker must not forge what the human sees)");
                    let d = self.with_path(d, pl, false, args[1].span, "it becomes the human approval prompt".to_string());
                    self.push(d.note("use a static literal or trusted template for the approval prompt"));
                }
                let l = vx.label();
                let key = self.key(span);
                let mult = self.mult;
                let calls = key.0.clone();
                let c = self.casts.entry(key).or_insert(CastUse { kind: "approve", span, options: None, bits: 0.0, times: mult, calls, untrusted: false, choices: None });
                c.times = c.times.max(mult);
                c.untrusted |= l.untrusted;
                let out_l = l.join(pl);
                FVal::Data { label: Label { untrusted: false, u_src: None, u_path: None, ..out_l }, choices: None }
            }
            "endorse" | "declassify" if args.len() == 1 => {
                let v = self.eval(st, &args[0]);
                let l = v.label();
                let pc = st.eff_pc();
                if pc.untrusted {
                    let d = Diagnostic::error("L0405", span, format!("`{n}` runs on a path that depends on untrusted data"));
                    let d = self.with_path(d, pc, false, span, format!("so it decides whether this `{n}` runs"));
                    self.push(d.note("robust declassification: an attacker must not decide what gets upgraded").help(format!("move the `{n}` out of the branch: `{n}` the value first, on a path that trusted data decides, then branch on the result")));
                }
                let choices = match &v {
                    FVal::Data { choices, .. } => choices.clone(),
                    _ => None,
                };
                if n == "endorse" {
                    let options = match (&choices, self.ck.ty(&args[0])) {
                        (Some(c), _) => Some(c.len()),
                        (None, Ty::Bool) => Some(2),
                        _ => None,
                    };
                    if l.untrusted && options.is_none() {
                        let d = Diagnostic::error("L0404", args[0].span, "cannot endorse untrusted data that can take unboundedly many values");
                        let d = self.with_path(d, l, false, args[0].span, "it is endorsed here, but could be any text".to_string());
                        self.push(d.note("endorsing free text would let an attacker choose any value").help(HELP_QUARANTINE_CHOICE));
                    }
                    let bits = if l.untrusted { options.map(|k| (k.max(1) as f64).log2()).unwrap_or(f64::INFINITY) } else { 0.0 };
                    let key = self.key(span);
                    let mult = self.mult;
                    let calls = key.0.clone();
                    let c = self.casts.entry(key).or_insert(CastUse { kind: "endorse", span, options, bits: 0.0, times: mult, calls, untrusted: false, choices: None });
                    c.bits = c.bits.max(if bits.is_finite() { bits } else { 0.0 });
                    c.times = c.times.max(mult);
                    if l.untrusted {
                        // Union over revisits (loop fixpoints) of the same call path;
                        // one revisit with no finite set makes the whole site unknown.
                        c.choices = match (c.untrusted, c.choices.take(), &choices) {
                            (false, _, Some(cs)) => Some(cs.iter().cloned().collect()),
                            (true, Some(prev), Some(cs)) => Some(prev.into_iter().chain(cs.iter().cloned()).collect::<BTreeSet<_>>().into_iter().collect()),
                            _ => None,
                        };
                        c.untrusted = true;
                    }
                    FVal::Data { label: Label { untrusted: false, u_src: None, u_path: None, ..l }, choices }
                } else {
                    if l.untrusted {
                        let d = Diagnostic::error("L0407", args[0].span, "cannot declassify untrusted data");
                        let d = self.with_path(d, l, false, args[0].span, "it is declassified here".to_string());
                        self.push(d.note("an attacker could choose what gets released").help("constrain it to a `choice[...]` and `endorse` it first, then declassify the endorsed value: `declassify(endorse(choice))`"));
                    }
                    let key = self.key(span);
                    let mult = self.mult;
                    let calls = key.0.clone();
                    self.casts.entry(key).or_insert(CastUse { kind: "declassify", span, options: None, bits: 0.0, times: mult, calls, untrusted: false, choices: None });
                    FVal::Data { label: Label { secret: false, s_src: None, s_path: None, ..l }, choices }
                }
            }
            _ => {
                let mut l = Label::BOTTOM;
                for a in args {
                    if matches!(a.kind, ExprKind::List(_)) {
                        continue;
                    }
                    l = l.join(self.eval(st, a).label());
                }
                FVal::data(l)
            }
        }
    }
}

fn for_iter_span(it: &ForIter) -> Span {
    match it {
        ForIter::Range(a, b) => a.span.to(b.span),
        ForIter::Each(e) => e.span,
    }
}

// ------------------------------------------------------------------ fixes

/// The quarantine rewrite, as in `docs/information-flow.md` and `examples/inbox_agent.lum`.
const HELP_QUARANTINE_CHOICE: &str = "read the untrusted text inside a quarantine and endorse a fixed set of options:
  let (base, pick) = speculate base {
    let (c, v) = gen base ++ untrusted_text ++ \"Answer:\" max 16 as choice[\"a\", \"b\"]
    rollback v
  }
  let choice = endorse(pick)   // the attacker can only pick \"a\" or \"b\"";

/// `tool(..., value, ...)` with `value` in the offending parameter's slot.
fn call_sketch(tool: &str, params: &[(String, Req)], at: usize, value: &str) -> String {
    let args: Vec<&str> = (0..params.len().max(at + 1)).map(|i| if i == at { value } else { "..." }).collect();
    format!("{tool}({})", args.join(", "))
}

// Never suggests `@untrusted`: L0400 on a tool argument only fires for a
// parameter that is privileged or annotated `@trusted`, and loosening either is
// exactly the change an injection needs.
fn help_untrusted_arg(tool: &str, params: &[(String, Req)], at: usize) -> String {
    let param = &params[at].0;
    format!(
        "take `{param}` from trusted input (a literal, a constant, or an entry parameter), or quarantine the untrusted text and endorse one of a fixed set of values:
  let (base, pick) = speculate base {{
    let (c, v) = gen base ++ untrusted_text ++ \"{param}?\" max 16 as choice[\"option_a\", \"option_b\"]
    rollback v
  }}
  let r = {}",
        call_sketch(tool, params, at, "endorse(pick)")
    )
}

fn help_untrusted_pc(tool: &str) -> String {
    format!(
        "decide on trusted data, or quarantine the untrusted text and branch on an endorsed choice:
  let (base, verdict) = speculate base {{
    let (c, v) = gen base ++ untrusted_text ++ \"Action:\" max 16 as choice[\"{tool}\", \"skip\"]
    rollback v
  }}
  if endorse(verdict) == \"{tool}\" {{ let r = {tool}(...) }}"
    )
}

fn help_untrusted_value() -> &'static str {
    "take the value from trusted input, or constrain it to a `choice[...]` (inside `speculate { ... rollback v }` if the context must stay clean) and `endorse` it"
}

fn help_secret_value(untrusted: bool) -> String {
    if untrusted {
        "build it from data that never saw the secret, or constrain it to a `choice[...]` and release `declassify(endorse(choice))` with a comment saying why it may leave".to_string()
    } else {
        "if releasing it is intended, wrap it in `declassify(...)` and leave a comment saying why it may leave; otherwise keep the secret out of it".to_string()
    }
}

fn help_secret_arg(tool: &str, params: &[(String, Req)], at: usize, untrusted: bool) -> String {
    let param = &params[at].0;
    if untrusted {
        format!(
            "generate `{param}` from a context that never held the secret, or read the secret only inside a quarantine and release a fixed choice:
  let (base, pick) = speculate base {{
    let (c, v) = gen base ++ secret_text ++ \"Answer:\" max 16 as choice[\"a\", \"b\"]
    rollback v
  }}
  let r = {}   // say why releasing this choice is fine",
            call_sketch(tool, params, at, "declassify(endorse(pick))")
        )
    } else {
        format!(
            "if `{tool}` may see it, release it explicitly: `{}`, with a comment saying why; otherwise remove the secret from what `{param}` is built from",
            call_sketch(tool, params, at, "declassify(x)")
        )
    }
}

fn help_secret_pc(tool: &str, untrusted: bool) -> String {
    if untrusted {
        format!("decide whether `{tool}` runs on public data, or constrain the condition to a `choice[...]` and branch on `declassify(endorse(choice))`")
    } else {
        format!("decide whether `{tool}` runs on public data, or branch on `declassify(condition)` if revealing it is intended (say why in a comment)")
    }
}
