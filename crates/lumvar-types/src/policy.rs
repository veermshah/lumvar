//! `lumvar.policy.toml`: a security-owned, deny-by-default description of what
//! each tool is (a source of untrusted or secret data, a privileged action, an
//! egress channel). The policy is merged with the labels written in the
//! program by taking the stricter of the two: code may tighten a label, never
//! loosen it. See `docs/policy.md`.

use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

/// The conventional file name. Every such file from the source file's directory
/// up to the repository root (and in the working directory) applies, merged.
pub const POLICY_FILE: &str = "lumvar.policy.toml";

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Schema version. Only `1` is defined.
    #[serde(default)]
    pub version: Option<u32>,
    #[serde(default)]
    pub defaults: Defaults,
    #[serde(default)]
    pub tools: BTreeMap<String, ToolPolicy>,
    #[serde(default)]
    pub models: BTreeMap<String, ModelPolicy>,
    /// Tools that one merged policy lists but another (which denies unlisted tools) does not.
    #[serde(skip)]
    pub denied: BTreeSet<String>,
}

/// `[models.NAME]`: marks whether a model is an egress boundary (e.g. a 3rd-party hosted API).
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ModelPolicy {
    #[serde(default)]
    pub egress: Option<bool>,
}

/// `[defaults]`. An omitted key means the strictest value (`deny`, `untrusted`).
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Defaults {
    /// What happens to a tool the policy does not list.
    #[serde(default)]
    pub unlisted_tools: Option<Unlisted>,
    /// The trust level of an entry function's parameters (data from the host or the command line).
    #[serde(default)]
    pub entry_params: Option<Trust>,
    /// When true, all hosted models (declared without KV geometry) are treated as `@egress`.
    #[serde(default)]
    pub hosted_models_egress: Option<bool>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Unlisted {
    /// A tool the policy does not list is a compile error (L0423).
    Deny,
    /// A tool the policy does not list is an egress sink with untrusted, public results.
    /// This also turns on strict mode.
    Egress,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Trust {
    Untrusted,
    Trusted,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Sink {
    Privileged,
    Egress,
    Both,
    #[default]
    None,
}

impl Sink {
    pub fn privileged(self) -> bool {
        matches!(self, Sink::Privileged | Sink::Both)
    }
    pub fn egress(self) -> bool {
        matches!(self, Sink::Egress | Sink::Both)
    }
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ToolPolicy {
    /// Trust level of the tool's result. Default: untrusted.
    #[serde(default)]
    pub returns: Option<Trust>,
    /// Whether the tool's result is secret. Default: false.
    #[serde(default)]
    pub secret: Option<bool>,
    /// What kind of sink the tool is. Default: none.
    #[serde(default)]
    pub sink: Option<Sink>,
    /// Parameters that must receive trusted data even though the tool is not privileged.
    #[serde(default)]
    pub trusted_params: Vec<String>,
    /// Parameters that must receive public data even though the tool is not egress.
    #[serde(default)]
    pub public_params: Vec<String>,
}

impl Policy {
    /// Parse a policy file. Unknown keys and values are errors, so a typo cannot
    /// silently weaken the policy.
    pub fn from_toml(text: &str) -> Result<Policy, String> {
        let p: Policy = toml::from_str(text).map_err(|e| e.to_string())?;
        if let Some(v) = p.version {
            if v != 1 {
                return Err(format!("unsupported policy version {v} (expected 1)"));
            }
        }
        Ok(p)
    }

    /// What happens to unlisted tools (default: deny).
    pub fn unlisted_tools(&self) -> Unlisted {
        self.defaults.unlisted_tools.unwrap_or(Unlisted::Deny)
    }

    /// The trust level of entry parameters (default: untrusted).
    pub fn entry_params(&self) -> Trust {
        self.defaults.entry_params.unwrap_or(Trust::Untrusted)
    }

    /// Strict mode is implied when unlisted tools are treated as egress sinks.
    pub fn implies_strict(&self) -> bool {
        self.unlisted_tools() == Unlisted::Egress
    }

    /// Whether this policy treats model `name` as an egress sink.
    pub fn model_egress(&self, name: &str, hosted: bool) -> Option<bool> {
        if self.models.get(name).and_then(|m| m.egress) == Some(true)
            || (hosted && self.defaults.hosted_models_egress == Some(true))
        {
            return Some(true);
        }
        self.models.get(name).and_then(|m| m.egress)
    }

    /// How this one policy sees tool `n`: its entry, the egress default for an
    /// unlisted tool, or `None` when it denies the tool.
    fn view(&self, n: &str) -> Option<ToolPolicy> {
        match self.tools.get(n) {
            Some(t) => Some(t.clone()),
            None if self.unlisted_tools() == Unlisted::Deny => None,
            None => Some(ToolPolicy::unlisted_egress()),
        }
    }

    /// Merge two policies keeping the stricter label everywhere, so that no file
    /// can loosen what another says. A tool one file lists stays denied if the
    /// other file denies unlisted tools and does not list it.
    pub fn merge(&self, other: &Policy) -> Policy {
        // An omitted default means the strict value in that file, so it wins too.
        let stricter_unlisted = if self.unlisted_tools() == Unlisted::Egress && other.unlisted_tools() == Unlisted::Egress { Unlisted::Egress } else { Unlisted::Deny };
        let stricter_entry = if self.entry_params() == Trust::Trusted && other.entry_params() == Trust::Trusted { Trust::Trusted } else { Trust::Untrusted };
        let mut denied: BTreeSet<String> = self.denied.union(&other.denied).cloned().collect();
        let mut tools = BTreeMap::new();
        let names: BTreeSet<&String> = self.tools.keys().chain(other.tools.keys()).collect();
        for n in names {
            let (a, b) = (self.view(n), other.view(n));
            if a.is_none() || b.is_none() {
                denied.insert(n.clone());
            }
            let merged = match (a, b) {
                (Some(a), Some(b)) => a.merge(&b),
                (Some(x), None) | (None, Some(x)) => x,
                (None, None) => unreachable!("a listed tool is seen by its own file"),
            };
            tools.insert(n.clone(), merged);
        }
        let stricter_hosted_egress = match (self.defaults.hosted_models_egress, other.defaults.hosted_models_egress) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (a, b) => a.or(b),
        };
        let mut models = BTreeMap::new();
        for n in self.models.keys().chain(other.models.keys()).collect::<BTreeSet<_>>() {
            let eg = match (self.models.get(n).and_then(|m| m.egress), other.models.get(n).and_then(|m| m.egress)) {
                (Some(true), _) | (_, Some(true)) => Some(true),
                (a, b) => a.or(b),
            };
            models.insert(n.clone(), ModelPolicy { egress: eg });
        }
        Policy {
            version: self.version.or(other.version),
            defaults: Defaults {
                unlisted_tools: Some(stricter_unlisted),
                entry_params: Some(stricter_entry),
                hosted_models_egress: stricter_hosted_egress,
            },
            tools,
            models,
            denied,
        }
    }
}

impl ToolPolicy {
    /// What a policy with `unlisted_tools = "egress"` says about a tool it does not list.
    pub fn unlisted_egress() -> ToolPolicy {
        ToolPolicy { returns: Some(Trust::Untrusted), secret: Some(false), sink: Some(Sink::Egress), ..Default::default() }
    }

    /// The stricter of two entries for the same tool.
    pub fn merge(&self, o: &ToolPolicy) -> ToolPolicy {
        // An omitted `returns` means untrusted, so it beats an explicit `trusted`.
        let returns = match (self.returns, o.returns) {
            (Some(Trust::Untrusted), _) | (_, Some(Trust::Untrusted)) => Some(Trust::Untrusted),
            (None, _) | (_, None) => None,
            _ => Some(Trust::Trusted),
        };
        let secret = match (self.secret, o.secret) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (a, b) => a.or(b),
        };
        let sink = match (self.sink, o.sink) {
            (None, None) => None,
            (a, b) => {
                let (a, b) = (a.unwrap_or_default(), b.unwrap_or_default());
                Some(match (a.privileged() || b.privileged(), a.egress() || b.egress()) {
                    (true, true) => Sink::Both,
                    (true, false) => Sink::Privileged,
                    (false, true) => Sink::Egress,
                    (false, false) => Sink::None,
                })
            }
        };
        let union = |x: &[String], y: &[String]| x.iter().chain(y).cloned().collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>();
        ToolPolicy { returns, secret, sink, trusted_params: union(&self.trusted_params, &o.trusted_params), public_params: union(&self.public_params, &o.public_params) }
    }
}

/// Options for the information-flow analysis.
#[derive(Clone, Debug, Default)]
pub struct FlowOptions {
    pub policy: Option<Policy>,
    /// Treat unannotated arguments of tools that are not declared sinks as egress sinks.
    pub strict: bool,
    /// An extra entry point (`--entry`). `main` and functions nobody calls always are.
    pub entry: Option<String>,
}

impl FlowOptions {
    pub fn with_policy(policy: Policy) -> Self {
        FlowOptions { strict: policy.implies_strict(), policy: Some(policy), entry: None }
    }

    pub fn strict(&self) -> bool {
        self.strict || self.policy.as_ref().is_some_and(|p| p.implies_strict())
    }
}
