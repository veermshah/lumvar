//! `lumvar.policy.toml`: a security-owned, deny-by-default description of what
//! each tool is (a source of untrusted or secret data, a privileged action, an
//! egress channel). The policy is merged with the labels written in the
//! program by taking the stricter of the two: code may tighten a label, never
//! loosen it. See `docs/policy.md`.

use serde::Deserialize;
use std::collections::BTreeMap;

/// The conventional file name, looked up next to the source file and then in
/// the working directory.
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
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Defaults {
    /// What happens to a tool the policy does not list.
    #[serde(default)]
    pub unlisted_tools: Unlisted,
    /// The trust level of an entry function's parameters (data from the host or the command line).
    #[serde(default = "untrusted")]
    pub entry_params: Trust,
}

impl Default for Defaults {
    fn default() -> Self {
        Defaults {
            unlisted_tools: Unlisted::Deny,
            entry_params: Trust::Untrusted,
        }
    }
}

fn untrusted() -> Trust {
    Trust::Untrusted
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Unlisted {
    /// A tool the policy does not list is a compile error (V0423).
    #[default]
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

    /// Strict mode is implied when unlisted tools are treated as egress sinks.
    pub fn implies_strict(&self) -> bool {
        self.defaults.unlisted_tools == Unlisted::Egress
    }
}

/// Options for the information-flow analysis.
#[derive(Clone, Debug, Default)]
pub struct FlowOptions {
    pub policy: Option<Policy>,
    /// Treat unannotated arguments of tools that are not declared sinks as egress sinks.
    pub strict: bool,
}

impl FlowOptions {
    pub fn with_policy(policy: Policy) -> Self {
        FlowOptions {
            strict: policy.implies_strict(),
            policy: Some(policy),
        }
    }

    pub fn strict(&self) -> bool {
        self.strict || self.policy.as_ref().is_some_and(|p| p.implies_strict())
    }
}
