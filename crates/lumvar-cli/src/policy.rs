//! Security policy files (`lumvar.policy.toml`): discovery, loading and the
//! human-readable policy section of `lumvar audit`.

use std::path::{Path, PathBuf};

/// Security policy options shared by `check`, `run` and `audit`.
#[derive(clap::Args, Clone, Default)]
pub struct PolicyArgs {
    /// An extra security policy file, merged with the ones discovered from the source
    /// file's directory up to the repository root and in the current directory.
    #[arg(long, value_name = "PATH")]
    pub policy: Option<PathBuf>,
    /// Fail if no policy file applies.
    #[arg(long)]
    pub require_policy: bool,
    /// Treat unannotated arguments of tools that no policy or label declares as egress sinks.
    #[arg(long)]
    pub strict: bool,
}

/// The policies that apply to one run (outermost first, each with its sha256), merged.
#[derive(Clone)]
pub struct PolicyInfo {
    pub files: Vec<(String, String)>,
    pub opts: lumvar_types::policy::FlowOptions,
}

/// Is there a policy at `p`? Anything there that is not a regular file is an error.
fn policy_at(p: &Path) -> Result<bool, String> {
    if std::fs::symlink_metadata(p).is_err() {
        return Ok(false);
    }
    match std::fs::metadata(p) {
        Ok(m) if m.is_file() => Ok(true),
        Ok(_) => Err(format!("policy path {} is not a regular file", p.display())),
        Err(e) => Err(format!("cannot read policy {}: {e}", p.display())),
    }
}

/// Every `lumvar.policy.toml` that applies to `file`: from its directory up to the
/// repository root (the first directory holding `.git`, else the filesystem root),
/// plus the current directory's, plus `--policy`. Outermost first.
fn discover_policies(file: &Path, explicit: Option<&Path>) -> Result<Vec<PathBuf>, String> {
    use lumvar_types::policy::POLICY_FILE;
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    let canon = |p: &Path| {
        let p = if p.is_absolute() { p.to_path_buf() } else { cwd.join(p) };
        p.canonicalize().unwrap_or(p)
    };
    let mut found: Vec<PathBuf> = Vec::new();
    let mut dir = canon(file).parent().map(Path::to_path_buf);
    while let Some(d) = dir {
        let c = d.join(POLICY_FILE);
        if policy_at(&c)? {
            found.push(c);
        }
        if d.join(".git").exists() {
            break;
        }
        dir = d.parent().map(Path::to_path_buf);
    }
    found.reverse();
    let mut extra = vec![canon(Path::new(POLICY_FILE))];
    if let Some(p) = explicit {
        if !policy_at(p)? {
            return Err(format!("cannot read policy {}: not found", p.display()));
        }
        extra.push(canon(p));
    }
    for p in extra {
        if policy_at(&p)? && !found.contains(&p) {
            found.push(p);
        }
    }
    Ok(found)
}

/// Read, parse and merge the policies for `file`.
pub fn load_policy(file: &Path, args: &PolicyArgs, entry: Option<&str>) -> Result<PolicyInfo, String> {
    use sha2::{Digest, Sha256};
    use lumvar_types::policy::{FlowOptions, Policy};
    let cwd = std::env::current_dir().ok().and_then(|c| c.canonicalize().ok());
    let mut merged: Option<Policy> = None;
    let mut files = Vec::new();
    for path in discover_policies(file, args.policy.as_deref())? {
        // Relative paths are shown with `/` on every platform, so audit output and certificates match across OSes.
        let shown = match cwd.as_ref().and_then(|c| path.strip_prefix(c).ok()) {
            Some(rel) => rel.components().map(|c| c.as_os_str().to_string_lossy()).collect::<Vec<_>>().join("/"),
            None => path.display().to_string(),
        };
        let bytes = std::fs::read(&path).map_err(|e| format!("cannot read policy {shown}: {e}"))?;
        let text = std::str::from_utf8(&bytes).map_err(|_| format!("policy {shown} is not UTF-8"))?;
        let policy = Policy::from_toml(text).map_err(|e| format!("invalid policy {shown}: {}", e.trim_end()))?;
        let sha = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect::<String>();
        merged = Some(match merged {
            Some(m) => m.merge(&policy),
            None => policy,
        });
        files.push((shown, sha));
    }
    if args.require_policy && merged.is_none() {
        return Err(format!("no {} applies to {} (--require-policy)", lumvar_types::policy::POLICY_FILE, file.display()));
    }
    let mut opts = match merged {
        Some(p) => FlowOptions::with_policy(p),
        None => FlowOptions::default(),
    };
    opts.strict |= args.strict;
    opts.entry = entry.map(str::to_string);
    Ok(PolicyInfo { files, opts })
}

/// The policy line of the human `lumvar audit` output, followed by each tool's effective labels.
pub fn policy_human(pol: &PolicyInfo, tools: &[lumvar_types::flow::ToolLabels]) -> String {
    use lumvar_types::policy::{Trust, Unlisted};
    let mut out = String::new();
    for (path, sha) in &pol.files {
        out.push_str(&format!("policy    {path} (sha256 {sha})\n"));
    }
    match &pol.opts.policy {
        Some(p) => out.push_str(&format!(
            "policy    merged: unlisted tools {}, entry params {}{}",
            match p.unlisted_tools() {
                Unlisted::Deny => "denied",
                Unlisted::Egress => "egress",
            },
            match p.entry_params() {
                Trust::Untrusted => "untrusted",
                Trust::Trusted => "trusted",
            },
            if pol.opts.strict() { ", strict" } else { "" }
        )),
        None => out.push_str(&format!("policy    none (labels come from the program only){}", if pol.opts.strict() { "; strict" } else { "" })),
    }
    for t in tools {
        let mut parts = Vec::new();
        let sink = |name: &str, o: lumvar_types::flow::Origin| {
            o.value.then(|| format!("{name} ({})", o.from))
        };
        let sinks: Vec<String> = [sink("privileged", t.privileged), sink("egress", t.egress)]
            .into_iter()
            .flatten()
            .collect();
        parts.push(if sinks.is_empty() {
            format!("not a sink ({})", t.privileged.from)
        } else {
            sinks.join(", ")
        });
        parts.push(format!(
            "returns {} ({})",
            if t.returns_untrusted.value {
                "untrusted"
            } else {
                "trusted"
            },
            t.returns_untrusted.from
        ));
        if t.returns_secret.value {
            parts.push(format!("secret ({})", t.returns_secret.from));
        }
        for p in &t.params {
            if p.trusted.value && !t.privileged.value {
                parts.push(format!("`{}` must be trusted ({})", p.name, p.trusted.from));
            }
            if p.public.value && !t.egress.value {
                parts.push(format!("`{}` must be public ({})", p.name, p.public.from));
            }
            if !p.public.value && t.egress.value {
                parts.push(format!("`{}` may be secret ({})", p.name, p.public.from));
            }
        }
        out.push_str(&format!("\n  tool    {:<16} {}", t.name, parts.join("; ")));
    }
    out
}
