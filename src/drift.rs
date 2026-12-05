//! Duplicate / conflict analysis, within one agent (scope shadowing) and across agents.
//!
//! Only *effective* servers (active and in scope for the scanned directory) take part.
//! Comparison uses the raw launch data held internally; every message is built from the
//! allowlisted public rendering, so values that are not shown can still be reported as
//! "different" without being revealed.
//!
//! The same server configured in both agents is normal, so it is reported as Info.
//! Only a materially different launch under the same name is a conflict.

use crate::checks::{canonical_program, launch};
use crate::model::*;
use crate::paths::{looks_absolute, norm};
use std::collections::BTreeMap;

const GENERIC: &[&str] = &[
    "node",
    "npx",
    "uvx",
    "uv",
    "python",
    "python3",
    "pythonw",
    "py",
    "pnpm",
    "bunx",
    "bun",
    "deno",
    "cmd",
    "pwsh",
    "powershell",
    "docker",
    "dotnet",
    "pipx",
    "npm",
    "java",
];
const SUBCOMMANDS: &[&str] = &["dlx", "run", "tool", "exec", "x", "start"];
/// Flags whose value names the host agent; a different agent name there is by design.
const AGENT_FLAGS: &[&str] = &["--context", "--agent", "--client", "--target"];
const AGENT_NAMES: &[&str] = &[
    "claude",
    "claude-code",
    "claude_code",
    "codex",
    "codex-cli",
    "openai-codex",
];

/// Comparable form of how a server is launched (raw values; never printed).
#[derive(Debug, PartialEq, Clone)]
pub struct Sig {
    pub transport: Transport,
    /// Normalised full path (extension stripped) for path-like programs, otherwise the
    /// canonical bare name. Different directories never compare equal.
    pub program: String,
    /// Canonical program name regardless of directory.
    pub base: String,
    pub args: Vec<String>,
    pub url: Option<String>,
}

fn norm_arg(a: &str) -> String {
    if looks_absolute(a) || a.starts_with('~') {
        return norm(a);
    }
    // `pkg@latest` is the same request as `pkg`.
    a.strip_suffix("@latest").unwrap_or(a).to_string()
}

fn program_key(p: &str) -> String {
    if p.contains(['\\', '/']) {
        let n = norm(p);
        for ext in [".exe", ".cmd", ".bat", ".ps1", ".com"] {
            if let Some(s) = n.strip_suffix(ext) {
                return s.to_string();
            }
        }
        n
    } else {
        canonical_program(p)
    }
}

pub fn signature(s: &Server) -> Sig {
    match s.transport {
        Transport::Http => Sig {
            transport: Transport::Http,
            program: String::new(),
            base: String::new(),
            args: vec![],
            url: s.raw.url.as_ref().map(|u| u.trim().to_string()),
        },
        Transport::Stdio => {
            let (program, base, args) = match launch(s) {
                Some(l) => (
                    program_key(&l.program),
                    canonical_program(&l.program),
                    l.args,
                ),
                None => (String::new(), String::new(), vec![]),
            };
            let args = args
                .iter()
                .filter(|a| !matches!(a.as_str(), "-y" | "--yes"))
                .map(|a| norm_arg(a))
                .collect();
            Sig {
                transport: Transport::Stdio,
                program,
                base,
                args,
                url: None,
            }
        }
    }
}

/// The thing being run, independent of version and flags: `(package|script|program)`.
/// Internal comparison key; never printed.
pub fn identity(s: &Sig) -> Option<String> {
    if s.transport == Transport::Http {
        return s
            .url
            .as_ref()
            .map(|u| u.split(['?', '#']).next().unwrap_or(u).to_string());
    }
    if s.program.is_empty() {
        return None;
    }
    if !GENERIC.contains(&s.base.as_str()) {
        return Some(s.program.clone());
    }
    let first = s
        .args
        .iter()
        .find(|a| !a.starts_with('-') && !SUBCOMMANDS.contains(&a.as_str()))?;
    Some(strip_version(first))
}

pub fn strip_version(spec: &str) -> String {
    match spec.rfind('@') {
        Some(i) if i > 0 => spec[..i].to_string(),
        _ => spec.to_string(),
    }
}

fn precedence(k: ScopeKind) -> u8 {
    match k {
        ScopeKind::Managed => 0,
        ScopeKind::Local => 1,
        ScopeKind::Project => 2,
        ScopeKind::User => 3,
        ScopeKind::Plugin => 4,
    }
}

/// Public, allowlisted one-line description.
fn describe(s: &Server) -> String {
    match s.transport {
        Transport::Http => format!("http {}", s.url.as_deref().unwrap_or("")),
        Transport::Stdio => format!(
            "{} {}",
            s.command.as_deref().unwrap_or(""),
            s.args.join(" ")
        )
        .trim()
        .to_string(),
    }
}

/// Replaces the agent name in `--context`-style flags so `--context=claude-code` vs
/// `--context=codex` compare equal. Nothing else is normalised: a data directory that
/// merely contains an agent name is a real difference.
fn agent_neutral(s: &Sig) -> Sig {
    let is_agent = |v: &str| AGENT_NAMES.contains(&v.to_lowercase().as_str());
    let mut args = Vec::with_capacity(s.args.len());
    let mut i = 0;
    while i < s.args.len() {
        let a = &s.args[i];
        if let Some((flag, val)) = a.split_once('=')
            && AGENT_FLAGS.contains(&flag)
            && is_agent(val)
        {
            args.push(format!("{flag}=<agent>"));
        } else if AGENT_FLAGS.contains(&a.as_str())
            && s.args.get(i + 1).is_some_and(|v| is_agent(v))
        {
            args.push(a.clone());
            args.push("<agent>".to_string());
            i += 1;
        } else {
            args.push(a.clone());
        }
        i += 1;
    }
    Sig { args, ..s.clone() }
}

/// Same arguments, same program name, but one side names a directory and the other relies on PATH.
fn bare_vs_path(x: &Sig, y: &Sig) -> bool {
    x.transport == Transport::Stdio
        && x.args == y.args
        && !x.base.is_empty()
        && x.base == y.base
        && (x.program.contains('\\') != y.program.contains('\\'))
}

fn raw_launch(s: &Server) -> (Option<String>, Vec<String>, Vec<String>) {
    (
        s.raw.command.clone(),
        s.raw.args.clone(),
        s.header_keys.clone(),
    )
}

pub fn analyze(scans: &[&AgentScan]) -> Vec<Finding> {
    let mut out = vec![];
    let live = |s: &&Server| s.effective;

    // Same name defined in several scopes of one agent.
    for scan in scans {
        let mut by_name: BTreeMap<&str, Vec<&Server>> = BTreeMap::new();
        for s in scan.servers.iter().filter(live) {
            by_name.entry(&s.raw.name).or_default().push(s);
        }
        for (_, mut group) in by_name {
            // Plugin servers live in their own namespace and do not shadow.
            group.retain(|s| s.scope.kind != ScopeKind::Plugin);
            if group.len() < 2 {
                continue;
            }
            group.sort_by_key(|s| precedence(s.scope.kind));
            let name = group[0].name.clone();
            let sigs: Vec<Sig> = group.iter().map(|s| signature(s)).collect();
            let scopes = group
                .iter()
                .map(|s| scope_label(s))
                .collect::<Vec<_>>()
                .join(", ");
            let same = sigs.windows(2).all(|w| w[0] == w[1]);
            let f = if same {
                Finding::info(
                    Status::Verified,
                    "duplicate-scope",
                    format!("`{name}` is defined in {scopes} with identical launch settings"),
                )
            } else {
                Finding::problem(
                    Status::Verified,
                    "scope-conflict",
                    format!(
                        "`{name}` is defined in {scopes} with different settings; the narrowest scope ({}) takes precedence",
                        scope_label(group[0])
                    ),
                )
            };
            let mut f = f.for_agent(scan.agent);
            f.server = Some(name);
            out.push(f);
        }
    }

    // Cross-agent comparison.
    let (Some(a), Some(b)) = (
        scans.iter().find(|s| s.agent == Agent::Claude),
        scans.iter().find(|s| s.agent == Agent::Codex),
    ) else {
        return out;
    };
    let pick = |scan: &AgentScan| -> BTreeMap<String, Server> {
        let mut m: BTreeMap<String, Server> = BTreeMap::new();
        for s in scan
            .servers
            .iter()
            .filter(live)
            .filter(|s| s.scope.kind != ScopeKind::Plugin)
        {
            let k = s.raw.name.to_lowercase();
            if m.get(&k)
                .is_none_or(|cur| precedence(s.scope.kind) < precedence(cur.scope.kind))
            {
                m.insert(k, s.clone());
            }
        }
        m
    };
    let (ma, mb) = (pick(a), pick(b));
    for (key, sa) in &ma {
        let Some(sb) = mb.get(key) else { continue };
        let (x, y) = (signature(sa), signature(sb));
        let name = &sa.name;
        let shown = |s: &Server, t: &Server| (describe(s), describe(t));
        let (da, db) = shown(sa, sb);
        let mut f = if x == y {
            if sa.env_keys != sb.env_keys {
                Finding::problem(
                    Status::Verified,
                    "env-drift",
                    format!(
                        "`{name}`: same launch in both agents but different environment variable names (Claude: [{}], Codex: [{}])",
                        sa.env_keys.join(","),
                        sb.env_keys.join(",")
                    ),
                )
            } else if sa.secret_digest != sb.secret_digest {
                Finding::info(
                    Status::Verified,
                    "credential-differs",
                    format!(
                        "`{name}`: same launch in both agents; env/credential values differ (values not shown). May be intentional"
                    ),
                )
            } else if raw_launch(sa) != raw_launch(sb) {
                Finding::info(
                    Status::Verified,
                    "equivalent-duplicate",
                    format!(
                        "`{name}`: configured in both agents; spelled differently but launches the same thing"
                    ),
                )
            } else {
                Finding::info(
                    Status::Verified,
                    "intentional-duplicate",
                    format!("`{name}`: identical in both agents (expected)"),
                )
            }
        } else if bare_vs_path(&x, &y) {
            Finding::info(
                Status::Warning,
                "equivalent-duplicate",
                format!(
                    "`{name}`: one agent names the executable by directory, the other relies on PATH; they are the same only if PATH resolves to that file (Claude: {da} | Codex: {db})"
                ),
            )
        } else if agent_neutral(&x) == agent_neutral(&y) {
            Finding::info(
                Status::Verified,
                "agent-specific-variant",
                format!(
                    "`{name}`: identical except for the agent name in a --context-style flag (Claude: {da} | Codex: {db}); expected"
                ),
            )
        } else if x.transport != y.transport {
            Finding::problem(
                Status::Verified,
                "transport-conflict",
                format!("`{name}`: {da} in Claude but {db} in Codex"),
            )
        } else if identity(&x).is_some() && identity(&x) == identity(&y) {
            let hidden = if da == db {
                " (the difference is in values that are not shown)"
            } else {
                ""
            };
            Finding::problem(
                Status::Verified,
                "arg-drift",
                format!(
                    "`{name}`: same server, different arguments or version{hidden}. Claude: {da} | Codex: {db}"
                ),
            )
        } else {
            Finding::problem(
                Status::Verified,
                "name-conflict",
                format!("`{name}` names different servers. Claude: {da} | Codex: {db}"),
            )
        };
        f.server = Some(name.clone());
        out.push(f);
    }

    // Same server under different names.
    let ident = |m: &BTreeMap<String, Server>| -> BTreeMap<String, String> {
        m.values()
            .filter_map(|s| Some((identity(&signature(s))?, s.name.clone())))
            .collect()
    };
    let (ia, ib) = (ident(&ma), ident(&mb));
    for (id, na) in &ia {
        if let Some(nb) = ib.get(id)
            && na.to_lowercase() != nb.to_lowercase()
        {
            out.push(Finding::info(
                Status::Verified,
                "alias",
                format!("Claude `{na}` and Codex `{nb}` run the same server under different names"),
            ));
        }
    }

    // One-sided servers (informational; many are agent-specific by design).
    for (label, only, other, agent, other_scan) in [
        ("Claude", &ma, &mb, Agent::Claude, b),
        ("Codex", &mb, &ma, Agent::Codex, a),
    ] {
        // Plugin-provided servers on the other side still count as "configured there".
        let other_names: Vec<String> = other_scan
            .servers
            .iter()
            .filter(live)
            .map(|s| s.raw.name.to_lowercase())
            .collect();
        let other_ids = ident(other);
        let names: Vec<&str> = only
            .iter()
            .filter(|(k, s)| {
                !other.contains_key(*k)
                    && !other_names.contains(k)
                    && !other_ids.contains_key(&identity(&signature(s)).unwrap_or_default())
            })
            .map(|(_, s)| s.name.as_str())
            .collect();
        if !names.is_empty() {
            out.push(
                Finding::info(
                    Status::Verified,
                    "agent-only",
                    format!("only configured in {label}: {}", names.join(", ")),
                )
                .for_agent(agent),
            );
        }
    }
    out
}

pub fn scope_label(s: &Server) -> String {
    match (&s.scope.kind, &s.scope.path) {
        (k, Some(p)) => format!("{}:{p}", format!("{k:?}").to_lowercase()),
        (k, None) => format!("{k:?}").to_lowercase(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::parse_server;
    use serde_json::{Value, json};

    fn srv(agent: Agent, name: &str, kind: ScopeKind, v: Value) -> Server {
        let mut s = parse_server(agent, name, Scope { kind, path: None }, "f", &v);
        s.effective = true;
        s
    }
    fn scan(agent: Agent, servers: Vec<Server>) -> AgentScan {
        let mut s = AgentScan::new(agent);
        s.servers = servers;
        s
    }
    fn run(c: Vec<Server>, x: Vec<Server>) -> Vec<Finding> {
        analyze(&[&scan(Agent::Claude, c), &scan(Agent::Codex, x)])
    }
    fn pair(a: Value, b: Value) -> Vec<Finding> {
        run(
            vec![srv(Agent::Claude, "p", ScopeKind::User, a)],
            vec![srv(Agent::Codex, "p", ScopeKind::User, b)],
        )
    }
    fn codes(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|x| x.code.as_str()).collect()
    }

    #[test]
    fn identical_duplication_is_info_not_conflict() {
        let d = json!({"command":"serena","args":["start-mcp-server"]});
        let f = pair(d.clone(), d);
        let hit = f
            .iter()
            .find(|x| x.code == "intentional-duplicate")
            .expect("dup");
        assert_eq!(hit.severity, Severity::Info);
        assert!(f.iter().all(|x| x.severity == Severity::Info));
    }

    #[test]
    fn cosmetic_differences_are_not_conflicts() {
        let f = pair(
            json!({"command":"cmd","args":["/c","npx","-y","@scope/pkg@latest"]}),
            json!({"command":"npx.cmd","args":["@scope/pkg"]}),
        );
        assert_eq!(codes(&f), vec!["equivalent-duplicate"]);
        let f = pair(
            json!({"command":"C:\\Tools\\X.EXE","args":["C:/A/b.js"]}),
            json!({"command":"c:\\tools\\x.exe","args":["c:\\a\\B.js"]}),
        );
        assert_eq!(codes(&f), vec!["equivalent-duplicate"]);
    }

    #[test]
    fn same_basename_in_different_directories_is_a_conflict() {
        let f = pair(
            json!({"command":"C:\\a\\tool.exe","args":["serve"]}),
            json!({"command":"C:\\b\\tool.exe","args":["serve"]}),
        );
        assert_eq!(codes(&f), vec!["name-conflict"]);
    }

    #[test]
    fn bare_versus_path_is_only_a_warning() {
        let f = pair(
            json!({"command":"tool","args":["serve"]}),
            json!({"command":"C:\\b\\tool.exe","args":["serve"]}),
        );
        assert_eq!(codes(&f), vec!["equivalent-duplicate"]);
        assert_eq!(f[0].status, Status::Warning);
    }

    #[test]
    fn version_pin_difference_is_arg_drift() {
        let f = pair(
            json!({"command":"npx","args":["-y","pkg@1.0.0"]}),
            json!({"command":"npx","args":["-y","pkg@2.0.0"]}),
        );
        assert_eq!(codes(&f), vec!["arg-drift"]);
    }

    #[test]
    fn hidden_value_difference_is_drift_without_revealing_values() {
        let f = pair(
            json!({"url":"https://h.example.com/mcp?api_key=AAA111"}),
            json!({"url":"https://h.example.com/mcp?api_key=BBB222"}),
        );
        assert_eq!(codes(&f), vec!["arg-drift"]);
        assert!(!f[0].message.contains("AAA111") && f[0].message.contains("not shown"));
    }

    #[test]
    fn same_name_different_server_is_conflict() {
        let f = pair(
            json!({"command":"npx","args":["pkg-a"]}),
            json!({"command":"npx","args":["pkg-b"]}),
        );
        assert_eq!(codes(&f), vec!["name-conflict"]);
    }

    #[test]
    fn transport_mismatch_and_env_names() {
        let f = pair(
            json!({"url":"https://x.example/mcp"}),
            json!({"command":"x"}),
        );
        assert!(codes(&f).contains(&"transport-conflict"));
        let f = pair(
            json!({"command":"x","env":{"A":"1"}}),
            json!({"command":"x","env":{"B":"1"}}),
        );
        assert!(codes(&f).contains(&"env-drift"));
    }

    #[test]
    fn differing_secret_values_reported_without_values() {
        let f = pair(
            json!({"command":"x","env":{"K":"secretvalue-one"}}),
            json!({"command":"x","env":{"K":"secretvalue-two"}}),
        );
        let hit = f.iter().find(|x| x.code == "credential-differs").unwrap();
        assert!(!hit.message.contains("secretvalue"));
    }

    #[test]
    fn agent_variant_is_limited_to_context_style_flags() {
        let f = pair(
            json!({"command":"serve","args":["--context=claude-code"]}),
            json!({"command":"serve","args":["--context=codex"]}),
        );
        assert_eq!(codes(&f), vec!["agent-specific-variant"]);
        let f = pair(
            json!({"command":"serve","args":["--data-dir=C:\\claude\\d"]}),
            json!({"command":"serve","args":["--data-dir=C:\\codex\\d"]}),
        );
        assert!(!codes(&f).contains(&"agent-specific-variant"));
    }

    #[test]
    fn alias_and_one_sided() {
        let f = run(
            vec![
                srv(
                    Agent::Claude,
                    "fs",
                    ScopeKind::User,
                    json!({"command":"npx","args":["@m/server-filesystem"]}),
                ),
                srv(
                    Agent::Claude,
                    "only-c",
                    ScopeKind::User,
                    json!({"command":"onlyc"}),
                ),
            ],
            vec![srv(
                Agent::Codex,
                "files",
                ScopeKind::User,
                json!({"command":"npx","args":["@m/server-filesystem"]}),
            )],
        );
        let alias = f.iter().find(|x| x.code == "alias").expect("alias");
        assert!(!alias.message.contains("server-filesystem"));
        let only = f.iter().find(|x| x.code == "agent-only").unwrap();
        assert!(only.message.contains("only-c") && !only.message.contains("fs"));
    }

    #[test]
    fn scope_shadowing_within_agent() {
        let same = json!({"command":"x"});
        let f = analyze(&[&scan(
            Agent::Claude,
            vec![
                srv(Agent::Claude, "a", ScopeKind::User, same.clone()),
                srv(Agent::Claude, "a", ScopeKind::Local, same),
            ],
        )]);
        assert_eq!(codes(&f), vec!["duplicate-scope"]);
        let f = analyze(&[&scan(
            Agent::Claude,
            vec![
                srv(Agent::Claude, "a", ScopeKind::User, json!({"command":"x"})),
                srv(Agent::Claude, "a", ScopeKind::Local, json!({"command":"y"})),
            ],
        )]);
        assert_eq!(codes(&f), vec!["scope-conflict"]);
    }

    #[test]
    fn non_effective_servers_do_not_drift() {
        let mut dead = srv(
            Agent::Codex,
            "g",
            ScopeKind::User,
            json!({"command":"other"}),
        );
        dead.state = State::Excluded;
        dead.effective = false;
        let mut elsewhere = srv(Agent::Claude, "g", ScopeKind::Local, json!({"command":"y"}));
        elsewhere.applies_here = false;
        elsewhere.effective = false;
        let f = run(
            vec![
                srv(Agent::Claude, "g", ScopeKind::User, json!({"command":"x"})),
                elsewhere,
            ],
            vec![dead],
        );
        assert!(!codes(&f).contains(&"name-conflict") && !codes(&f).contains(&"scope-conflict"));
    }
}
