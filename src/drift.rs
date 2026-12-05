//! Duplicate / conflict analysis, within one agent (scope shadowing) and across agents.
//!
//! Consumes the single resolution from `agents::resolve`: shadowing compares each effective
//! definition with the ones it overrides; cross-agent comparison uses only effective, active
//! definitions. Comparison uses raw launch data internally; messages are fixed templates that
//! say *what kind* of thing differs, never the values.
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
pub const GENERIC_SUBCOMMANDS: &[&str] = &["dlx", "run", "tool", "exec", "x", "start"];

pub fn is_generic(base: &str) -> bool {
    GENERIC.contains(&base)
}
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
            url: s.url.as_ref().map(|u| u.trim().to_string()),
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
        .find(|a| !a.starts_with('-') && !GENERIC_SUBCOMMANDS.contains(&a.as_str()))?;
    Some(strip_version(first))
}

pub fn strip_version(spec: &str) -> String {
    match spec.rfind('@') {
        Some(i) if i > 0 => spec[..i].to_string(),
        _ => spec.to_string(),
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

fn raw_launch(s: &Server) -> (Option<&String>, &Vec<String>, &Vec<String>) {
    (s.command.as_ref(), &s.args, &s.header_keys)
}

/// Constrained description of how two launches differ (never their values).
fn difference(x: &Sig, y: &Sig) -> &'static str {
    if x.transport == Transport::Http {
        "the URL differs"
    } else if x.program != y.program {
        "the program differs"
    } else {
        "the arguments differ"
    }
}

pub fn transport_label(t: Transport) -> &'static str {
    match t {
        Transport::Http => "http",
        Transport::Stdio => "stdio",
    }
}

pub fn scope_label(k: ScopeKind) -> &'static str {
    match k {
        ScopeKind::Managed => "managed",
        ScopeKind::Local => "local",
        ScopeKind::Project => "project",
        ScopeKind::User => "user",
        ScopeKind::Plugin => "plugin",
    }
}

/// Drift and shadowing analysis over the resolved configuration (`agents::resolve`).
pub fn analyze(scans: &[&AgentScan]) -> Vec<Finding> {
    let mut out = vec![];

    // Shadowing within one agent: the effective definition vs. the ones it overrides.
    for scan in scans {
        for eff in scan
            .effective()
            .filter(|s| s.scope.kind != ScopeKind::Plugin)
        {
            let shadowed: Vec<&Server> = scan
                .servers
                .iter()
                .filter(|s| {
                    s.role == Role::Shadowed
                        && s.state != State::Excluded
                        && s.scope.kind != ScopeKind::Plugin
                        && s.name == eff.name
                })
                .collect();
            if shadowed.is_empty() {
                continue;
            }
            let sig = signature(eff);
            let same = shadowed.iter().all(|s| signature(s) == sig);
            let f = if same {
                Finding::info(
                    Status::Verified,
                    "duplicate-scope",
                    Msg::new("defined in {} applicable scopes with identical launch settings")
                        .arg(shadowed.len() + 1),
                )
            } else {
                Finding::problem(
                    Status::Verified,
                    "scope-conflict",
                    Msg::new("defined in {} applicable scopes with different launch settings; the {} definition takes precedence")
                        .arg(shadowed.len() + 1)
                        .arg(scope_label(eff.scope.kind)),
                )
            };
            out.push(f.for_server(eff));
        }
    }

    // Cross-agent comparison of what is actually loaded.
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
            .filter(|s| s.is_live() && s.scope.kind != ScopeKind::Plugin)
        {
            m.entry(s.name.to_lowercase()).or_insert_with(|| s.clone());
        }
        m
    };
    let (ma, mb) = (pick(a), pick(b));
    for (key, sa) in &ma {
        let Some(sb) = mb.get(key) else { continue };
        let (x, y) = (signature(sa), signature(sb));
        let f = if x == y {
            if sa.env_keys != sb.env_keys {
                Finding::problem(
                    Status::Verified,
                    "env-drift",
                    Msg::new("same launch in both agents but different environment variable names ({} in Claude, {} in Codex; names not shown)")
                        .arg(sa.env_keys.len())
                        .arg(sb.env_keys.len()),
                )
            } else if sa.secret_digest != sb.secret_digest {
                Finding::info(
                    Status::Verified,
                    "credential-differs",
                    "same launch in both agents; env/credential values differ (values not shown). May be intentional",
                )
            } else if raw_launch(sa) != raw_launch(sb) {
                Finding::info(
                    Status::Verified,
                    "equivalent-duplicate",
                    "configured in both agents; spelled differently but launches the same thing",
                )
            } else {
                Finding::info(
                    Status::Verified,
                    "intentional-duplicate",
                    "identical in both agents (expected)",
                )
            }
        } else if bare_vs_path(&x, &y) {
            Finding::info(
                Status::Warning,
                "equivalent-duplicate",
                "one agent names the executable by directory, the other relies on PATH; they are the same only if PATH resolves to that file",
            )
        } else if agent_neutral(&x) == agent_neutral(&y) {
            Finding::info(
                Status::Verified,
                "agent-specific-variant",
                "identical except for the agent name in a --context-style flag; expected",
            )
        } else if x.transport != y.transport {
            Finding::problem(
                Status::Verified,
                "transport-conflict",
                Msg::new("uses {} in Claude but {} in Codex")
                    .arg(transport_label(x.transport))
                    .arg(transport_label(y.transport)),
            )
        } else if identity(&x).is_some() && identity(&x) == identity(&y) {
            Finding::problem(
                Status::Verified,
                "arg-drift",
                Msg::new("same server in both agents, but {} (values not shown)")
                    .arg(difference(&x, &y)),
            )
        } else {
            Finding::problem(
                Status::Verified,
                "name-conflict",
                Msg::new("the name refers to different servers in Claude and Codex ({}; values not shown)")
                    .arg(difference(&x, &y)),
            )
        };
        out.push(f.for_server(sa));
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
            let mut f = Finding::info(
                Status::Verified,
                "alias",
                "the same server is configured in Codex under a different name (see related)",
            )
            .for_name(Agent::Claude, na);
            f.related = Some((Agent::Codex, nb.clone()));
            out.push(f);
        }
    }

    // One-sided servers (informational; many are agent-specific by design).
    for (only, other, agent, other_scan) in
        [(&ma, &mb, Agent::Claude, b), (&mb, &ma, Agent::Codex, a)]
    {
        // Plugin-provided servers on the other side still count as "configured there".
        let other_names: Vec<String> = other_scan
            .servers
            .iter()
            .filter(|s| s.is_live())
            .map(|s| s.name.to_lowercase())
            .collect();
        let other_ids = ident(other);
        for (k, s) in only {
            if !other.contains_key(k)
                && !other_names.contains(k)
                && !other_ids.contains_key(&identity(&signature(s)).unwrap_or_default())
            {
                out.push(
                    Finding::info(
                        Status::Verified,
                        "agent-only",
                        Msg::new("only configured in {}").arg(agent),
                    )
                    .for_server(s),
                );
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::parse_server;
    use serde_json::{Value, json};

    fn srv(agent: Agent, name: &str, kind: ScopeKind, v: Value) -> Server {
        parse_server(
            agent,
            name,
            Scope { kind, path: None },
            SourceKind::Unspecified,
            &v,
        )
    }
    fn scan(agent: Agent, servers: Vec<Server>) -> AgentScan {
        let mut s = AgentScan::new(agent);
        s.servers = servers;
        crate::agents::resolve(&mut s);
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
        f.iter().map(|x| x.code).collect()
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
        assert!(
            !f[0].message.as_str().contains("AAA111")
                && f[0].message.as_str().contains("not shown")
        );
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
        assert!(!hit.message.as_str().contains("secretvalue"));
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
        assert!(!alias.message.as_str().contains("server-filesystem"));
        assert_eq!(alias.related, Some((Agent::Codex, "files".to_string())));
        let only: Vec<_> = f
            .iter()
            .filter(|x| x.code == "agent-only")
            .map(|x| x.server.as_deref())
            .collect();
        assert_eq!(only, vec![Some("only-c")]);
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
        let mut elsewhere = srv(Agent::Claude, "g", ScopeKind::Local, json!({"command":"y"}));
        elsewhere.applies_here = false;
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
