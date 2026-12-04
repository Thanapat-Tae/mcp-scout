//! Duplicate / conflict analysis, within one agent (scope shadowing) and across agents.
//!
//! The same server configured in both agents is normal, so it is reported as Info.
//! Only a materially different launch under the same name is a conflict.

use crate::checks::{canonical_program, launch};
use crate::model::*;
use crate::paths::{looks_absolute, norm};
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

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

/// Comparable form of how a server is launched.
#[derive(Debug, PartialEq, Clone)]
pub struct Sig {
    pub transport: Transport,
    pub program: String,
    pub args: Vec<String>,
    pub url: Option<String>,
}

fn norm_arg(a: &str) -> String {
    if looks_absolute(a) || a.starts_with("~") {
        return norm(a);
    }
    // `pkg@latest` is the same request as `pkg`.
    a.strip_suffix("@latest").unwrap_or(a).to_string()
}

pub fn signature(s: &Server) -> Sig {
    match s.transport {
        Transport::Http => Sig {
            transport: Transport::Http,
            program: String::new(),
            args: vec![],
            url: s.url.clone(),
        },
        Transport::Stdio => {
            let l = launch(s);
            let (program, args) = match l {
                Some(l) => (canonical_program(&l.program), l.args),
                None => (String::new(), vec![]),
            };
            let args = args
                .iter()
                .filter(|a| !matches!(a.as_str(), "-y" | "--yes"))
                .map(|a| norm_arg(a))
                .collect();
            Sig {
                transport: Transport::Stdio,
                program,
                args,
                url: None,
            }
        }
    }
}

/// The thing being run, independent of version and flags: `(package|script|program)`.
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
    if !GENERIC.contains(&s.program.as_str()) {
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

fn describe(s: &Sig) -> String {
    match s.transport {
        Transport::Http => format!("http {}", s.url.clone().unwrap_or_default()),
        Transport::Stdio => format!("{} {}", s.program, s.args.join(" "))
            .trim()
            .to_string(),
    }
}

/// Replaces agent names so `--context=claude-code` vs `--context=codex` compare equal:
/// a per-agent flag value is an intentional variation, not drift.
fn agent_neutral(s: &Sig) -> Sig {
    static AGENT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)claude[-_ ]?code|claude|codex|openai").unwrap());
    Sig {
        args: s
            .args
            .iter()
            .map(|a| AGENT.replace_all(a, "<agent>").into_owned())
            .collect(),
        ..s.clone()
    }
}

pub fn analyze(scans: &[&AgentScan]) -> Vec<Finding> {
    let mut out = vec![];
    let live = |s: &&Server| s.state != State::Excluded;

    // Same name defined in several scopes of one agent.
    for scan in scans {
        let mut by_name: BTreeMap<&str, Vec<&Server>> = BTreeMap::new();
        for s in scan.servers.iter().filter(live) {
            by_name.entry(&s.name).or_default().push(s);
        }
        for (name, mut group) in by_name {
            // Plugin servers live in their own namespace and do not shadow.
            group.retain(|s| s.scope.kind != ScopeKind::Plugin);
            if group.len() < 2 {
                continue;
            }
            group.sort_by_key(|s| precedence(s.scope.kind));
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
            f.server = Some(name.to_string());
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
            let k = s.name.to_lowercase();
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
        } else if agent_neutral(&x) == agent_neutral(&y) {
            Finding::info(
                Status::Verified,
                "agent-specific-variant",
                format!(
                    "`{name}`: identical except for the agent name in its arguments (Claude: {} | Codex: {}); expected",
                    describe(&x),
                    describe(&y)
                ),
            )
        } else if x.transport != y.transport {
            Finding::problem(
                Status::Verified,
                "transport-conflict",
                format!(
                    "`{name}`: {} in Claude but {} in Codex",
                    describe(&x),
                    describe(&y)
                ),
            )
        } else if identity(&x).is_some() && identity(&x) == identity(&y) {
            Finding::problem(
                Status::Verified,
                "arg-drift",
                format!(
                    "`{name}`: same server, different arguments or version. Claude: {} | Codex: {}",
                    describe(&x),
                    describe(&y)
                ),
            )
        } else {
            Finding::problem(
                Status::Verified,
                "name-conflict",
                format!(
                    "`{name}` names different servers. Claude: {} | Codex: {}",
                    describe(&x),
                    describe(&y)
                ),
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
            out.push(Finding::info(Status::Verified, "alias", format!("Claude `{na}` and Codex `{nb}` run the same server ({id}) under different names")));
        }
    }

    // One-sided servers (informational; many are agent-specific by design).
    for (label, only, other, agent, other_scan) in [
        ("Claude", &ma, &mb, Agent::Claude, b),
        ("Codex", &mb, &ma, Agent::Codex, a),
    ] {
        // Plugin-provided servers on the other side still count as "configured there".
        let other_plugins: Vec<String> = other_scan
            .servers
            .iter()
            .filter(|s| s.state != State::Excluded)
            .map(|s| s.name.to_lowercase())
            .collect();
        let names: Vec<&str> = only
            .iter()
            .filter(|(k, s)| {
                !other.contains_key(*k)
                    && !other_plugins.contains(k)
                    && !ident(other).contains_key(&identity(&signature(s)).unwrap_or_default())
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

fn raw_launch(s: &Server) -> (Option<String>, Vec<String>, Vec<String>) {
    (s.command.clone(), s.args.clone(), s.header_keys.clone())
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
        parse_server(agent, name, Scope { kind, path: None }, "f", &v)
    }
    fn scan(agent: Agent, servers: Vec<Server>) -> AgentScan {
        let mut s = AgentScan::new(agent);
        s.servers = servers;
        s
    }
    fn run(c: Vec<Server>, x: Vec<Server>) -> Vec<Finding> {
        analyze(&[&scan(Agent::Claude, c), &scan(Agent::Codex, x)])
    }
    fn codes(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|x| x.code.as_str()).collect()
    }

    #[test]
    fn identical_duplication_is_info_not_conflict() {
        let d = json!({"command":"serena","args":["start-mcp-server"]});
        let f = run(
            vec![srv(Agent::Claude, "serena", ScopeKind::User, d.clone())],
            vec![srv(Agent::Codex, "serena", ScopeKind::User, d)],
        );
        let hit = f
            .iter()
            .find(|x| x.code == "intentional-duplicate")
            .expect("dup");
        assert_eq!(hit.severity, Severity::Info);
        assert!(f.iter().all(|x| x.severity == Severity::Info));
    }

    #[test]
    fn cosmetic_differences_are_not_conflicts() {
        let a = json!({"command":"cmd","args":["/c","npx","-y","@scope/pkg@latest"]});
        let b = json!({"command":"npx.cmd","args":["@scope/pkg"]});
        let f = run(
            vec![srv(Agent::Claude, "p", ScopeKind::User, a)],
            vec![srv(Agent::Codex, "P", ScopeKind::User, b)],
        );
        assert_eq!(codes(&f), vec!["equivalent-duplicate"]);
        let a = json!({"command":"C:\\Tools\\X.EXE","args":["C:/A/b.js"]});
        let b = json!({"command":"c:\\tools\\x.exe","args":["c:\\a\\B.js"]});
        let f = run(
            vec![srv(Agent::Claude, "p", ScopeKind::User, a)],
            vec![srv(Agent::Codex, "p", ScopeKind::User, b)],
        );
        assert_eq!(codes(&f), vec!["equivalent-duplicate"]);
    }

    #[test]
    fn version_pin_difference_is_arg_drift() {
        let f = run(
            vec![srv(
                Agent::Claude,
                "p",
                ScopeKind::User,
                json!({"command":"npx","args":["-y","pkg@1.0.0"]}),
            )],
            vec![srv(
                Agent::Codex,
                "p",
                ScopeKind::User,
                json!({"command":"npx","args":["-y","pkg@2.0.0"]}),
            )],
        );
        assert_eq!(codes(&f), vec!["arg-drift"]);
    }

    #[test]
    fn same_name_different_server_is_conflict() {
        let f = run(
            vec![srv(
                Agent::Claude,
                "db",
                ScopeKind::User,
                json!({"command":"npx","args":["pkg-a"]}),
            )],
            vec![srv(
                Agent::Codex,
                "db",
                ScopeKind::User,
                json!({"command":"npx","args":["pkg-b"]}),
            )],
        );
        assert_eq!(codes(&f), vec!["name-conflict"]);
    }

    #[test]
    fn transport_mismatch_and_env_names() {
        let f = run(
            vec![srv(
                Agent::Claude,
                "g",
                ScopeKind::User,
                json!({"url":"https://x.example/mcp"}),
            )],
            vec![srv(
                Agent::Codex,
                "g",
                ScopeKind::User,
                json!({"command":"x"}),
            )],
        );
        assert!(codes(&f).contains(&"transport-conflict"));
        let f = run(
            vec![srv(
                Agent::Claude,
                "g",
                ScopeKind::User,
                json!({"command":"x","env":{"A":"1"}}),
            )],
            vec![srv(
                Agent::Codex,
                "g",
                ScopeKind::User,
                json!({"command":"x","env":{"B":"1"}}),
            )],
        );
        assert!(codes(&f).contains(&"env-drift"));
    }

    #[test]
    fn differing_secret_values_reported_without_values() {
        let f = run(
            vec![srv(
                Agent::Claude,
                "g",
                ScopeKind::User,
                json!({"command":"x","env":{"K":"secretvalue-one"}}),
            )],
            vec![srv(
                Agent::Codex,
                "g",
                ScopeKind::User,
                json!({"command":"x","env":{"K":"secretvalue-two"}}),
            )],
        );
        let hit = f.iter().find(|x| x.code == "credential-differs").unwrap();
        assert!(!hit.message.contains("secretvalue"));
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
        assert!(codes(&f).contains(&"alias"));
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
    fn excluded_servers_do_not_drift() {
        let mut dead = srv(
            Agent::Codex,
            "g",
            ScopeKind::User,
            json!({"command":"other"}),
        );
        dead.state = State::Excluded;
        let f = run(
            vec![srv(
                Agent::Claude,
                "g",
                ScopeKind::User,
                json!({"command":"x"}),
            )],
            vec![dead],
        );
        assert!(!codes(&f).contains(&"name-conflict"));
    }
}
