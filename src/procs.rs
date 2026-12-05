//! Running-process inspection. Read-only: reads the OS process table, never touches processes.
//!
//! Matching uses raw launch data internally (exact tokens or path-segment-bounded paths,
//! never substrings). Everything printed is allowlist-rendered (`public.rs`).
//!
//! Scope of matching (documented): every non-disabled definition takes part regardless of
//! whether its scope applies to the scanned directory, because a process may have been
//! started from another project. Disabled definitions are used only to raise the
//! "running although disabled" warning, and only when no active definition shares the name.

use crate::checks::{canonical_program, launch};
use crate::drift::{identity, signature, strip_version};
use crate::model::*;
use crate::paths::{looks_absolute, norm};
use crate::public::{public_launch, public_name};
use regex::Regex;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::LazyLock;

#[derive(Clone, Debug)]
pub struct RawProc {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub name: String,
    pub cmd: Vec<String>,
    pub rss: u64,
    pub cpu: f32,
    pub run_secs: u64,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct ServerRef {
    pub agent: Agent,
    pub name: String,
}

/// One MCP server process tree (launcher wrappers + the real server).
#[derive(Serialize, Debug, Clone)]
pub struct McpTree {
    pub pid: u32,
    pub name: String,
    pub processes: usize,
    pub rss_mb: f64,
    pub cpu_percent: f32,
    pub uptime_secs: u64,
    pub confidence: Status,
    pub servers: Vec<ServerRef>,
    pub owner: Option<String>,
    pub command_line: String,
}

#[derive(Serialize, Debug)]
pub struct ResourceReport {
    pub trees: Vec<McpTree>,
    pub total_rss_mb: f64,
    pub findings: Vec<Finding>,
}

const RUNTIMES: &[&str] = &[
    "node", "npx", "python", "pythonw", "python3", "py", "uv", "uvx", "deno", "bun", "bunx",
    "dotnet", "java", "cmd",
];
/// Exact program names (after removing the directory and `.exe`) of the agent hosts.
const AGENT_HOSTS: &[(&str, &str)] = &[("claude", "Claude Code"), ("codex", "OpenAI Codex")];
const HEAVY_BYTES: u64 = 1 << 30;

static LOOKS_MCP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)modelcontextprotocol|(^|[\\/\s@._=-])mcp([\\/\s@._-]|\.exe|$)|mcp[-_]server|[-_]mcp\b").unwrap()
});

pub fn snapshot() -> anyhow::Result<Vec<RawProc>> {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};
    let mut sys = System::new().map_err(|e| anyhow::anyhow!("process table unavailable: {e}"))?;
    let kind = ProcessRefreshKind::everything();
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    Ok(sys
        .processes()
        .values()
        .map(|p| RawProc {
            pid: p.pid().as_u32(),
            ppid: p.parent().map(|x| x.as_u32()),
            name: p.name().to_string_lossy().into_owned(),
            cmd: p
                .cmd()
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect(),
            rss: p.memory(),
            cpu: p.cpu_usage(),
            run_secs: p.run_time(),
        })
        .collect())
}

/// Tokens a process must show to count as this server (raw, internal).
struct Matcher {
    server: ServerRef,
    /// Distinguishing thing (package, script path or non-generic program).
    identity: String,
    /// Every argument (strict match).
    args: Vec<String>,
}

/// Substitutes the plugin-root template the agent would substitute at launch.
fn with_plugin_root(s: &Server) -> Server {
    let mut s = s.clone();
    if let Some(root) = s.plugin_root.clone() {
        let sub = |t: &str| {
            ["${CLAUDE_PLUGIN_ROOT}", "${CODEX_PLUGIN_ROOT}"]
                .iter()
                .fold(t.to_string(), |acc, k| acc.replace(k, &root))
        };
        s.raw.command = s.raw.command.as_deref().map(sub);
        s.raw.args = s.raw.args.iter().map(|a| sub(a)).collect();
    }
    s
}

fn matcher(s: &Server) -> Option<Matcher> {
    if s.transport != Transport::Stdio {
        return None;
    }
    let s = &with_plugin_root(s);
    let l = launch(s)?;
    let id = identity(&signature(s))?;
    let mut args: Vec<String> = l
        .args
        .iter()
        .filter(|a| !a.starts_with("${"))
        .map(|a| norm_tok(a))
        .collect();
    let prog = canonical_program(&l.program);
    if !args.contains(&prog) {
        args.push(prog);
    }
    Some(Matcher {
        server: ServerRef {
            agent: s.agent,
            name: s.name.clone(),
        },
        identity: norm_tok(&id),
        args,
    })
}

fn norm_tok(s: &str) -> String {
    if looks_absolute(s) {
        norm(s)
    } else {
        s.to_lowercase()
    }
}

fn strip_ext(t: &str) -> &str {
    for ext in [".exe", ".cmd", ".bat", ".ps1", ".com"] {
        if let Some(s) = t.strip_suffix(ext) {
            return s;
        }
    }
    t
}

/// `needle` appears in `t` as whole path segment(s): never as a substring of a name.
fn segment_bounded(t: &str, needle: &str) -> bool {
    let (t, n) = (t.replace('/', "\\"), needle.replace('/', "\\"));
    t != n
        && (t.ends_with(&format!("\\{n}"))
            || t.contains(&format!("\\{n}\\"))
            || t.starts_with(&format!("{n}\\")))
}

/// Process tokens: every argument plus the executable base name, normalized.
fn proc_tokens(p: &RawProc) -> Vec<String> {
    let mut t: Vec<String> = p.cmd.iter().map(|a| norm_tok(a)).collect();
    t.push(canonical_program(&p.name));
    t
}

fn match_level(m: &Matcher, toks: &[String]) -> Option<Status> {
    let exact = toks
        .iter()
        .any(|t| t == &m.identity || strip_ext(t) == m.identity || strip_version(t) == m.identity);
    let seg = !exact && toks.iter().any(|t| segment_bounded(t, &m.identity));
    if !exact && !seg {
        return None;
    }
    let strict = m
        .args
        .iter()
        .all(|a| toks.iter().any(|t| t == a || segment_bounded(t, a)));
    // A path that merely ends with the identity (e.g. a package inside node_modules) is
    // weaker evidence than the identity itself.
    Some(if exact && strict {
        Status::Verified
    } else {
        Status::Warning
    })
}

fn command_line(p: &RawProc) -> String {
    let s = match p.cmd.split_first() {
        Some((prog, rest)) => public_launch(prog, rest),
        None => public_name(&p.name),
    };
    if s.chars().count() > 160 {
        format!("{}…", s.chars().take(160).collect::<String>())
    } else {
        s
    }
}

pub fn host_of(name: &str) -> Option<&'static str> {
    let c = canonical_program(name);
    AGENT_HOSTS.iter().find(|(h, _)| *h == c).map(|(_, l)| *l)
}

pub fn classify(raw: &[RawProc], servers: &[Server], self_pid: u32) -> ResourceReport {
    let by_pid: HashMap<u32, &RawProc> = raw.iter().map(|p| (p.pid, p)).collect();
    let matchers: Vec<Matcher> = servers.iter().filter_map(matcher).collect();
    let disabled: HashSet<(Agent, &str)> = servers
        .iter()
        .filter(|s| s.state == State::Excluded)
        .map(|s| (s.agent, s.name.as_str()))
        .collect();
    let active: HashSet<(Agent, &str)> = servers
        .iter()
        .filter(|s| s.state == State::Active)
        .map(|s| (s.agent, s.name.as_str()))
        .collect();

    let owner_of = |pid: u32| -> Option<String> {
        let mut cur = by_pid.get(&pid)?.ppid;
        let mut hops = 0;
        while let Some(pp) = cur {
            let p = by_pid.get(&pp)?;
            if let Some(o) = host_of(&p.name) {
                return Some(o.to_string());
            }
            cur = p.ppid;
            hops += 1;
            if hops > 32 {
                break;
            }
        }
        None
    };

    // 1. classify each process
    let mut matched: HashMap<u32, (Status, Vec<ServerRef>)> = HashMap::new();
    let mut unreadable = 0usize;
    for p in raw {
        if p.pid == self_pid
            || host_of(&p.name).is_some()
            || canonical_program(&p.name) == "mcp-scout"
        {
            continue;
        }
        let runtime = RUNTIMES.contains(&canonical_program(&p.name).as_str());
        if p.cmd.is_empty() {
            if runtime {
                unreadable += 1;
            }
            continue;
        }
        let toks = proc_tokens(p);
        let mut hits: Vec<(Status, ServerRef)> = matchers
            .iter()
            .filter_map(|m| match_level(m, &toks).map(|l| (l, m.server.clone())))
            .collect();
        if hits.is_empty() {
            if (runtime || canonical_program(&p.name).contains("mcp"))
                && LOOKS_MCP.is_match(&p.cmd.join(" "))
            {
                matched.insert(p.pid, (Status::Warning, vec![]));
            }
            continue;
        }
        let best = hits.iter().map(|(l, _)| *l).min().unwrap();
        hits.retain(|(l, _)| *l == best);
        let mut refs: Vec<ServerRef> = vec![];
        for (_, r) in hits {
            if !refs.contains(&r) {
                refs.push(r);
            }
        }
        matched.insert(p.pid, (best, refs));
    }

    // Tree boundaries. The server a process belongs to is its own match, or (when it matched
    // nothing) that of the nearest matched ancestor below an agent host.
    let eff_refs = |pid: u32| -> Vec<ServerRef> {
        let mut cur = Some(pid);
        let mut hops = 0;
        while let Some(c) = cur {
            if let Some((_, r)) = matched.get(&c)
                && !r.is_empty()
            {
                return r.clone();
            }
            match by_pid.get(&c) {
                Some(p) if hops < 32 && (c == pid || host_of(&p.name).is_none()) => cur = p.ppid,
                _ => break,
            }
            hops += 1;
        }
        vec![]
    };
    // A child joins its parent's tree unless it is an agent host, this tool, or a process
    // matched to a different server.
    let absorbs = |parent: u32, child: u32| -> bool {
        let Some(c) = by_pid.get(&child) else {
            return false;
        };
        if child == self_pid
            || host_of(&c.name).is_some()
            || canonical_program(&c.name) == "mcp-scout"
        {
            return false;
        }
        match matched.get(&child) {
            Some((_, cr)) if !cr.is_empty() => {
                let pr = eff_refs(parent);
                !pr.is_empty() && cr.iter().any(|r| pr.contains(r))
            }
            _ => true,
        }
    };

    // 2. close over descendants (launcher wrappers, helpers)
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for p in raw {
        if let Some(pp) = p.ppid {
            children.entry(pp).or_default().push(p.pid);
        }
    }
    let mut members: HashSet<u32> = matched.keys().copied().collect();
    let mut stack: Vec<u32> = members.iter().copied().collect();
    while let Some(x) = stack.pop() {
        for &c in children.get(&x).into_iter().flatten() {
            if absorbs(x, c) && members.insert(c) {
                stack.push(c);
            }
        }
    }

    // 3. one tree per root
    let mut trees = vec![];
    for &pid in &members {
        let p = by_pid[&pid];
        if p.ppid
            .is_some_and(|pp| members.contains(&pp) && absorbs(pp, pid))
        {
            continue;
        }
        let mut group = vec![pid];
        let mut i = 0;
        while i < group.len() {
            for &c in children.get(&group[i]).into_iter().flatten() {
                if members.contains(&c) && absorbs(group[i], c) && !group.contains(&c) {
                    group.push(c);
                }
            }
            i += 1;
        }
        // Keep only the strongest evidence in the tree, then prefer the config of the
        // agent that actually owns the process.
        let owner = owner_of(pid);
        let best = group
            .iter()
            .filter_map(|g| matched.get(g))
            .filter(|(_, s)| !s.is_empty())
            .map(|(l, _)| *l)
            .min();
        let mut refs: Vec<ServerRef> = vec![];
        for (l, s) in group.iter().filter_map(|g| matched.get(g)) {
            if Some(*l) != best {
                continue;
            }
            for r in s {
                if !refs.contains(r) {
                    refs.push(r.clone());
                }
            }
        }
        if let Some(o) = &owner {
            refs.retain(|r| r.agent.label() == o);
        }
        let conf = if refs.is_empty() {
            Status::Warning
        } else {
            best.unwrap_or(Status::Warning)
        };
        trees.push(McpTree {
            pid,
            name: public_name(&p.name),
            processes: group.len(),
            rss_mb: group.iter().map(|g| by_pid[g].rss).sum::<u64>() as f64 / 1048576.0,
            cpu_percent: group.iter().map(|g| by_pid[g].cpu).sum(),
            uptime_secs: p.run_secs,
            confidence: conf,
            servers: refs,
            owner,
            command_line: command_line(p),
        });
    }
    trees.sort_by(|a, b| b.rss_mb.total_cmp(&a.rss_mb).then(a.pid.cmp(&b.pid)));

    // 4. findings
    let mut findings = vec![];
    if unreadable > 0 {
        findings.push(Finding::info(Status::Unknown, "cmdline-unreadable", format!("{unreadable} runtime process(es) had unreadable command lines (other user or elevated); they could not be classified")));
    }
    let mut instances: BTreeMap<(Agent, String), usize> = BTreeMap::new();
    for t in &trees {
        for s in &t.servers {
            *instances.entry((s.agent, s.name.clone())).or_default() += 1;
        }
        let label = t
            .servers
            .first()
            .map(|s| s.name.clone())
            .unwrap_or_else(|| t.name.clone());
        if t.rss_mb * 1048576.0 >= HEAVY_BYTES as f64 {
            findings.push(Finding::problem(
                Status::Verified,
                "heavy-process",
                format!("`{label}` (pid {}) tree uses {:.0} MB", t.pid, t.rss_mb),
            ));
        }
        for s in &t.servers {
            let key = (s.agent, s.name.as_str());
            if disabled.contains(&key) && !active.contains(&key) {
                findings.push(Finding::problem(Status::Warning, "running-but-disabled", format!("`{}` ({}) is running although its config marks it disabled/excluded (pid {})", s.name, s.agent.label(), t.pid)));
            }
        }
        if t.owner.is_none() {
            findings.push(Finding::problem(Status::Warning, "no-agent-ancestor", format!("`{label}` (pid {}) has no running Claude/Codex ancestor; it may be orphaned (or its launcher exited)", t.pid)));
        }
        if t.servers.is_empty() {
            findings.push(Finding::problem(
                Status::Warning,
                "unconfigured-mcp-process",
                format!(
                    "pid {} looks like an MCP server but matches no configured server",
                    t.pid
                ),
            ));
        }
    }
    for ((agent, name), n) in instances {
        if n > 1 {
            findings.push(Finding::info(
                Status::Verified,
                "multiple-instances",
                format!("`{name}` ({}) is running {n} times", agent.label()),
            ));
        }
    }
    let total = trees.iter().map(|t| t.rss_mb).sum();
    ResourceReport {
        trees,
        total_rss_mb: total,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::parse_server;
    use serde_json::json;

    fn p(pid: u32, ppid: u32, name: &str, cmd: &[&str], mb: u64) -> RawProc {
        RawProc {
            pid,
            ppid: Some(ppid),
            name: name.into(),
            cmd: cmd.iter().map(|s| s.to_string()).collect(),
            rss: mb << 20,
            cpu: 1.0,
            run_secs: 60,
        }
    }
    fn srv(name: &str, v: serde_json::Value) -> Server {
        parse_server(
            Agent::Claude,
            name,
            Scope {
                kind: ScopeKind::User,
                path: None,
            },
            "f",
            &v,
        )
    }

    #[test]
    fn groups_wrapper_tree_and_attributes_owner() {
        let servers = vec![srv(
            "fs",
            json!({"command":"cmd","args":["/c","npx","-y","@m/server-filesystem","C:\\data"]}),
        )];
        let raw = vec![
            p(1, 0, "claude.exe", &["claude"], 300),
            p(
                2,
                1,
                "cmd.exe",
                &["cmd", "/c", "npx", "-y", "@m/server-filesystem", "C:\\data"],
                4,
            ),
            p(
                3,
                2,
                "node.exe",
                &[
                    "node",
                    "C:\\x\\npx-cli.js",
                    "-y",
                    "@m/server-filesystem",
                    "C:\\data",
                ],
                60,
            ),
            p(
                4,
                3,
                "node.exe",
                &[
                    "node",
                    "C:\\cache\\node_modules\\@m\\server-filesystem\\dist\\index.js",
                    "C:\\data",
                ],
                90,
            ),
            p(5, 1, "node.exe", &["node", "other.js"], 50),
        ];
        let r = classify(&raw, &servers, 999);
        assert_eq!(r.trees.len(), 1);
        let t = &r.trees[0];
        assert_eq!(t.processes, 3);
        assert_eq!(t.confidence, Status::Verified);
        assert_eq!(t.owner.as_deref(), Some("Claude Code"));
        assert_eq!(t.servers[0].name, "fs");
        assert!((t.rss_mb - 154.0).abs() < 0.1);
    }

    #[test]
    fn unrelated_runtimes_are_not_flagged() {
        let servers = vec![srv(
            "fs",
            json!({"command":"npx","args":["-y","@m/server-filesystem"]}),
        )];
        let raw = vec![
            p(
                2,
                1,
                "node.exe",
                &["node", "vite.js", "--port", "3000"],
                200,
            ),
            p(3, 1, "python.exe", &["python", "app.py"], 30),
        ];
        assert!(classify(&raw, &servers, 999).trees.is_empty());
    }

    #[test]
    fn unconfigured_mcp_lookalike_is_warning_and_orphan_flagged() {
        let raw = vec![p(
            7,
            0,
            "node.exe",
            &["node", "C:\\x\\mcp-server\\index.js"],
            40,
        )];
        let r = classify(&raw, &[], 999);
        assert_eq!(r.trees.len(), 1);
        assert_eq!(r.trees[0].confidence, Status::Warning);
        let codes: Vec<_> = r.findings.iter().map(|f| f.code.as_str()).collect();
        assert!(
            codes.contains(&"unconfigured-mcp-process") && codes.contains(&"no-agent-ancestor")
        );
    }

    #[test]
    fn process_command_lines_expose_no_values() {
        let servers = vec![srv("g", json!({"command":"mytool","args":["serve"]}))];
        let raw = vec![p(
            2,
            0,
            "mytool.exe",
            &[
                "mytool",
                "serve",
                "--api-key",
                "SECRET-VALUE-123",
                "--token=abc",
                "--x",
                "-DASHVALUE",
            ],
            10,
        )];
        let j = serde_json::to_string(&classify(&raw, &servers, 999)).unwrap();
        assert!(
            !j.contains("SECRET-VALUE") && !j.contains("abc\"") && !j.contains("DASHVALUE"),
            "{j}"
        );
    }

    #[test]
    fn plugin_root_template_is_resolved_for_matching() {
        let mut s = srv(
            "hackerone",
            json!({"command":"python3","args":["${CLAUDE_PLUGIN_ROOT}/mcp/h/server.py"]}),
        );
        s.plugin_root = Some(r"C:\Users\u\.claude\plugins\cache\m\p\2.1.0".into());
        let raw = vec![
            p(1, 0, "claude.exe", &["claude"], 1),
            p(
                2,
                1,
                "python3.exe",
                &[
                    "python3",
                    "C:/Users/u/.claude/plugins/cache/m/p/2.1.0/mcp/h/server.py",
                ],
                30,
            ),
        ];
        let r = classify(&raw, &[s], 999);
        assert_eq!(r.trees.len(), 1);
        assert_eq!(r.trees[0].servers[0].name, "hackerone");
        assert_eq!(r.trees[0].confidence, Status::Verified);
    }

    #[test]
    fn owner_agent_config_wins_over_same_named_other_agent() {
        let mk = |a: Agent, ctx: &str| {
            parse_server(
                a,
                "serena",
                Scope {
                    kind: ScopeKind::User,
                    path: None,
                },
                "f",
                &json!({"command":"serena","args":["start", format!("--context={ctx}")]}),
            )
        };
        let servers = vec![mk(Agent::Claude, "claude-code"), mk(Agent::Codex, "codex")];
        let raw = vec![
            p(1, 0, "codex.exe", &["codex"], 1),
            p(
                2,
                1,
                "serena.exe",
                &["serena", "start", "--context=codex"],
                30,
            ),
        ];
        let r = classify(&raw, &servers, 999);
        assert_eq!(r.trees[0].servers.len(), 1);
        assert_eq!(r.trees[0].servers[0].agent, Agent::Codex);
    }

    #[test]
    fn duplicate_instances_reported() {
        let servers = vec![srv(
            "s",
            json!({"command":"serena","args":["start-mcp-server"]}),
        )];
        let raw = vec![
            p(2, 0, "serena.exe", &["serena", "start-mcp-server"], 10),
            p(3, 0, "serena.exe", &["serena", "start-mcp-server"], 10),
        ];
        assert!(
            classify(&raw, &servers, 999)
                .findings
                .iter()
                .any(|f| f.code == "multiple-instances")
        );
    }

    #[test]
    fn identity_matching_is_exact_or_segment_bounded() {
        assert!(segment_bounded("c:\\a\\x-mcp.js", "x-mcp.js"));
        assert!(!segment_bounded("test-x-mcp.js.bak", "x-mcp.js"));
        assert!(!segment_bounded("c:\\a\\test-x-mcp.js", "x-mcp.js"));
        assert_eq!(host_of("codex-backup.exe"), None);
        assert_eq!(host_of("Codex.exe"), Some("OpenAI Codex"));
    }
}
