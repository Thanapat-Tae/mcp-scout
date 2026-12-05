//! Running-process inspection. Read-only: reads the OS process table, never touches processes.
//!
//! Matching (raw data, internal only):
//! * Candidates are the *effective* definitions from `agents::resolve` (one per name).
//! * Parent links are trusted only when the parent started no later than the child (a reused
//!   pid is newer than the children of its predecessor). The owning agent (nearest
//!   `claude`/`codex` ancestor over trusted links) is resolved first; when known, only that
//!   agent's definitions are candidates.
//! * `verified` needs the exact launch: the same program (by name, or by full path when the
//!   configuration gives one) and the same arguments in the same order (`--flag=value` equals
//!   `--flag value`; `cmd /c` wrappers are unwrapped on both sides), started under the
//!   server's own agent. Anything less (the server's package, script or program merely
//!   appearing, or no agent ancestor) is a `warning`.
//! * If the strongest evidence names more than one server, the attribution is `unknown`.
//!
//! Nothing raw is serialized: `public.rs` renders process trees from closed vocabulary,
//! numbers and server labels only.

use crate::checks::{canonical_program, launch, launch_parts};
use crate::drift::{identity, signature, strip_version};
use crate::model::*;
use crate::paths::{looks_absolute, norm};
use regex::Regex;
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

#[derive(Debug, Clone, PartialEq)]
pub struct ServerRef {
    pub agent: Agent,
    pub name: String,
}

/// One MCP server process tree (launcher wrappers + the real server). Internal.
#[derive(Debug, Clone)]
pub struct McpTree {
    pub pid: u32,
    /// Raw executable name of the root process.
    pub name: String,
    pub processes: usize,
    pub rss_mb: f64,
    pub cpu_percent: f32,
    pub uptime_secs: u64,
    pub confidence: Status,
    pub servers: Vec<ServerRef>,
    pub owner: Option<Agent>,
}

#[derive(Debug)]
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
const AGENT_HOSTS: &[(&str, Agent)] = &[("claude", Agent::Claude), ("codex", Agent::Codex)];
const HEAVY_BYTES: u64 = 1 << 30;

static LOOKS_MCP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)modelcontextprotocol|(^|[\\/\s@._=-])mcp([\\/\s@._-]|\.exe|$)|mcp[-_]server|[-_]mcp\b").unwrap()
});

pub fn snapshot() -> anyhow::Result<Vec<RawProc>> {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};
    let mut sys = System::new().map_err(|_| anyhow::anyhow!("the process table is unavailable"))?;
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

/// Matches any value for an argument only known at launch (an unresolved template).
const ANY: &str = "\u{0}any";

/// What a process must show to count as this server (raw, internal).
struct Matcher {
    server: ServerRef,
    state: State,
    /// Distinguishing thing (package, script path or non-generic program), normalised.
    identity: String,
    /// The program itself is the identity (compare against argv[0]).
    program_identity: bool,
    /// Configured program (after `cmd /c` unwrapping) and its exact-launch arguments
    /// (`launch_tokens`). Only these decide `verified`; `identity` is a heuristic.
    program: String,
    args: Vec<String>,
    /// What actually runs is not fixed by the configuration: it contains an unresolved
    /// environment template or passes through a shell. Such a match is at most a `warning`.
    unresolved: bool,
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
        s.command = s.command.as_deref().map(sub);
        s.args = s.args.iter().map(|a| sub(a)).collect();
    }
    s
}

fn norm_tok(s: &str) -> String {
    if looks_absolute(s) {
        norm(s)
    } else {
        s.to_lowercase()
    }
}

/// Exact-launch tokens: `--flag=value` split into `--flag`, `value`; absolute paths compared
/// as paths (Windows paths are case-insensitive); every other flag name and value verbatim.
/// With `templates`, a part containing a template (filled in at launch) matches any value.
fn launch_tokens(args: &[String], templates: bool) -> Vec<String> {
    let mut out = vec![];
    for a in args {
        let parts = match a.split_once('=') {
            Some((f, v)) if f.starts_with('-') => vec![f, v],
            _ => vec![a.as_str()],
        };
        for t in parts {
            out.push(if templates && is_template(t) {
                ANY.to_string()
            } else if looks_absolute(t) {
                norm(t)
            } else {
                t.to_string()
            });
        }
    }
    out
}

/// An environment template left for launch time: `${VAR}` / `${VAR:-default}` (agent syntax)
/// or `%VAR%` (cmd syntax).
fn is_template(t: &str) -> bool {
    let parts: Vec<&str> = t.split('%').collect();
    t.contains("${")
        || (parts.len() >= 3
            && parts[1..parts.len() - 1]
                .iter()
                .any(|v| !v.is_empty() && !v.contains(char::is_whitespace)))
}

/// Shells that evaluate their command line (variable expansion, delayed `!VAR!` expansion,
/// quoting) before anything else runs.
const SHELLS: [&str; 5] = ["cmd", "powershell", "pwsh", "bash", "sh"];

/// The program is a shell, or a batch file (which `cmd.exe` runs, expanding its command line).
/// What such a launch finally executes cannot be established from command lines alone, and
/// no shell is interpreted here.
fn shell_mediated(program: &str) -> bool {
    let l = program.to_ascii_lowercase();
    SHELLS.contains(&canonical_program(program).as_str())
        || l.ends_with(".bat")
        || l.ends_with(".cmd")
}

/// Heuristic tokens (case-folded) with `--flag=value` split into `--flag`, `value`.
fn split_pairs(args: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out = vec![];
    for a in args {
        match a.split_once('=') {
            Some((f, v)) if f.starts_with('-') => {
                out.push(f.to_string());
                out.push(norm_tok(v));
            }
            _ => out.push(a),
        }
    }
    out
}

fn matcher(s: &Server) -> Option<Matcher> {
    if s.transport != Transport::Stdio {
        return None;
    }
    let s = &with_plugin_root(s);
    let l = launch(s)?;
    let sig = signature(s);
    let id = identity(&sig)?;
    let program_identity = !crate::drift::is_generic(&sig.base);
    let args = launch_tokens(&l.args, true);
    let unresolved = s.command.as_deref().is_some_and(shell_mediated)
        || shell_mediated(&l.program)
        || is_template(&l.program)
        || l.args.iter().any(|a| is_template(a));
    Some(Matcher {
        server: ServerRef {
            agent: s.agent,
            name: s.name.clone(),
        },
        state: s.state,
        identity: norm_tok(&id),
        program_identity,
        program: l.program,
        args,
        unresolved,
    })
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

/// Process argv, normalised, `--flag=value` split.
fn proc_tokens(p: &RawProc) -> Vec<String> {
    split_pairs(p.cmd.iter().map(|a| norm_tok(a)))
}

/// The running program is exactly the configured one. An absolute path names one file; a
/// relative path must appear as configured; a bare name may run from any directory. The
/// extension is part of the name and is never added or swapped: which file Windows resolves
/// an extension-less name to depends on `PATHEXT` and directory contents a passive scan does
/// not see, so that resolution is not evidence. Names compare case-insensitively, as Windows
/// file names do.
fn same_program(configured: &str, running: &str) -> bool {
    let (want, have) = if looks_absolute(configured) {
        (norm(configured), norm(running))
    } else if configured.contains(['\\', '/']) {
        let rel = |s: &str| s.replace('/', "\\").to_lowercase();
        (rel(configured), rel(running))
    } else {
        let base = running.rsplit(['\\', '/']).next().unwrap_or(running);
        (configured.to_lowercase(), base.to_lowercase())
    };
    have == want
}

/// The process runs exactly the configured launch.
fn exact_launch(m: &Matcher, p: &RawProc) -> bool {
    let Some((prog, args)) = p.cmd.split_first() else {
        return false;
    };
    let Some(l) = launch_parts(prog.clone(), args.to_vec()) else {
        return false;
    };
    let have = launch_tokens(&l.args, false);
    same_program(&m.program, &l.program)
        && have.len() == m.args.len()
        && m.args.iter().zip(&have).all(|(w, t)| w == ANY || w == t)
}

/// `verified` only for the exact, fully resolved, direct launch under the server's own agent;
/// a `warning` when a template stands in for part of it, a shell sits between the agent and the
/// program (configured, or seen as the process image or argv[0]), or the server's identity
/// merely appears in the command line.
fn match_level(m: &Matcher, p: &RawProc, toks: &[String], owner: Option<Agent>) -> Option<Status> {
    if exact_launch(m, p) {
        let via_shell = shell_mediated(&p.name) || p.cmd.first().is_some_and(|a| shell_mediated(a));
        return Some(
            if owner == Some(m.server.agent) && !m.unresolved && !via_shell {
                Status::Verified
            } else {
                Status::Warning
            },
        );
    }
    toks.iter()
        .enumerate()
        .any(|(i, t)| {
            let exact = if i == 0 && m.program_identity {
                canonical_program(t) == m.identity || strip_ext(t) == m.identity
            } else {
                t == &m.identity || strip_ext(t) == m.identity || strip_version(t) == m.identity
            };
            exact || segment_bounded(t, &m.identity)
        })
        .then_some(Status::Warning)
}

pub fn host_of(name: &str) -> Option<Agent> {
    let c = canonical_program(name);
    AGENT_HOSTS.iter().find(|(h, _)| *h == c).map(|(_, a)| *a)
}

pub fn classify(raw: &[RawProc], servers: &[Server], self_pid: u32) -> ResourceReport {
    let by_pid: HashMap<u32, &RawProc> = raw.iter().map(|p| (p.pid, p)).collect();
    // Parent links whose parent is not older than the child are not trusted (pid reuse).
    let parent: HashMap<u32, u32> = raw
        .iter()
        .filter_map(|p| {
            let pp = p.ppid?;
            (by_pid.get(&pp)?.run_secs >= p.run_secs).then_some((p.pid, pp))
        })
        .collect();
    let matchers: Vec<Matcher> = servers
        .iter()
        .filter(|s| s.is_effective())
        .filter_map(matcher)
        .collect();

    let owner_of = |pid: u32| -> Option<Agent> {
        let mut cur = parent.get(&pid).copied();
        let mut hops = 0;
        while let Some(pp) = cur {
            let p = by_pid.get(&pp)?;
            if let Some(o) = host_of(&p.name) {
                return Some(o);
            }
            cur = parent.get(&pp).copied();
            hops += 1;
            if hops > 32 {
                break;
            }
        }
        None
    };

    // 1. classify each process: owner first, then rank only that agent's candidates.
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
        let owner = owner_of(p.pid);
        let toks = proc_tokens(p);
        let mut hits: Vec<(Status, ServerRef)> = matchers
            .iter()
            .filter(|m| owner.is_none_or(|o| m.server.agent == o))
            .filter_map(|m| match_level(m, p, &toks, owner).map(|l| (l, m.server.clone())))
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
                Some(p) if hops < 32 && (c == pid || host_of(&p.name).is_none()) => {
                    cur = parent.get(&c).copied()
                }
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
    for (&c, &pp) in &parent {
        children.entry(pp).or_default().push(c);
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
        if parent
            .get(&pid)
            .is_some_and(|&pp| members.contains(&pp) && absorbs(pp, pid))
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
        let conf = match (refs.len(), best) {
            (0, _) | (_, None) => Status::Warning,
            (1, Some(b)) => b,
            _ => Status::Unknown,
        };
        trees.push(McpTree {
            pid,
            name: p.name.clone(),
            processes: group.len(),
            rss_mb: group.iter().map(|g| by_pid[g].rss).sum::<u64>() as f64 / 1048576.0,
            cpu_percent: group.iter().map(|g| by_pid[g].cpu).sum(),
            uptime_secs: p.run_secs,
            confidence: conf,
            servers: refs,
            owner: owner_of(pid),
        });
    }
    trees.sort_by(|a, b| b.rss_mb.total_cmp(&a.rss_mb).then(a.pid.cmp(&b.pid)));

    // 4. findings (attributed only when the attribution is unambiguous)
    let state_of: HashMap<(Agent, &str), Vec<State>> =
        matchers.iter().fold(HashMap::new(), |mut m, x| {
            m.entry((x.server.agent, x.server.name.as_str()))
                .or_default()
                .push(x.state);
            m
        });
    let mut findings = vec![];
    if unreadable > 0 {
        findings.push(Finding::info(
            Status::Unknown,
            "cmdline-unreadable",
            Msg::new("{} runtime process(es) had unreadable command lines (other user or elevated); they could not be classified").arg(unreadable),
        ));
    }
    let mut instances: BTreeMap<(Agent, String), usize> = BTreeMap::new();
    for t in &trees {
        let sole = (t.servers.len() == 1).then(|| &t.servers[0]);
        let attach = |f: Finding| match sole {
            Some(s) => f.for_name(s.agent, &s.name),
            None => f,
        };
        if let Some(s) = sole {
            *instances.entry((s.agent, s.name.clone())).or_default() += 1;
            let st = state_of.get(&(s.agent, s.name.as_str()));
            if st.is_some_and(|v| v.contains(&State::Excluded) && !v.contains(&State::Active)) {
                findings.push(attach(Finding::problem(
                    Status::Warning,
                    "running-but-disabled",
                    Msg::new("a process (pid {}) matches this server although its configuration excludes it").arg(t.pid),
                )));
            }
        }
        if t.rss_mb * 1048576.0 >= HEAVY_BYTES as f64 {
            findings.push(attach(Finding::problem(
                Status::Verified,
                "heavy-process",
                Msg::new("process tree (pid {}) uses {} MB")
                    .arg(t.pid)
                    .arg(t.rss_mb),
            )));
        }
        if t.owner.is_none() {
            findings.push(attach(Finding::problem(
                Status::Warning,
                "no-agent-ancestor",
                Msg::new("process tree (pid {}) has no running Claude/Codex ancestor; it may be orphaned (or its launcher exited)").arg(t.pid),
            )));
        }
        if t.servers.is_empty() {
            findings.push(Finding::problem(
                Status::Warning,
                "unconfigured-mcp-process",
                Msg::new("pid {} looks like an MCP server but matches no configured server")
                    .arg(t.pid),
            ));
        } else if t.confidence == Status::Unknown {
            findings.push(Finding::problem(
                Status::Unknown,
                "ambiguous-process-match",
                Msg::new("pid {} matches more than one configured server equally well; attribution unknown").arg(t.pid),
            ));
        }
    }
    for ((agent, name), n) in instances {
        if n > 1 {
            findings.push(
                Finding::info(
                    Status::Verified,
                    "multiple-instances",
                    Msg::new("running {} times").arg(n),
                )
                .for_name(agent, &name),
            );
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
            SourceKind::Unspecified,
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
        // Grouped and attributed, but launched through cmd.exe: at most a warning.
        assert_eq!(t.confidence, Status::Warning);
        assert_eq!(t.owner, Some(Agent::Claude));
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
        let codes: Vec<_> = r.findings.iter().map(|f| f.code).collect();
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
        let r = classify(&raw, &servers, 999);
        let j = format!(
            "{}{}",
            serde_json::to_string(&crate::public::resources(
                &r,
                &crate::public::Labels::default()
            ))
            .unwrap(),
            crate::report::render_resources(&crate::public::resources(
                &r,
                &crate::public::Labels::default()
            ))
        );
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
                SourceKind::Unspecified,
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
        assert_eq!(host_of("Codex.exe"), Some(Agent::Codex));
    }
}
