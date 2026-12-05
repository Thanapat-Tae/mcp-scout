//! Assembles reports from the resolved configuration and renders them for humans.
//!
//! [`scan`] produces the internal [`Scan`] (one resolution per agent, see `agents::resolve`);
//! every public artefact — [`Report`], [`Diagnosis`], resource listings and all text — is
//! derived from it through `public.rs`, so the same boundary applies to every channel.

use crate::checks::{Env, check_server};
use crate::drift::{analyze, scope_label};
use crate::model::*;
use crate::paths::Context;
use crate::procs::ResourceReport;
use crate::public::{
    self, Labels, PublicExcluded, PublicFinding, PublicResources, PublicServer, PublicSource,
    PublicTree,
};
use crate::{agents, procs};
use serde::Serialize;
use std::fmt::Write;

/// Internal result of one scan. Never serialized.
pub struct Scan {
    pub scans: Vec<AgentScan>,
    pub findings: Vec<Finding>,
    pub labels: Labels,
}

impl Scan {
    pub fn servers(&self) -> impl Iterator<Item = &Server> {
        self.scans.iter().flat_map(|s| s.servers.iter())
    }
}

pub fn scan(ctx: &Context, env: &Env, which: &[Agent]) -> Scan {
    let scans: Vec<AgentScan> = which
        .iter()
        .map(|a| match a {
            Agent::Claude => agents::claude::discover(ctx),
            Agent::Codex => agents::codex::discover(ctx),
        })
        .collect();
    let mut findings: Vec<Finding> = vec![];
    for s in &scans {
        findings.extend(s.findings.iter().cloned());
        // Definition hygiene applies to every non-excluded definition in the inventory.
        for srv in s.servers.iter().filter(|x| x.state != State::Excluded) {
            findings.extend(check_server(srv, ctx, env));
        }
        for srv in s.effective().filter(|x| x.state == State::Unknown) {
            findings.push(
                Finding::info(
                    Status::Unknown,
                    "state-unknown",
                    srv.state_reason
                        .unwrap_or("load state could not be determined"),
                )
                .for_server(srv),
            );
        }
    }
    findings.extend(analyze(&scans.iter().collect::<Vec<_>>()));
    findings.sort_by_key(|f| (f.severity, f.status));

    let mut names: Vec<&str> = vec![];
    let mut plugins: Vec<&str> = vec![];
    for s in &scans {
        for srv in &s.servers {
            names.push(&srv.name);
            if srv.scope.kind == ScopeKind::Plugin
                && let Some(p) = &srv.scope.path
            {
                plugins.push(p);
            }
        }
        plugins.extend(s.excluded.iter().map(|e| e.item.as_str()));
    }
    for f in &findings {
        names.extend(f.server.as_deref());
        names.extend(f.related.as_ref().map(|r| r.1.as_str()));
    }
    let labels = Labels::build(names.into_iter(), plugins.into_iter());
    Scan {
        scans,
        findings,
        labels,
    }
}

#[derive(Serialize, Debug)]
pub struct AgentInfo {
    pub agent: Agent,
    pub present: bool,
    pub sources: Vec<PublicSource>,
}

#[derive(Serialize, Debug, Default)]
pub struct Summary {
    /// Effective definitions by state (one per name per agent).
    pub servers_active: usize,
    pub servers_excluded: usize,
    pub servers_unknown: usize,
    /// All definitions found, including shadowed and other-project ones.
    pub definitions: usize,
    pub verified: usize,
    pub warnings: usize,
    pub unknown: usize,
}

#[derive(Serialize, Debug)]
pub struct Report {
    pub schema_version: u32,
    pub agents: Vec<AgentInfo>,
    /// The effective configuration for the scanned directory.
    pub servers: Vec<PublicServer>,
    /// Every definition found, with its role.
    pub inventory: Vec<PublicServer>,
    pub excluded: Vec<PublicExcluded>,
    pub findings: Vec<PublicFinding>,
    pub summary: Summary,
}

impl Scan {
    pub fn report(&self) -> Report {
        let l = &self.labels;
        let mut summary = Summary::default();
        for s in self.servers() {
            summary.definitions += 1;
            if s.is_effective() {
                match s.state {
                    State::Active => summary.servers_active += 1,
                    State::Excluded => summary.servers_excluded += 1,
                    State::Unknown => summary.servers_unknown += 1,
                }
            }
        }
        for f in self
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Problem)
        {
            match f.status {
                Status::Verified => summary.verified += 1,
                Status::Warning => summary.warnings += 1,
                Status::Unknown => summary.unknown += 1,
            }
        }
        Report {
            schema_version: 2,
            agents: self
                .scans
                .iter()
                .map(|s| AgentInfo {
                    agent: s.agent,
                    present: s.present,
                    sources: s
                        .sources
                        .iter()
                        .map(|x| PublicSource {
                            kind: x.kind,
                            found: x.found,
                        })
                        .collect(),
                })
                .collect(),
            servers: self
                .servers()
                .filter(|s| s.is_effective())
                .map(|s| public::server(s, l))
                .collect(),
            inventory: self.servers().map(|s| public::server(s, l)).collect(),
            excluded: self
                .scans
                .iter()
                .flat_map(|s| s.excluded.iter())
                .map(|e| public::excluded(e, l))
                .collect(),
            findings: self
                .findings
                .iter()
                .map(|f| public::finding(f, l))
                .collect(),
            summary,
        }
    }
}

#[derive(Serialize, Debug)]
pub struct Diagnosis {
    pub name: String,
    /// The definitions that are in effect for the scanned directory.
    pub effective: Vec<PublicServer>,
    /// Every definition with this name, with its role.
    pub definitions: Vec<PublicServer>,
    pub findings: Vec<PublicFinding>,
    pub processes: Vec<PublicTree>,
}

/// Looks a server up by its public label (case-insensitive); `None` = no such server.
pub fn diagnose(scan: &Scan, label: &str, res: &ResourceReport) -> Option<Diagnosis> {
    let raw = scan.labels.lookup(label);
    let mine = |n: &str| raw.contains(&n);
    let defs: Vec<&Server> = scan.servers().filter(|s| mine(&s.name)).collect();
    if defs.is_empty() {
        return None;
    }
    let l = &scan.labels;
    Some(Diagnosis {
        name: l.server(&defs[0].name),
        effective: defs
            .iter()
            .filter(|s| s.is_effective())
            .map(|s| public::server(s, l))
            .collect(),
        definitions: defs.iter().map(|s| public::server(s, l)).collect(),
        findings: scan
            .findings
            .iter()
            .filter(|f| {
                f.server.as_deref().is_some_and(mine)
                    || f.related.as_ref().is_some_and(|r| mine(&r.1))
            })
            .map(|f| public::finding(f, l))
            .collect(),
        processes: res
            .trees
            .iter()
            .filter(|t| t.servers.iter().any(|s| mine(&s.name)))
            .map(|t| public::tree(t, l))
            .collect(),
    })
}

pub fn similar_names(scan: &Scan, label: &str) -> Vec<String> {
    let n = label.to_lowercase();
    let mut v: Vec<String> = scan
        .labels
        .all_server_labels()
        .filter(|s| {
            let s = s.to_lowercase();
            !n.is_empty() && (s.contains(&n) || n.contains(&s))
        })
        .cloned()
        .collect();
    v.sort();
    v.dedup();
    v
}

pub fn resources(scan: &Scan) -> anyhow::Result<ResourceReport> {
    let servers: Vec<Server> = scan.servers().cloned().collect();
    Ok(procs::classify(
        &procs::snapshot()?,
        &servers,
        std::process::id(),
    ))
}

pub fn public_resources(scan: &Scan, r: &ResourceReport) -> PublicResources {
    public::resources(r, &scan.labels)
}

// ---------- human rendering (public types only) ----------

fn tag(s: Status) -> &'static str {
    match s {
        Status::Verified => "VERIFIED",
        Status::Warning => "WARNING ",
        Status::Unknown => "UNKNOWN ",
    }
}

fn launch_text(s: &PublicServer) -> String {
    if let Some(e) = &s.endpoint {
        let scheme = match e.scheme {
            public::Scheme::Http => "http",
            public::Scheme::Https => "https",
            public::Scheme::Other => "other-scheme",
        };
        return format!(
            "{scheme} endpoint ({})",
            if e.loopback { "loopback" } else { "remote" }
        );
    }
    match &s.launch {
        Some(l) => {
            let prog = l.program.unwrap_or(match l.program_kind {
                public::ProgramKind::Bare => "program on PATH",
                public::ProgramKind::Absolute => "program by absolute path",
                public::ProgramKind::Relative => "program by relative path",
                public::ProgramKind::Template => "program via variable",
                public::ProgramKind::Network => "program on a network path",
            });
            format!("{prog} + {} arg(s)", l.arguments)
        }
        None => "no launch command".into(),
    }
}

fn finding_line(f: &PublicFinding) -> String {
    let who = match (&f.agent, &f.server) {
        (Some(a), Some(s)) => format!("[{}/{s}] ", a.label()),
        (Some(a), None) => format!("[{}] ", a.label()),
        (None, Some(s)) => format!("[{s}] "),
        _ => String::new(),
    };
    let rel = f
        .related
        .as_ref()
        .map(|r| format!(" (related: {}/{})", r.agent.label(), r.name))
        .unwrap_or_default();
    format!(
        "{} {}{}{} ({})",
        tag(f.status),
        who,
        f.message.as_str(),
        rel,
        f.code
    )
}

fn scope_text(s: &PublicServer) -> String {
    match &s.plugin {
        Some(p) => format!("plugin:{p}"),
        None => scope_label(s.scope).to_string(),
    }
}

pub fn render_scan(r: &Report) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "mcp-scout scan");
    for a in &r.agents {
        let mine: Vec<&PublicServer> = r.servers.iter().filter(|s| s.agent == a.agent).collect();
        if !a.present {
            let _ = writeln!(o, "\n{}: not found on this machine", a.agent.label());
            continue;
        }
        let active = mine.iter().filter(|s| s.state == State::Active).count();
        let _ = writeln!(
            o,
            "\n{}: {} active, {} excluded/unknown",
            a.agent.label(),
            active,
            mine.len() - active
        );
        for s in &mine {
            let mark = match s.state {
                State::Active => " ",
                State::Excluded => "x",
                State::Unknown => "?",
            };
            let _ = writeln!(
                o,
                " {mark} {:<22} {:<18} {}",
                s.name,
                scope_text(s),
                launch_text(s)
            );
            if let Some(why) = s.state_reason {
                let _ = writeln!(o, "      ↳ {why}");
            }
        }
        let other = r
            .inventory
            .iter()
            .filter(|s| s.agent == a.agent && s.role != Role::Effective)
            .count();
        if other > 0 {
            let _ = writeln!(
                o,
                "   + {other} other definition(s) not in effect here (shadowed or other projects; see --json inventory)"
            );
        }
    }
    let _ = writeln!(
        o,
        "\nFindings: {} verified, {} warnings, {} unknown",
        r.summary.verified, r.summary.warnings, r.summary.unknown
    );
    for f in r
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Problem)
    {
        let _ = writeln!(o, "  {}", finding_line(f));
    }
    let infos: Vec<&PublicFinding> = r
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Info)
        .collect();
    if !infos.is_empty() {
        let _ = writeln!(o, "\nNotes");
        let dups: Vec<&str> = infos
            .iter()
            .filter(|f| f.code == "intentional-duplicate")
            .filter_map(|f| f.server.as_deref())
            .collect();
        if !dups.is_empty() {
            let _ = writeln!(
                o,
                "  VERIFIED identical in both agents (expected duplication): {}",
                dups.join(", ")
            );
        }
        for f in infos.iter().filter(|f| f.code != "intentional-duplicate") {
            let _ = writeln!(o, "  {}", finding_line(f));
        }
    }
    if !r.excluded.is_empty() {
        let _ = writeln!(o, "\nExcluded from the effective configuration");
        for e in &r.excluded {
            let _ = writeln!(
                o,
                "  {} · {}: {}",
                e.agent.label(),
                e.item,
                e.reason.as_str()
            );
        }
    }
    o
}

fn role_text(r: Role) -> &'static str {
    match r {
        Role::Effective => "effective",
        Role::Shadowed => "shadowed",
        Role::Inapplicable => "other project",
    }
}

pub fn render_diagnosis(d: &Diagnosis) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "mcp-scout diagnose {}", d.name);
    for s in &d.definitions {
        let _ = writeln!(
            o,
            "\n{} · {} · {} · {:?} · {:?}",
            s.agent.label(),
            scope_text(s),
            role_text(s.role),
            s.transport,
            s.state
        );
        let _ = writeln!(o, "  launch:  {}", launch_text(s));
        if s.env_vars > 0 {
            let _ = writeln!(
                o,
                "  env:     {} variable(s) (names and values hidden)",
                s.env_vars
            );
        }
        if s.headers > 0 {
            let _ = writeln!(
                o,
                "  headers: {} header(s) (names and values hidden)",
                s.headers
            );
        }
        if let Some(w) = s.state_reason {
            let _ = writeln!(o, "  state:   {w}");
        }
    }
    let _ = writeln!(o, "\nFindings");
    if d.findings.is_empty() {
        let _ = writeln!(o, "  none");
    }
    for f in &d.findings {
        let _ = writeln!(o, "  {}", finding_line(f));
    }
    let _ = writeln!(o, "\nRunning processes");
    if d.processes.is_empty() {
        let _ = writeln!(
            o,
            "  none matched (not running, or command line unreadable)"
        );
    }
    for t in &d.processes {
        let _ = writeln!(o, "  {}", tree_line(t));
    }
    o
}

fn tree_line(t: &PublicTree) -> String {
    let name = if t.servers.is_empty() {
        "(unconfigured)".to_string()
    } else {
        t.servers
            .iter()
            .map(|s| s.name.clone())
            .collect::<Vec<_>>()
            .join("|")
    };
    format!(
        "{} {:<20} pid {:<6} {:>2} procs {:>7.0} MB {:>6.1}% cpu  up {:<7} {}",
        tag(t.confidence).trim_end().chars().next().unwrap(),
        name,
        t.pid,
        t.processes,
        t.rss_mb,
        t.cpu_percent,
        fmt_age(t.uptime_secs),
        t.owner.map_or("no agent ancestor", |a| a.label())
    )
}

pub fn render_resources(r: &PublicResources) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "mcp-scout resources  ({} MCP process tree(s), {:.0} MB total)",
        r.trees.len(),
        r.total_rss_mb
    );
    if r.trees.is_empty() {
        let _ = writeln!(o, "  no MCP server processes found");
    }
    for t in &r.trees {
        let _ = writeln!(o, "  {}", tree_line(t));
    }
    if !r.findings.is_empty() {
        let _ = writeln!(o, "\nFindings");
        for f in &r.findings {
            let _ = writeln!(o, "  {}", finding_line(f));
        }
    }
    let _ = writeln!(
        o,
        "\n  V = matched one configured server, W = heuristic match, U = ambiguous match"
    );
    o
}

fn fmt_age(s: u64) -> String {
    match s {
        0..=59 => format!("{s}s"),
        60..=3599 => format!("{}m", s / 60),
        3600..=86399 => format!("{}h{}m", s / 3600, s % 3600 / 60),
        _ => format!("{}d", s / 86400),
    }
}
