//! Assembles scan/diagnose reports and renders them for humans.

use crate::checks::{Env, check_server};
use crate::drift::{analyze, scope_label};
use crate::model::*;
use crate::paths::{Context, tilde};
use crate::procs::{McpTree, ResourceReport};
use crate::{agents, procs};
use serde::Serialize;
use std::fmt::Write;
use std::path::Path;

#[derive(Serialize, Debug)]
pub struct AgentInfo {
    pub agent: Agent,
    pub present: bool,
    pub sources: Vec<Source>,
}

#[derive(Serialize, Debug, Default)]
pub struct Summary {
    pub servers_active: usize,
    pub servers_excluded: usize,
    pub servers_unknown: usize,
    pub verified: usize,
    pub warnings: usize,
    pub unknown: usize,
}

#[derive(Serialize, Debug)]
pub struct Report {
    pub schema_version: u32,
    pub cwd: String,
    pub agents: Vec<AgentInfo>,
    pub servers: Vec<Server>,
    pub excluded: Vec<ExcludedItem>,
    pub findings: Vec<Finding>,
    pub summary: Summary,
}

pub fn scan(ctx: &Context, env: &Env, which: &[Agent]) -> Report {
    let mut scans: Vec<AgentScan> = which
        .iter()
        .map(|a| match a {
            Agent::Claude => agents::claude::discover(ctx),
            Agent::Codex => agents::codex::discover(ctx),
        })
        .collect();
    // One resolved effective set: drift analysis and summaries use only what is loaded
    // for this directory (active and in scope).
    for srv in scans.iter_mut().flat_map(|s| s.servers.iter_mut()) {
        srv.effective = srv.applies_here && srv.state == State::Active;
    }
    let mut findings: Vec<Finding> = vec![];
    for s in &scans {
        findings.extend(s.findings.iter().cloned());
        for srv in s.servers.iter().filter(|x| x.state != State::Excluded) {
            findings.extend(check_server(srv, ctx, env));
            if srv.state == State::Unknown {
                findings.push(
                    Finding::info(
                        Status::Unknown,
                        "state-unknown",
                        srv.state_reason.clone().unwrap_or_default(),
                    )
                    .for_server(srv),
                );
            }
        }
    }
    findings.extend(analyze(&scans.iter().collect::<Vec<_>>()));
    findings.sort_by_key(|f| (f.severity, f.status));

    let mut summary = Summary::default();
    for s in scans.iter().flat_map(|s| &s.servers) {
        match s.state {
            State::Active => summary.servers_active += 1,
            State::Excluded => summary.servers_excluded += 1,
            State::Unknown => summary.servers_unknown += 1,
        }
    }
    for f in findings.iter().filter(|f| f.severity == Severity::Problem) {
        match f.status {
            Status::Verified => summary.verified += 1,
            Status::Warning => summary.warnings += 1,
            Status::Unknown => summary.unknown += 1,
        }
    }
    Report {
        schema_version: 1,
        cwd: ctx.cwd.display().to_string(),
        agents: scans
            .iter()
            .map(|s| AgentInfo {
                agent: s.agent,
                present: s.present,
                sources: s.sources.clone(),
            })
            .collect(),
        excluded: scans.iter().flat_map(|s| s.excluded.clone()).collect(),
        servers: scans.into_iter().flat_map(|s| s.servers).collect(),
        findings,
        summary,
    }
}

#[derive(Serialize, Debug)]
pub struct Diagnosis {
    pub name: String,
    pub definitions: Vec<Server>,
    pub findings: Vec<Finding>,
    pub processes: Vec<McpTree>,
}

/// Case-insensitive name match; `None` = no such server.
pub fn diagnose(report: &Report, name: &str, resources: &ResourceReport) -> Option<Diagnosis> {
    let definitions: Vec<Server> = report
        .servers
        .iter()
        .filter(|s| s.name.eq_ignore_case(name))
        .cloned()
        .collect();
    if definitions.is_empty() {
        return None;
    }
    let canon = definitions[0].name.clone();
    let findings = report
        .findings
        .iter()
        .filter(|f| f.server.as_deref().is_some_and(|s| s.eq_ignore_case(name)))
        .cloned()
        .collect();
    let processes = resources
        .trees
        .iter()
        .filter(|t| t.servers.iter().any(|s| s.name.eq_ignore_case(name)))
        .cloned()
        .collect();
    Some(Diagnosis {
        name: canon,
        definitions,
        findings,
        processes,
    })
}

pub fn similar_names(report: &Report, name: &str) -> Vec<String> {
    let n = name.to_lowercase();
    let mut v: Vec<String> = report
        .servers
        .iter()
        .map(|s| s.name.clone())
        .filter(|s| s.to_lowercase().contains(&n) || n.contains(&s.to_lowercase()))
        .collect();
    v.sort();
    v.dedup();
    v
}

trait EqIgnoreCase {
    fn eq_ignore_case(&self, o: &str) -> bool;
}
impl EqIgnoreCase for String {
    fn eq_ignore_case(&self, o: &str) -> bool {
        self.eq_ignore_ascii_case(o)
    }
}
impl EqIgnoreCase for str {
    fn eq_ignore_case(&self, o: &str) -> bool {
        self.eq_ignore_ascii_case(o)
    }
}

// ---------- human rendering ----------

fn tag(s: Status) -> &'static str {
    match s {
        Status::Verified => "VERIFIED",
        Status::Warning => "WARNING ",
        Status::Unknown => "UNKNOWN ",
    }
}

fn launch_text(s: &Server) -> String {
    let t = match s.transport {
        Transport::Http => s.url.clone().unwrap_or_default(),
        Transport::Stdio => format!(
            "{} {}",
            s.command.clone().unwrap_or_default(),
            s.args.join(" ")
        ),
    };
    let t = t.trim().to_string();
    if t.chars().count() > 72 {
        format!("{}…", t.chars().take(71).collect::<String>())
    } else {
        t
    }
}

fn finding_line(f: &Finding) -> String {
    let who = match (&f.agent, &f.server) {
        (Some(a), Some(s)) => format!("[{}/{s}] ", a.label()),
        (Some(a), None) => format!("[{}] ", a.label()),
        (None, Some(s)) => format!("[{s}] "),
        _ => String::new(),
    };
    format!("{} {}{} ({})", tag(f.status), who, f.message, f.code)
}

pub fn render_scan(r: &Report, home: &Path) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "mcp-scout scan  (cwd: {})",
        tilde(Path::new(&r.cwd), home)
    );
    for a in &r.agents {
        let mine: Vec<&Server> = r.servers.iter().filter(|s| s.agent == a.agent).collect();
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
            let here = if s.applies_here {
                ""
            } else {
                " (other project)"
            };
            let _ = writeln!(
                o,
                " {mark} {:<22} {:<26} {}",
                s.name,
                format!("{}{here}", scope_label(s)),
                launch_text(s)
            );
            if let Some(why) = &s.state_reason {
                let _ = writeln!(o, "      ↳ {why}");
            }
        }
    }
    let problems: Vec<&Finding> = r
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Problem)
        .collect();
    let _ = writeln!(
        o,
        "\nFindings: {} verified, {} warnings, {} unknown",
        r.summary.verified, r.summary.warnings, r.summary.unknown
    );
    for f in &problems {
        let _ = writeln!(o, "  {}", finding_line(f));
    }
    let infos: Vec<&Finding> = r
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
            let _ = writeln!(o, "  {} · {}: {}", e.agent.label(), e.item, e.reason);
        }
    }
    o
}

pub fn render_diagnosis(d: &Diagnosis, home: &Path) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "mcp-scout diagnose {}", d.name);
    for s in &d.definitions {
        let _ = writeln!(
            o,
            "\n{} · {} · {:?} · {:?}",
            s.agent.label(),
            scope_label(s),
            s.transport,
            s.state
        );
        let _ = writeln!(o, "  source:  {}", tilde(Path::new(&s.source), home));
        let _ = writeln!(o, "  launch:  {}", launch_text(s));
        if !s.env_keys.is_empty() {
            let _ = writeln!(o, "  env:     {} (values hidden)", s.env_keys.join(", "));
        }
        if !s.header_keys.is_empty() {
            let _ = writeln!(o, "  headers: {} (values hidden)", s.header_keys.join(", "));
        }
        if let Some(w) = &s.state_reason {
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
        let _ = writeln!(
            o,
            "  pid {} · {} procs · {:.0} MB · {:.1}% cpu · {} · {}",
            t.pid,
            t.processes,
            t.rss_mb,
            t.cpu_percent,
            t.owner.clone().unwrap_or("no agent ancestor".into()),
            tag(t.confidence).trim()
        );
    }
    o
}

pub fn render_resources(r: &ResourceReport) -> String {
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
        let name = if t.servers.is_empty() {
            "(unconfigured)".to_string()
        } else {
            t.servers
                .iter()
                .map(|s| s.name.clone())
                .collect::<Vec<_>>()
                .join("|")
        };
        let _ = writeln!(
            o,
            "  {} {:<20} pid {:<6} {:>2} procs {:>7.0} MB {:>6.1}% cpu  up {:<7} {}",
            tag(t.confidence).trim_end().chars().next().unwrap(),
            name,
            t.pid,
            t.processes,
            t.rss_mb,
            t.cpu_percent,
            fmt_age(t.uptime_secs),
            t.owner
                .clone()
                .unwrap_or_else(|| "no agent ancestor".into())
        );
    }
    if !r.findings.is_empty() {
        let _ = writeln!(o, "\nFindings");
        for f in &r.findings {
            let _ = writeln!(o, "  {}", finding_line(f));
        }
    }
    let _ = writeln!(
        o,
        "\n  V = matched a configured server, W = heuristic match"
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

pub fn resources(servers: &[Server]) -> anyhow::Result<ResourceReport> {
    Ok(procs::classify(
        &procs::snapshot()?,
        servers,
        std::process::id(),
    ))
}
