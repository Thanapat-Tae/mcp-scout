//! The public reporting boundary. Everything that reaches stdout, stderr or JSON is one of the
//! types below, and they hold only:
//!
//! * closed vocabularies (enums, fixed `&'static str` texts, [`Msg`] templates);
//! * numbers (counts, pids, sizes);
//! * server labels: a configured server name is shown only if it is a short plain identifier
//!   that does not look like a credential; otherwise it becomes an opaque id (`server-N`)
//!   that `diagnose` accepts. Server names are the one configuration-derived string shown by
//!   design, since they are how users refer to servers;
//! * plugin labels: always opaque (`plugin-N`); plugin ids embed marketplace names.
//!
//! No command, argument, URL, path, environment/header key or value, process command line, or
//! version/directory name from configuration or the process table is ever serialized.
//! Commands are summarised as a known runtime name (closed list) plus a path *kind*; URLs as
//! scheme + loopback; credentials as the kind of field holding them.

use crate::model::*;
use crate::procs::{McpTree, ResourceReport};
use regex::Regex;
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::LazyLock;

fn re(s: &str) -> Regex {
    Regex::new(s).unwrap()
}

static SECRET_KEY: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)(token|secret|passw(or)?d|passwd|pwd|api[-_]?key|apikey|auth|bearer|credential|private[-_]?key|access[-_]?key|cookie|session|signature)",
    )
});
/// Well-known credential shapes at the start of a token or after a separator.
static TOKEN_SHAPE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)(^|[^a-z0-9])(sk-[a-z0-9_-]{8,}|sk_(live|test)_[a-z0-9]{8,}|gh[pousr]_[a-z0-9]{20,}|github_pat_[a-z0-9_]{20,}|xox[abprs]-[a-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9a-z_-]{30,}|eyJ[a-z0-9_-]{10,}\.[a-z0-9_-]{10,}\.[a-z0-9_-]{5,}|npm_[a-z0-9]{30,}|glpat-[a-z0-9_-]{15,})",
    )
});
static OPAQUE: LazyLock<Regex> = LazyLock::new(|| re(r"^[A-Za-z0-9_-]{20,}$"));
static LABEL: LazyLock<Regex> = LazyLock::new(|| re(r"^[A-Za-z0-9][A-Za-z0-9_.@:+-]{0,63}$"));

pub fn is_secret_key(name: &str) -> bool {
    SECRET_KEY.is_match(name)
}

pub fn is_env_reference(v: &str) -> bool {
    let v = v.trim();
    v.starts_with("${") || v.starts_with('$') || (v.starts_with('%') && v.ends_with('%'))
}

/// Shapes that look like credentials.
pub fn looks_secret(s: &str) -> bool {
    TOKEN_SHAPE.is_match(s)
        || (OPAQUE.is_match(s)
            && s.chars().any(|c| c.is_ascii_digit())
            && s.chars().any(|c| c.is_ascii_alphabetic()))
}

/// A configured name may be shown as-is.
pub fn is_safe_label(s: &str) -> bool {
    LABEL.is_match(s) && !looks_secret(s)
}

/// Raw server name / plugin id → public label. Names not shown get stable opaque ids,
/// numbered in sorted raw order and never colliding with a shown name.
#[derive(Default, Debug)]
pub struct Labels {
    servers: BTreeMap<String, String>,
    plugins: BTreeMap<String, String>,
}

fn assign<'a>(
    raw: impl Iterator<Item = &'a str>,
    prefix: &str,
    show: fn(&str) -> bool,
) -> BTreeMap<String, String> {
    let mut all: Vec<&str> = raw.collect();
    all.sort();
    all.dedup();
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    let shown: Vec<String> = all
        .iter()
        .filter(|n| show(n))
        .map(|n| n.to_lowercase())
        .collect();
    let mut n = 0;
    for name in all {
        let label = if show(name) {
            name.to_string()
        } else {
            loop {
                n += 1;
                let id = format!("{prefix}-{n}");
                if !shown.contains(&id) {
                    break id;
                }
            }
        };
        out.insert(name.to_string(), label);
    }
    out
}

impl Labels {
    pub fn build<'a>(
        servers: impl Iterator<Item = &'a str>,
        plugins: impl Iterator<Item = &'a str>,
    ) -> Self {
        Labels {
            servers: assign(servers, "server", is_safe_label),
            plugins: assign(plugins, "plugin", |_| false),
        }
    }
    pub fn server(&self, raw: &str) -> String {
        self.servers.get(raw).cloned().unwrap_or_else(|| {
            if is_safe_label(raw) {
                raw.to_string()
            } else {
                "server-?".into()
            }
        })
    }
    pub fn plugin(&self, raw: &str) -> String {
        self.plugins
            .get(raw)
            .cloned()
            .unwrap_or_else(|| "plugin-?".into())
    }
    /// Raw names whose label equals `label` (case-insensitive).
    pub fn lookup(&self, label: &str) -> Vec<&str> {
        self.servers
            .iter()
            .filter(|(_, l)| l.eq_ignore_ascii_case(label))
            .map(|(r, _)| r.as_str())
            .collect()
    }
    pub fn all_server_labels(&self) -> impl Iterator<Item = &String> {
        self.servers.values()
    }
}

/// Runtimes and launchers whose name may be shown (closed vocabulary).
const KNOWN_PROGRAMS: &[&str] = &[
    "node",
    "npx",
    "npm",
    "pnpm",
    "yarn",
    "bun",
    "bunx",
    "deno",
    "uv",
    "uvx",
    "pipx",
    "python",
    "python3",
    "pythonw",
    "py",
    "cmd",
    "pwsh",
    "powershell",
    "docker",
    "podman",
    "dotnet",
    "java",
];

fn known_program(p: &str) -> Option<&'static str> {
    let c = crate::checks::canonical_program(p);
    KNOWN_PROGRAMS.iter().find(|k| **k == c).copied()
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProgramKind {
    /// Name resolved through PATH.
    Bare,
    Absolute,
    Relative,
    /// Starts with an environment-variable or plugin-root template.
    Template,
    /// UNC / device path.
    Network,
}

fn program_kind(p: &str) -> ProgramKind {
    let t = p.trim();
    if t.starts_with(r"\\") || t.starts_with("//") {
        ProgramKind::Network
    } else if t.starts_with('%') || t.starts_with("${") || t.starts_with('$') {
        ProgramKind::Template
    } else if crate::paths::looks_absolute(t) {
        ProgramKind::Absolute
    } else if t.contains(['\\', '/']) {
        ProgramKind::Relative
    } else {
        ProgramKind::Bare
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct Launch {
    /// Shown only for well-known runtimes/launchers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub program: Option<&'static str>,
    pub program_kind: ProgramKind,
    pub arguments: usize,
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Scheme {
    Http,
    Https,
    Other,
}

#[derive(Serialize, Clone, Debug)]
pub struct Endpoint {
    pub scheme: Scheme,
    pub loopback: bool,
}

#[derive(Serialize, Clone, Debug)]
pub struct PublicServer {
    pub agent: Agent,
    pub name: String,
    pub scope: ScopeKind,
    /// Label of the providing plugin (plugin scope).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plugin: Option<String>,
    pub source: SourceKind,
    pub role: Role,
    pub transport: Transport,
    pub state: State,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub launch: Option<Launch>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<Endpoint>,
    pub env_vars: usize,
    pub headers: usize,
    pub inline_credentials: Vec<CredentialSite>,
}

pub fn server(s: &Server, labels: &Labels) -> PublicServer {
    PublicServer {
        agent: s.agent,
        name: labels.server(&s.name),
        scope: s.scope.kind,
        plugin: (s.scope.kind == ScopeKind::Plugin)
            .then(|| s.scope.path.as_deref().map(|p| labels.plugin(p)))
            .flatten(),
        source: s.source,
        role: s.role,
        transport: s.transport,
        state: s.state,
        state_reason: s.state_reason,
        launch: (s.transport == Transport::Stdio).then(|| Launch {
            program: s.command.as_deref().and_then(known_program),
            program_kind: s.command.as_deref().map_or(ProgramKind::Bare, program_kind),
            arguments: s.args.len(),
        }),
        endpoint: s.url.as_deref().map(|u| {
            let low = u.trim().to_ascii_lowercase();
            Endpoint {
                scheme: if low.starts_with("https://") {
                    Scheme::Https
                } else if low.starts_with("http://") {
                    Scheme::Http
                } else {
                    Scheme::Other
                },
                loopback: crate::checks::is_loopback_url(u),
            }
        }),
        env_vars: s.env_keys.len(),
        headers: s.header_keys.len(),
        inline_credentials: s.inline_credentials.clone(),
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct PublicRef {
    pub agent: Agent,
    pub name: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct PublicFinding {
    pub status: Status,
    pub severity: Severity,
    pub code: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<Agent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub related: Option<PublicRef>,
    pub message: Msg,
}

pub fn finding(f: &Finding, labels: &Labels) -> PublicFinding {
    PublicFinding {
        status: f.status,
        severity: f.severity,
        code: f.code,
        agent: f.agent,
        server: f.server.as_deref().map(|n| labels.server(n)),
        related: f.related.as_ref().map(|(a, n)| PublicRef {
            agent: *a,
            name: labels.server(n),
        }),
        message: f.message.clone(),
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct PublicExcluded {
    pub agent: Agent,
    pub item: String,
    pub reason: Msg,
}

pub fn excluded(e: &ExcludedItem, labels: &Labels) -> PublicExcluded {
    PublicExcluded {
        agent: e.agent,
        item: labels.plugin(&e.item),
        reason: e.reason.clone(),
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct PublicSource {
    pub kind: SourceKind,
    pub found: bool,
}

#[derive(Serialize, Clone, Debug)]
pub struct PublicTree {
    pub pid: u32,
    /// Shown only for well-known runtimes/launchers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub program: Option<&'static str>,
    pub processes: usize,
    pub rss_mb: f64,
    pub cpu_percent: f32,
    pub uptime_secs: u64,
    pub confidence: Status,
    pub servers: Vec<PublicRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<Agent>,
}

pub fn tree(t: &McpTree, labels: &Labels) -> PublicTree {
    PublicTree {
        pid: t.pid,
        program: known_program(&t.name),
        processes: t.processes,
        rss_mb: t.rss_mb,
        cpu_percent: t.cpu_percent,
        uptime_secs: t.uptime_secs,
        confidence: t.confidence,
        servers: t
            .servers
            .iter()
            .map(|r| PublicRef {
                agent: r.agent,
                name: labels.server(&r.name),
            })
            .collect(),
        owner: t.owner,
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct PublicResources {
    pub trees: Vec<PublicTree>,
    pub total_rss_mb: f64,
    pub findings: Vec<PublicFinding>,
}

pub fn resources(r: &ResourceReport, labels: &Labels) -> PublicResources {
    PublicResources {
        trees: r.trees.iter().map(|t| tree(t, labels)).collect(),
        total_rss_mb: r.total_rss_mb,
        findings: r.findings.iter().map(|f| finding(f, labels)).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_show_plain_names_and_hide_everything_else() {
        let l = Labels::build(
            [
                "github",
                "server-1",
                "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
                "has space",
                "C:\\path\\x",
            ]
            .into_iter(),
            ["p@m", "zz secret"].into_iter(),
        );
        assert_eq!(l.server("github"), "github");
        assert_eq!(l.server("server-1"), "server-1");
        let opaque: Vec<String> = [
            "C:\\path\\x",
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            "has space",
        ]
        .iter()
        .map(|n| l.server(n))
        .collect();
        assert_eq!(
            opaque,
            vec!["server-2", "server-3", "server-4"],
            "skips shown server-1"
        );
        assert_eq!(
            l.lookup("SERVER-3"),
            vec!["ghp_abcdefghijklmnopqrstuvwxyz0123456789"]
        );
        assert_eq!(l.plugin("p@m"), "plugin-1");
        assert_eq!(l.plugin("zz secret"), "plugin-2");
        assert_eq!(l.plugin("unregistered"), "plugin-?");
    }

    #[test]
    fn program_summary_is_closed_vocabulary() {
        assert_eq!(
            known_program(r"C:\Program Files\nodejs\node.exe"),
            Some("node")
        );
        assert_eq!(known_program(r"C:\secret\mytool.exe"), None);
        assert_eq!(program_kind(r"\\h\s\x.exe"), ProgramKind::Network);
        assert_eq!(program_kind("%X%\\a.exe"), ProgramKind::Template);
        assert_eq!(program_kind(r".\a.exe"), ProgramKind::Relative);
        assert_eq!(program_kind("npx"), ProgramKind::Bare);
    }

    #[test]
    fn credential_shapes_are_recognised() {
        assert!(looks_secret("sk_live_ABCDEFGH12345"));
        assert!(looks_secret("x-ghp_abcdefghijklmnopqrstuvwxyz0123456789"));
        assert!(!looks_secret("server-filesystem"));
    }
}
