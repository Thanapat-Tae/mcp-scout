//! Agent adapters. Each adapter reads that agent's configuration files into an inventory of
//! definitions; [`resolve`] then marks exactly one effective definition per name for the
//! scanned directory. Every consumer (checks, drift, diagnose, process matching) reads that
//! one result. All filesystem access goes through `safefs`.

pub mod claude;
pub mod codex;

use crate::model::{
    AgentScan, ExcludedItem, Finding, Msg, Role, Scope, ScopeKind, Server, Source, SourceKind,
    State, Status,
};
use crate::parse::{def_issues, parse_server, servers_in};
use crate::safefs;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

pub fn unknown(scan: &mut AgentScan, code: &'static str, msg: impl Into<Msg>) {
    scan.findings
        .push(Finding::problem(Status::Unknown, code, msg).for_agent(scan.agent));
}

pub const NOT_INSPECTED: &str = "a configured location was not inspected: it is not a plain path on a verified local fixed drive (network, removable or substituted drive, junction/symlink/reparse point, or access denied). Nothing was followed";

pub fn skipped(scan: &mut AgentScan) {
    unknown(scan, "remote-path-skipped", NOT_INSPECTED);
}

/// Reads a configuration file. Missing is silent; a directory, unreadable file or unsafe
/// location is reported as `unknown`. Messages never include paths or file contents.
pub fn read_file(path: &Path, kind: SourceKind, scan: &mut AgentScan) -> Option<String> {
    let (found, text, problem): (bool, Option<String>, Option<(&'static str, &'static str)>) =
        match safefs::read_to_string(path) {
            Err(_) => (false, None, Some(("remote-path-skipped", NOT_INSPECTED))),
            Ok(None) => (false, None, None),
            Ok(Some(Ok(t))) => (true, Some(t), None),
            Ok(Some(Err(e))) => (
                true,
                None,
                Some((
                    "unreadable-config",
                    if e.kind() == std::io::ErrorKind::InvalidData {
                        "a configuration file is not valid UTF-8 text"
                    } else {
                        "a configuration file path exists but is not a readable regular file"
                    },
                )),
            ),
        };
    scan.sources.push(Source {
        kind,
        path: path.to_path_buf(),
        found,
    });
    if let Some((code, msg)) = problem {
        unknown(scan, code, msg);
    }
    text
}

pub fn read_json(path: &Path, kind: SourceKind, scan: &mut AgentScan) -> Option<Value> {
    let text = read_file(path, kind, scan)?;
    match serde_json::from_str::<Value>(&text) {
        Ok(v) => Some(v),
        Err(e) => {
            unknown(
                scan,
                "unreadable-config",
                Msg::new("a configuration file is not valid JSON (line {}, column {})")
                    .arg(e.line())
                    .arg(e.column()),
            );
            None
        }
    }
}

pub fn read_toml(path: &Path, kind: SourceKind, scan: &mut AgentScan) -> Option<Value> {
    let text = read_file(path, kind, scan)?;
    match toml::from_str::<toml::Value>(&text)
        .ok()
        .and_then(|t| serde_json::to_value(t).ok())
    {
        Some(v) => Some(v),
        None => {
            unknown(
                scan,
                "unreadable-config",
                "a configuration file is not valid TOML",
            );
            None
        }
    }
}

/// Parses every server in `v`, reporting structural problems as `unknown`.
pub fn add_servers(
    out: &mut Vec<Server>,
    scan: &mut AgentScan,
    v: &Value,
    scope: &Scope,
    source: SourceKind,
    applies_here: bool,
) {
    match servers_in(v) {
        Err(msg) => unknown(scan, "malformed-config", msg),
        Ok(list) => {
            for (name, def) in list {
                for issue in def_issues(def) {
                    scan.findings.push(
                        Finding::problem(Status::Unknown, "malformed-config", issue)
                            .for_name(scan.agent, &name),
                    );
                }
                let mut s = parse_server(scan.agent, &name, scope.clone(), source, def);
                s.applies_here = applies_here;
                out.push(s);
            }
        }
    }
}

pub fn excluded(scan: &mut AgentScan, item: &str, reason: impl Into<Msg>) {
    scan.excluded.push(ExcludedItem {
        agent: scan.agent,
        item: item.to_string(),
        reason: reason.into(),
    });
}

/// Loads MCP servers declared by a plugin directory: `.mcp.json` and the `mcpServers` entry of
/// the plugin manifest (inline object or relative path inside the plugin).
pub fn plugin_servers(
    plugin_id: &str,
    dir: &Path,
    manifest_rel: &str,
    scan: &mut AgentScan,
) -> Vec<Server> {
    let scope = Scope {
        kind: ScopeKind::Plugin,
        path: Some(plugin_id.to_string()),
    };
    let mut found: Vec<Server> = vec![];
    let mcp = dir.join(".mcp.json");
    if let Some(v) = read_json(&mcp, SourceKind::PluginMcpJson, scan) {
        add_servers(
            &mut found,
            scan,
            &v,
            &scope,
            SourceKind::PluginMcpJson,
            true,
        );
    }
    let manifest = dir.join(manifest_rel);
    if let Some(m) = read_json(&manifest, SourceKind::PluginManifest, scan) {
        match m.get("mcpServers") {
            Some(Value::Object(_)) => add_servers(
                &mut found,
                scan,
                &serde_json::json!({ "mcpServers": m["mcpServers"] }),
                &scope,
                SourceKind::PluginManifest,
                true,
            ),
            Some(Value::String(rel)) => {
                // `safefs::plan` resolves `..` lexically; refuse anything leaving the plugin.
                let f = dir.join(rel.trim_start_matches("./"));
                if rel.split(['/', '\\']).any(|c| c == "..") {
                    skipped(scan);
                } else if let Some(v) = read_json(&f, SourceKind::PluginMcpJson, scan) {
                    add_servers(
                        &mut found,
                        scan,
                        &v,
                        &scope,
                        SourceKind::PluginMcpJson,
                        true,
                    );
                }
            }
            _ => {}
        }
    }
    let mut out: Vec<Server> = vec![];
    for mut s in found {
        if !out.iter().any(|o| o.name == s.name) {
            s.plugin_root = Some(dir.display().to_string());
            out.push(s);
        }
    }
    out
}

fn rank(k: ScopeKind) -> u8 {
    match k {
        ScopeKind::Managed => 0,
        ScopeKind::Local => 1,
        ScopeKind::Project => 2,
        ScopeKind::User => 3,
        ScopeKind::Plugin => 4,
    }
}

/// The single authoritative resolution for the scanned directory.
///
/// Among definitions that apply here, per name (plugin servers per plugin + name): a definition
/// excluded by configuration (disabled, rejected, denied) does not shadow an available one;
/// otherwise the narrowest scope wins (managed > local > project > user), and among equals the
/// one discovered first (adapters add nearer project directories first). Everything else is
/// kept as inventory with role `shadowed` or `inapplicable`.
pub fn resolve(scan: &mut AgentScan) {
    let mut best: BTreeMap<(String, String), usize> = BTreeMap::new();
    let key_of = |s: &Server| {
        let ns = if s.scope.kind == ScopeKind::Plugin {
            s.scope.path.clone().unwrap_or_default()
        } else {
            String::new()
        };
        (ns, s.name.clone())
    };
    let order = |s: &Server, i: usize| (s.state == State::Excluded, rank(s.scope.kind), i);
    for (i, s) in scan.servers.iter().enumerate() {
        if !s.applies_here {
            continue;
        }
        let k = key_of(s);
        match best.get(&k) {
            Some(&j) if order(&scan.servers[j], j) <= order(s, i) => {}
            _ => {
                best.insert(k, i);
            }
        }
    }
    let winners: Vec<usize> = best.into_values().collect();
    for (i, s) in scan.servers.iter_mut().enumerate() {
        s.role = if !s.applies_here {
            Role::Inapplicable
        } else if winners.contains(&i) {
            Role::Effective
        } else {
            Role::Shadowed
        };
    }
}
