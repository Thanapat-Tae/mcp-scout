//! Agent adapters. Each adapter reads that agent's configuration files and
//! returns the *effective* server set plus what it excluded and why.
//! All filesystem access goes through `safefs`, which refuses non-local paths.

pub mod claude;
pub mod codex;

use crate::model::{AgentScan, ExcludedItem, Finding, Scope, ScopeKind, Server, Source, Status};
use crate::parse::{def_issues, parse_server, servers_in};
use crate::public::{public_name, public_path};
use crate::safefs::{self, Kind};
use serde_json::Value;
use std::path::Path;

pub fn unknown(scan: &mut AgentScan, code: &str, msg: String) {
    scan.findings
        .push(Finding::problem(Status::Unknown, code, msg).for_agent(scan.agent));
}

pub fn skipped(scan: &mut AgentScan, what: &Path) {
    unknown(
        scan,
        "remote-path-skipped",
        format!(
            "not inspected: {} is not on a verified local fixed drive",
            public_path(&what.display().to_string())
        ),
    );
}

/// Reads a configuration file. Missing is silent; a directory, unreadable file or
/// non-local location is reported as `unknown`. Error text never includes file contents.
pub fn read_file(path: &Path, scan: &mut AgentScan) -> Option<String> {
    let shown = public_path(&path.display().to_string());
    match safefs::kind(path) {
        Err(_) => {
            scan.sources.push(Source {
                path: shown,
                found: false,
            });
            skipped(scan, path);
            None
        }
        Ok(Kind::Missing) => {
            scan.sources.push(Source {
                path: shown,
                found: false,
            });
            None
        }
        Ok(Kind::File) => {
            scan.sources.push(Source {
                path: shown.clone(),
                found: true,
            });
            match safefs::read_to_string(path) {
                Ok(Ok(t)) => Some(t),
                Ok(Err(e)) => {
                    unknown(
                        scan,
                        "unreadable-config",
                        format!("could not read {shown}: {}", e.kind()),
                    );
                    None
                }
                Err(_) => None,
            }
        }
        Ok(_) => {
            scan.sources.push(Source {
                path: shown.clone(),
                found: true,
            });
            unknown(
                scan,
                "unreadable-config",
                format!("{shown} exists but is not a regular file"),
            );
            None
        }
    }
}

pub fn read_json(path: &Path, scan: &mut AgentScan) -> Option<Value> {
    let text = read_file(path, scan)?;
    match serde_json::from_str::<Value>(&text) {
        Ok(v) => Some(v),
        Err(e) => {
            let shown = public_path(&path.display().to_string());
            unknown(
                scan,
                "unreadable-config",
                format!(
                    "could not parse {shown}: invalid JSON (line {}, column {})",
                    e.line(),
                    e.column()
                ),
            );
            None
        }
    }
}

pub fn read_toml(path: &Path, scan: &mut AgentScan) -> Option<Value> {
    let text = read_file(path, scan)?;
    match toml::from_str::<toml::Value>(&text)
        .map_err(|e| e.span().map(|s| s.start))
        .and_then(|t| serde_json::to_value(t).map_err(|_| None))
    {
        Ok(v) => Some(v),
        Err(_) => {
            let shown = public_path(&path.display().to_string());
            unknown(
                scan,
                "unreadable-config",
                format!("could not parse {shown}: invalid TOML"),
            );
            None
        }
    }
}

/// Parses every server in `v`, reporting structural problems as `unknown` instead of
/// silently dropping them.
pub fn add_servers(
    out: &mut Vec<Server>,
    scan: &mut AgentScan,
    v: &Value,
    scope: &Scope,
    source: &Path,
    applies_here: bool,
) {
    let shown = public_path(&source.display().to_string());
    match servers_in(v) {
        Err(msg) => unknown(scan, "malformed-config", format!("{shown}: {msg}")),
        Ok(list) => {
            for (name, def) in list {
                for issue in def_issues(def) {
                    unknown(
                        scan,
                        "malformed-config",
                        format!("{shown}: server `{}`: {issue}", public_name(&name)),
                    );
                }
                let mut s = parse_server(
                    scan.agent,
                    &name,
                    scope.clone(),
                    &source.display().to_string(),
                    def,
                );
                s.applies_here = applies_here;
                out.push(s);
            }
        }
    }
}

pub fn excluded(scan: &mut AgentScan, item: &str, reason: String) {
    scan.excluded.push(ExcludedItem {
        agent: scan.agent,
        item: public_name(item),
        reason,
    });
}

/// Loads MCP servers declared by a plugin directory: `.mcp.json` and the
/// `mcpServers` entry of the plugin manifest (inline object or relative path).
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
    if let Some(v) = read_json(&mcp, scan) {
        add_servers(&mut found, scan, &v, &scope, &mcp, true);
    }
    let manifest = dir.join(manifest_rel);
    if let Some(m) = read_json(&manifest, scan) {
        match m.get("mcpServers") {
            Some(Value::Object(_)) => add_servers(
                &mut found,
                scan,
                &serde_json::json!({ "mcpServers": m["mcpServers"] }),
                &scope,
                &manifest,
                true,
            ),
            Some(Value::String(rel)) => {
                let f = dir.join(rel.trim_start_matches("./"));
                if let Some(v) = read_json(&f, scan) {
                    add_servers(&mut found, scan, &v, &scope, &f, true);
                }
            }
            _ => {}
        }
    }
    let mut out: Vec<Server> = vec![];
    for mut s in found {
        if !out.iter().any(|o| o.raw.name == s.raw.name) {
            s.plugin_root = Some(dir.display().to_string());
            out.push(s);
        }
    }
    out
}
