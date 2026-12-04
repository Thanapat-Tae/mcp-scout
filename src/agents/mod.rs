//! Agent adapters. Each adapter reads that agent's configuration files and
//! returns the *effective* server set plus what it excluded and why.

pub mod claude;
pub mod codex;

use crate::model::{Agent, AgentScan, Finding, Scope, ScopeKind, Server, Source, Status};
use crate::parse::{parse_server, servers_in};
use serde_json::Value;
use std::path::Path;

/// Reads a JSON file, recording whether it was found and flagging parse failures.
/// Error text never includes file contents.
pub fn read_json(path: &Path, scan: &mut AgentScan) -> Option<Value> {
    let found = path.is_file();
    scan.sources.push(Source {
        path: path.display().to_string(),
        found,
    });
    if !found {
        return None;
    }
    let parsed = std::fs::read_to_string(path)
        .map_err(|e| e.kind().to_string())
        .and_then(|t| serde_json::from_str::<Value>(&t).map_err(|e| format!("invalid JSON ({e})")));
    match parsed {
        Ok(v) => Some(v),
        Err(why) => {
            scan.findings.push(
                Finding::problem(
                    Status::Unknown,
                    "unreadable-config",
                    format!("could not read {}: {why}", path.display()),
                )
                .for_agent(scan.agent),
            );
            None
        }
    }
}

/// Loads MCP servers declared by a plugin directory: `.mcp.json` and the
/// `mcpServers` entry of the plugin manifest (inline object or relative path).
pub fn plugin_servers(
    agent: Agent,
    plugin_id: &str,
    dir: &Path,
    manifest_rel: &str,
    scan: &mut AgentScan,
) -> Vec<Server> {
    let scope = || Scope {
        kind: ScopeKind::Plugin,
        path: Some(plugin_id.to_string()),
    };
    let mut out: Vec<Server> = vec![];
    let mut add = |file: &Path, v: &Value| {
        for (name, def) in servers_in(v) {
            if !out.iter().any(|s| s.name == name) {
                let mut s = parse_server(agent, &name, scope(), &file.display().to_string(), def);
                s.plugin_root = Some(dir.display().to_string());
                out.push(s);
            }
        }
    };
    let mcp = dir.join(".mcp.json");
    if let Some(v) = read_json(&mcp, scan) {
        add(&mcp, &v);
    }
    let manifest = dir.join(manifest_rel);
    if let Some(m) = read_json(&manifest, scan) {
        match m.get("mcpServers") {
            Some(Value::Object(_)) => add(
                &manifest,
                &serde_json::json!({ "mcpServers": m["mcpServers"] }),
            ),
            Some(Value::String(rel)) => {
                let f = dir.join(rel.trim_start_matches("./"));
                if let Some(v) = read_json(&f, scan) {
                    add(&f, &v);
                }
            }
            _ => {}
        }
    }
    out
}
