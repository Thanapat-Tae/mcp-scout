//! OpenAI Codex adapter.
//!
//! Sources (read-only): `~/.codex/config.toml` (`[mcp_servers.*]`, `[plugins.*]`,
//! trusted `[projects.*]`), `<trusted project>/.codex/config.toml`, and the
//! plugin cache `~/.codex/plugins/cache/<marketplace>/<plugin>/<version>/`.

use super::plugin_servers;
use crate::model::*;
use crate::parse::{parse_server, servers_in};
use crate::paths::Context;
use serde_json::Value;
use std::path::{Path, PathBuf};

fn read_toml(path: &Path, scan: &mut AgentScan) -> Option<Value> {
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
        .and_then(|t| {
            toml::from_str::<toml::Value>(&t).map_err(|e| format!("invalid TOML ({})", e.message()))
        })
        .and_then(|t| serde_json::to_value(t).map_err(|e| e.to_string()));
    match parsed {
        Ok(v) => Some(v),
        Err(why) => {
            scan.findings.push(
                Finding::problem(
                    Status::Unknown,
                    "unreadable-config",
                    format!("could not read {}: {why}", path.display()),
                )
                .for_agent(Agent::Codex),
            );
            None
        }
    }
}

pub fn discover(ctx: &Context) -> AgentScan {
    let mut scan = AgentScan::new(Agent::Codex);
    let codex_dir = ctx.home.join(".codex");
    let cfg_path = codex_dir.join("config.toml");
    let cfg = read_toml(&cfg_path, &mut scan);
    scan.present = cfg.is_some() || codex_dir.is_dir();
    let Some(cfg) = cfg else { return scan };

    let mut servers = vec![];
    for (name, def) in servers_in(
        &serde_json::json!({ "mcp_servers": cfg.get("mcp_servers").cloned().unwrap_or(Value::Null) }),
    ) {
        servers.push(parse_server(
            Agent::Codex,
            &name,
            Scope {
                kind: ScopeKind::User,
                path: None,
            },
            &cfg_path.display().to_string(),
            def,
        ));
    }

    // Project-level config only applies to projects marked trusted.
    if let Some(projects) = cfg.get("projects").and_then(|p| p.as_object()) {
        for (key, p) in projects {
            if p.get("trust_level").and_then(|t| t.as_str()) != Some("trusted") {
                continue;
            }
            let root = PathBuf::from(key.trim_start_matches("\\\\?\\"));
            let f = root.join(".codex").join("config.toml");
            if let Some(v) = read_toml(&f, &mut scan) {
                for (name, def) in servers_in(
                    &serde_json::json!({ "mcp_servers": v.get("mcp_servers").cloned().unwrap_or(Value::Null) }),
                ) {
                    let mut s = parse_server(
                        Agent::Codex,
                        &name,
                        Scope {
                            kind: ScopeKind::Project,
                            path: Some(root.display().to_string()),
                        },
                        &f.display().to_string(),
                        def,
                    );
                    s.applies_here = crate::paths::is_under(
                        &ctx.cwd.display().to_string(),
                        &root.display().to_string(),
                    );
                    servers.push(s);
                }
            }
        }
    }

    // Plugins: only enabled ones load; of several cached versions we can only guess.
    if let Some(plugins) = cfg.get("plugins").and_then(|p| p.as_object()) {
        let cache = codex_dir.join("plugins").join("cache");
        for (id, p) in plugins {
            let (name, marketplace) = id.split_once('@').unwrap_or((id, ""));
            if p.get("enabled").and_then(|e| e.as_bool()) != Some(true) {
                scan.excluded.push(ExcludedItem {
                    agent: Agent::Codex,
                    item: id.clone(),
                    reason: "plugin disabled".into(),
                });
                continue;
            }
            let base = cache.join(marketplace).join(name);
            let Ok(rd) = std::fs::read_dir(&base) else {
                continue;
            };
            let mut versions: Vec<(std::time::SystemTime, PathBuf)> = rd
                .flatten()
                .filter(|e| e.path().is_dir())
                .map(|e| {
                    (
                        e.metadata()
                            .and_then(|m| m.modified())
                            .unwrap_or(std::time::UNIX_EPOCH),
                        e.path(),
                    )
                })
                .collect();
            versions.sort();
            let Some((_, newest)) = versions.pop() else {
                continue;
            };
            if !versions.is_empty() {
                let old: Vec<String> = versions
                    .iter()
                    .map(|(_, p)| p.file_name().unwrap().to_string_lossy().into_owned())
                    .collect();
                scan.excluded.push(ExcludedItem {
                    agent: Agent::Codex,
                    item: id.clone(),
                    reason: format!(
                        "older cached version(s) assumed obsolete: {}",
                        old.join(", ")
                    ),
                });
                scan.findings.push(
                    Finding::info(Status::Unknown, "plugin-version-ambiguous", format!("{id}: {} cached versions; Codex's active one is not recorded, assumed newest ({})", versions.len() + 1, newest.file_name().unwrap().to_string_lossy()))
                        .for_agent(Agent::Codex),
                );
            }
            servers.extend(plugin_servers(
                Agent::Codex,
                id,
                &newest,
                ".codex-plugin/plugin.json",
                &mut scan,
            ));
        }
    }
    scan.servers = servers;
    scan
}
