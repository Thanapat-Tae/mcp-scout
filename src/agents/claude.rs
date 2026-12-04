//! Claude Code adapter.
//!
//! Sources (all read-only): `~/.claude.json` (user + per-project "local" servers and
//! `.mcp.json` approvals), `~/.claude/settings.json` + project settings
//! (enabled plugins, denied servers), `~/.claude/plugins/installed_plugins.json`
//! (the install path that is actually live), `.mcp.json` in the cwd ancestry,
//! and the managed policy file.

use super::{plugin_servers, read_json};
use crate::model::*;
use crate::parse::{parse_server, servers_in};
use crate::paths::{Context, is_under, norm};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

pub fn discover(ctx: &Context) -> AgentScan {
    let mut scan = AgentScan::new(Agent::Claude);
    let claude_dir = ctx.home.join(".claude");
    let state = read_json(&ctx.home.join(".claude.json"), &mut scan);
    scan.present = state.is_some() || claude_dir.is_dir();

    // Settings: user, then project, then project-local (later wins).
    let mut enabled: BTreeMap<String, bool> = BTreeMap::new();
    let mut denied: Vec<String> = vec![];
    let settings_files = [
        claude_dir.join("settings.json"),
        ctx.cwd.join(".claude").join("settings.json"),
        ctx.cwd.join(".claude").join("settings.local.json"),
    ];
    for f in &settings_files {
        let Some(s) = read_json(f, &mut scan) else {
            continue;
        };
        if let Some(m) = s.get("enabledPlugins").and_then(|v| v.as_object()) {
            for (k, v) in m {
                enabled.insert(k.clone(), v.as_bool().unwrap_or(false));
            }
        }
        if let Some(a) = s.get("deniedMcpServers").and_then(|v| v.as_array()) {
            denied.extend(
                a.iter()
                    .filter_map(|d| d.get("serverName")?.as_str().map(String::from)),
            );
        }
    }

    let mut servers: Vec<Server> = vec![];
    let src_state = ctx.home.join(".claude.json").display().to_string();

    if let Some(st) = &state {
        for (name, def) in servers_in(
            &serde_json::json!({ "mcpServers": st.get("mcpServers").cloned().unwrap_or(Value::Null) }),
        ) {
            servers.push(parse_server(
                Agent::Claude,
                &name,
                Scope {
                    kind: ScopeKind::User,
                    path: None,
                },
                &src_state,
                def,
            ));
        }
        if let Some(projects) = st.get("projects").and_then(|p| p.as_object()) {
            for (key, p) in projects {
                for (name, def) in servers_in(
                    &serde_json::json!({ "mcpServers": p.get("mcpServers").cloned().unwrap_or(Value::Null) }),
                ) {
                    let mut s = parse_server(
                        Agent::Claude,
                        &name,
                        Scope {
                            kind: ScopeKind::Local,
                            path: Some(key.clone()),
                        },
                        &src_state,
                        def,
                    );
                    s.applies_here = is_under(&ctx.cwd.display().to_string(), key);
                    if p.get("disabledMcpServers")
                        .and_then(|d| d.as_array())
                        .is_some_and(|d| d.iter().any(|x| x.as_str() == Some(&name)))
                    {
                        s.state = State::Excluded;
                        s.state_reason = Some("disabled for this project".into());
                    }
                    servers.push(s);
                }
            }
        }
    }

    // Project `.mcp.json`: cwd and ancestors. Needs per-project approval.
    let mut dir = Some(ctx.cwd.as_path());
    while let Some(d) = dir {
        let f = d.join(".mcp.json");
        if let Some(v) = read_json(&f, &mut scan) {
            let key = d.display().to_string();
            let approval = state.as_ref().and_then(|st| {
                let projects = st.get("projects")?.as_object()?;
                projects
                    .iter()
                    .find(|(k, _)| norm(k) == norm(&key))
                    .map(|(_, v)| v.clone())
            });
            for (name, def) in servers_in(&v) {
                let mut s = parse_server(
                    Agent::Claude,
                    &name,
                    Scope {
                        kind: ScopeKind::Project,
                        path: Some(key.clone()),
                    },
                    &f.display().to_string(),
                    def,
                );
                let listed = |field: &str| {
                    approval
                        .as_ref()
                        .and_then(|a| a.get(field)?.as_array())
                        .is_some_and(|l| l.iter().any(|x| x.as_str() == Some(&name)))
                };
                let all = approval
                    .as_ref()
                    .and_then(|a| a.get("enableAllProjectMcpServers")?.as_bool())
                    == Some(true);
                if listed("disabledMcpjsonServers") {
                    s.state = State::Excluded;
                    s.state_reason = Some("rejected in project approval list".into());
                } else if !(all || listed("enabledMcpjsonServers")) && s.state == State::Active {
                    s.state = State::Unknown;
                    s.state_reason =
                        Some("project .mcp.json server has no recorded approval".into());
                }
                servers.push(s);
            }
        }
        dir = d.parent();
    }

    // Managed policy file.
    if let Some(pd) = &ctx.program_data {
        let f = pd.join("ClaudeCode").join("managed-mcp.json");
        if let Some(v) = read_json(&f, &mut scan) {
            for (name, def) in servers_in(&v) {
                servers.push(parse_server(
                    Agent::Claude,
                    &name,
                    Scope {
                        kind: ScopeKind::Managed,
                        path: None,
                    },
                    &f.display().to_string(),
                    def,
                ));
            }
        }
    }

    plugins(ctx, &claude_dir, &enabled, &mut servers, &mut scan);

    // Policy denials apply to every scope.
    for s in &mut servers {
        if denied.iter().any(|d| d == &s.name) && s.state != State::Excluded {
            s.state = State::Excluded;
            s.state_reason = Some("denied by deniedMcpServers in settings".into());
        }
    }
    scan.servers = servers;
    scan
}

fn plugins(
    ctx: &Context,
    claude_dir: &Path,
    enabled: &BTreeMap<String, bool>,
    servers: &mut Vec<Server>,
    scan: &mut AgentScan,
) {
    let Some(installed) = read_json(
        &claude_dir.join("plugins").join("installed_plugins.json"),
        scan,
    ) else {
        return;
    };
    let Some(map) = installed.get("plugins").and_then(|p| p.as_object()) else {
        return;
    };
    let cwd = ctx.cwd.display().to_string();
    for (id, entries) in map {
        let Some(entries) = entries.as_array() else {
            continue;
        };
        let (name, marketplace) = id.split_once('@').unwrap_or((id, ""));
        // Entries scoped to another project do not apply here.
        let live: Vec<&Value> = entries
            .iter()
            .filter(|e| match e.get("projectPath").and_then(|p| p.as_str()) {
                Some(p) => is_under(&cwd, p),
                None => true,
            })
            .collect();
        let live_path = live
            .last()
            .and_then(|e| e.get("installPath")?.as_str())
            .map(String::from);

        // Cache versions that are not the recorded install path are obsolete.
        let cache = claude_dir
            .join("plugins")
            .join("cache")
            .join(marketplace)
            .join(name);
        if let (Ok(rd), Some(lp)) = (std::fs::read_dir(&cache), &live_path) {
            let mut old: Vec<String> = rd
                .flatten()
                .filter(|e| e.path().is_dir() && norm(&e.path().display().to_string()) != norm(lp))
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            if !old.is_empty() {
                old.sort();
                scan.excluded.push(ExcludedItem {
                    agent: Agent::Claude,
                    item: id.clone(),
                    reason: obsolete_reason(&old),
                });
            }
        }

        if enabled.get(id) != Some(&true) {
            scan.excluded.push(ExcludedItem {
                agent: Agent::Claude,
                item: id.clone(),
                reason: "plugin disabled or not enabled in settings".into(),
            });
            continue;
        }
        let Some(lp) = live_path else { continue };
        let dir = Path::new(&lp);
        if !dir.is_dir() {
            scan.findings.push(
                Finding::problem(
                    Status::Verified,
                    "plugin-install-missing",
                    format!("enabled plugin {id} points at a missing install path"),
                )
                .for_agent(Agent::Claude),
            );
            continue;
        }
        servers.extend(plugin_servers(
            Agent::Claude,
            id,
            dir,
            ".claude-plugin/plugin.json",
            scan,
        ));
    }
}

fn obsolete_reason(old: &[String]) -> String {
    if old.len() <= 3 {
        format!(
            "obsolete plugin cache version(s) not loaded: {}",
            old.join(", ")
        )
    } else {
        format!(
            "{} obsolete plugin cache versions not loaded (e.g. {} … {})",
            old.len(),
            old[0],
            old[old.len() - 1]
        )
    }
}
