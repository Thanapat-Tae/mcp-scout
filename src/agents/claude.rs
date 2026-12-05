//! Claude Code adapter.
//!
//! Sources (all read-only, all through `safefs`): the global state file (`~/.claude.json`, or
//! `$CLAUDE_CONFIG_DIR/.claude.json`) for user + local-scope servers; settings layers
//! (user, project, project-local, managed) for plugin enablement, MCP approvals and
//! allow/deny rules; `installed_plugins.json` (the live install path); `.mcp.json` from the
//! working directory up to the project root; and the managed policy files.
//!
//! Semantics taken from Claude Code's public documentation and NOT confirmed against the
//! running product are listed in the README ("Unsupported or uncertain semantics").

use super::{add_servers, excluded, read_json, skipped, unknown};
use crate::model::*;
use crate::paths::{Context, is_under, norm};
use crate::public::public_name;
use crate::safefs::{self, Kind};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Default)]
struct Settings {
    enabled_plugins: BTreeMap<String, bool>,
    denied: Vec<Value>,
    allowed: Option<Vec<Value>>,
    approved: Vec<String>,
    rejected: Vec<String>,
    enable_all: bool,
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(|a| a.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

impl Settings {
    /// Later layers override `enabledPlugins` and `enableAllProjectMcpServers`; list rules accumulate.
    fn absorb(&mut self, s: &Value, file: &Path, scan: &mut AgentScan) {
        if let Some(m) = s.get("enabledPlugins") {
            match m.as_object() {
                Some(m) => {
                    for (k, v) in m {
                        self.enabled_plugins
                            .insert(k.clone(), v.as_bool().unwrap_or(false));
                    }
                }
                None => unknown(
                    scan,
                    "malformed-config",
                    format!(
                        "{}: `enabledPlugins` is not an object",
                        crate::public::public_path(&file.display().to_string())
                    ),
                ),
            }
        }
        if let Some(a) = s.get("deniedMcpServers").and_then(|v| v.as_array()) {
            self.denied.extend(a.iter().cloned());
        }
        if let Some(a) = s.get("allowedMcpServers").and_then(|v| v.as_array()) {
            self.allowed
                .get_or_insert_with(Vec::new)
                .extend(a.iter().cloned());
        }
        self.approved
            .extend(strings(s.get("enabledMcpjsonServers")));
        self.rejected
            .extend(strings(s.get("disabledMcpjsonServers")));
        if let Some(b) = s
            .get("enableAllProjectMcpServers")
            .and_then(|v| v.as_bool())
        {
            self.enable_all = b;
        }
    }
}

fn glob(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.to_lowercase(), text.to_lowercase());
    let parts: Vec<&str> = p.split('*').collect();
    let mut pos = 0usize;
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        match t[pos..].find(part) {
            Some(at) if i > 0 || at == 0 || p.starts_with('*') => pos += at + part.len(),
            _ => return false,
        }
    }
    p.ends_with('*') || t.ends_with(parts.last().copied().unwrap_or(""))
}

fn rule_matches(rule: &Value, s: &Server) -> bool {
    if let Some(n) = rule.get("serverName").and_then(|v| v.as_str()) {
        return s.raw.name == n;
    }
    if let Some(cmd) = rule.get("serverCommand").and_then(|v| v.as_array()) {
        let want: Vec<&str> = cmd.iter().filter_map(|x| x.as_str()).collect();
        let have: Vec<&str> = s
            .raw
            .command
            .iter()
            .map(|c| c.as_str())
            .chain(s.raw.args.iter().map(|a| a.as_str()))
            .collect();
        return !want.is_empty() && want == have;
    }
    if let Some(u) = rule.get("serverUrl").and_then(|v| v.as_str()) {
        return s.raw.url.as_deref().is_some_and(|x| glob(u, x));
    }
    false
}

pub fn discover(ctx: &Context) -> AgentScan {
    let mut scan = AgentScan::new(Agent::Claude);
    let state = read_json(&ctx.claude_json, &mut scan);
    scan.present =
        state.is_some() || safefs::is_dir(&ctx.claude_dir) || scan.sources.iter().any(|s| s.found);
    let root = ctx.project_root();
    let cwd = ctx.cwd.display().to_string();

    // Settings layers, lowest to highest precedence.
    let mut st = Settings::default();
    let mut layers = vec![
        ctx.claude_dir.join("settings.json"),
        root.join(".claude").join("settings.json"),
        root.join(".claude").join("settings.local.json"),
    ];
    let managed_dir = ctx.program_files.as_ref().map(|p| p.join("ClaudeCode"));
    if let Some(d) = &managed_dir {
        layers.push(d.join("managed-settings.json"));
    }
    for f in &layers {
        if let Some(v) = read_json(f, &mut scan) {
            st.absorb(&v, f, &mut scan);
        }
    }

    let mut servers: Vec<Server> = vec![];
    let user_scope = Scope {
        kind: ScopeKind::User,
        path: None,
    };

    if let Some(state) = &state {
        add_servers(
            &mut servers,
            &mut scan,
            &json!({ "mcpServers": state.get("mcpServers").cloned().unwrap_or(Value::Null) }),
            &user_scope,
            &ctx.claude_json,
            true,
        );
        match state.get("projects") {
            Some(Value::Object(projects)) => {
                for (key, p) in projects {
                    let scope = Scope {
                        kind: ScopeKind::Local,
                        path: Some(key.clone()),
                    };
                    let before = servers.len();
                    add_servers(
                        &mut servers,
                        &mut scan,
                        &json!({ "mcpServers": p.get("mcpServers").cloned().unwrap_or(Value::Null) }),
                        &scope,
                        &ctx.claude_json,
                        is_under(&cwd, key),
                    );
                    let off = strings(p.get("disabledMcpServers"));
                    for s in &mut servers[before..] {
                        if off.contains(&s.raw.name) {
                            s.state = State::Excluded;
                            s.state_reason = Some("disabled for this project".into());
                        }
                    }
                    if norm(key) == norm(&root.display().to_string()) {
                        st.absorb(p, &ctx.claude_json, &mut scan);
                    }
                }
            }
            Some(Value::Null) | None => {}
            Some(_) => unknown(
                &mut scan,
                "malformed-config",
                "`projects` in the global state file is not an object".into(),
            ),
        }
    }

    // Project `.mcp.json`: working directory up to the project root.
    let mut dir = Some(ctx.cwd.as_path());
    while let Some(d) = dir {
        let f = d.join(".mcp.json");
        if let Some(v) = read_json(&f, &mut scan) {
            let scope = Scope {
                kind: ScopeKind::Project,
                path: Some(d.display().to_string()),
            };
            let before = servers.len();
            add_servers(&mut servers, &mut scan, &v, &scope, &f, true);
            for s in &mut servers[before..] {
                if st.rejected.contains(&s.raw.name) {
                    s.state = State::Excluded;
                    s.state_reason = Some("rejected in project approval list".into());
                } else if !(st.enable_all || st.approved.contains(&s.raw.name))
                    && s.state == State::Active
                {
                    s.state = State::Unknown;
                    s.state_reason =
                        Some("project .mcp.json server has no recorded approval".into());
                }
            }
        }
        if norm(&d.display().to_string()) == norm(&root.display().to_string()) {
            break;
        }
        dir = d.parent();
    }

    // Managed MCP file (exclusive control). Documented location first, ProgramData as legacy fallback.
    let mut managed = false;
    let candidates: Vec<PathBuf> = managed_dir
        .iter()
        .chain(
            ctx.program_data
                .as_ref()
                .map(|p| p.join("ClaudeCode"))
                .as_ref(),
        )
        .map(|d| d.join("managed-mcp.json"))
        .collect();
    for f in candidates {
        if let Some(v) = read_json(&f, &mut scan) {
            let scope = Scope {
                kind: ScopeKind::Managed,
                path: None,
            };
            add_servers(&mut servers, &mut scan, &v, &scope, &f, true);
            managed = true;
            break;
        }
    }

    plugins(ctx, &st.enabled_plugins, &mut servers, &mut scan);

    // Policy. Deny wins; an allowlist (when any is present) must match; managed servers are exempt.
    for s in &mut servers {
        if s.scope.kind == ScopeKind::Managed || s.state == State::Excluded {
            continue;
        }
        if st.denied.iter().any(|r| rule_matches(r, s)) {
            s.state = State::Excluded;
            s.state_reason = Some("denied by deniedMcpServers".into());
        } else if st
            .allowed
            .as_ref()
            .is_some_and(|a| !a.iter().any(|r| rule_matches(r, s)))
        {
            s.state = State::Excluded;
            s.state_reason = Some("not permitted by allowedMcpServers".into());
        } else if managed {
            if s.scope.kind == ScopeKind::Plugin {
                s.state = State::Unknown;
                s.state_reason = Some("managed-mcp.json present; how plugin servers are treated under exclusive control is not documented".into());
            } else {
                s.state = State::Excluded;
                s.state_reason = Some("managed-mcp.json present: exclusive control".into());
            }
        }
    }
    scan.servers = servers;
    scan
}

fn scope_rank(e: &Value) -> u8 {
    match e.get("scope").and_then(|s| s.as_str()) {
        Some("local") => 0,
        Some("project") => 1,
        _ => 2,
    }
}

fn plugins(
    ctx: &Context,
    enabled: &BTreeMap<String, bool>,
    servers: &mut Vec<Server>,
    scan: &mut AgentScan,
) {
    let Some(installed) = read_json(
        &ctx.claude_dir
            .join("plugins")
            .join("installed_plugins.json"),
        scan,
    ) else {
        return;
    };
    let Some(map) = installed.get("plugins").and_then(|p| p.as_object()) else {
        unknown(
            scan,
            "malformed-config",
            "`plugins` in installed_plugins.json is not an object".into(),
        );
        return;
    };
    let cwd = ctx.cwd.display().to_string();
    let root = ctx.project_root().display().to_string();
    for (id, entries) in map {
        let Some(entries) = entries.as_array() else {
            unknown(
                scan,
                "malformed-config",
                format!(
                    "installed_plugins.json: entry for `{}` is not a list",
                    public_name(id)
                ),
            );
            continue;
        };
        let (name, marketplace) = id.split_once('@').unwrap_or((id, ""));
        // Entries scoped to another project do not apply; of the rest the narrowest scope wins.
        let live = entries
            .iter()
            .filter(|e| {
                e.get("projectPath")
                    .and_then(|p| p.as_str())
                    .is_none_or(|p| is_under(&cwd, p) || is_under(&root, p))
            })
            .min_by_key(|e| scope_rank(e));
        let live_path = live
            .and_then(|e| e.get("installPath")?.as_str())
            .map(String::from);

        // Cached versions other than the recorded install path are obsolete.
        let cache = ctx
            .claude_dir
            .join("plugins")
            .join("cache")
            .join(marketplace)
            .join(name);
        if let (Ok(entries), Some(lp)) = (safefs::read_dir(&cache), &live_path) {
            let live_name = Path::new(lp)
                .file_name()
                .map(|n| n.to_string_lossy().to_lowercase());
            let mut old: Vec<String> = entries
                .into_iter()
                .filter(|(n, p)| safefs::is_dir(p) && Some(n.to_lowercase()) != live_name)
                .map(|(n, _)| n)
                .collect();
            if !old.is_empty() {
                old.sort();
                excluded(scan, id, obsolete_reason(&old));
            }
        }

        if enabled.get(id) != Some(&true) {
            excluded(
                scan,
                id,
                "plugin disabled or not enabled in settings".into(),
            );
            continue;
        }
        let Some(lp) = live_path else { continue };
        let dir = Path::new(&lp);
        match safefs::kind(dir) {
            Err(_) => skipped(scan, dir),
            Ok(Kind::Dir) => servers.extend(super::plugin_servers(
                id,
                dir,
                ".claude-plugin/plugin.json",
                scan,
            )),
            Ok(_) => scan.findings.push(
                Finding::problem(
                    Status::Verified,
                    "plugin-install-missing",
                    format!(
                        "enabled plugin {} points at a missing install path",
                        public_name(id)
                    ),
                )
                .for_agent(Agent::Claude),
            ),
        }
    }
}

fn obsolete_reason(old: &[String]) -> String {
    let shown: Vec<String> = old.iter().map(|n| public_name(n)).collect();
    if shown.len() <= 3 {
        format!(
            "obsolete plugin cache version(s) not loaded: {}",
            shown.join(", ")
        )
    } else {
        format!(
            "{} obsolete plugin cache versions not loaded (e.g. {} … {})",
            shown.len(),
            shown[0],
            shown[shown.len() - 1]
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globbing() {
        assert!(glob("https://*.example.com/*", "https://a.example.com/mcp"));
        assert!(!glob("https://*.example.com/*", "https://a.evil.com/mcp"));
        assert!(glob(
            "https://x.example.com/mcp",
            "HTTPS://X.example.com/mcp"
        ));
        assert!(!glob(
            "https://x.example.com",
            "https://x.example.com/extra"
        ));
    }
}
