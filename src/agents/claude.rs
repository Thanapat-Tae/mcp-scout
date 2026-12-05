//! Claude Code adapter.
//!
//! Sources (all read-only, all through `safefs`): the global state file (`~/.claude.json`, or
//! `$CLAUDE_CONFIG_DIR/.claude.json`) for user + local-scope servers, the per-project entry
//! (trust, approvals, disabled servers); settings layers (user, project, project-local,
//! managed) for plugin enablement, MCP approvals and allow/deny rules;
//! `installed_plugins.json` (the live install path); `.mcp.json` from the working directory
//! up to the project root; and the managed policy files.
//!
//! The project entry for the scanned directory is `projects[cwd]`, else `projects[project
//! root]` (exact keys, compared case-insensitively). Local-scope servers of any other entry
//! are inventory only. Semantics taken from Claude Code's public documentation and NOT
//! confirmed against the running product are listed in the README.

use super::{add_servers, excluded, read_json, skipped, unknown};
use crate::model::*;
use crate::paths::{Context, is_under, norm};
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
    /// Approvals from layers a repository cannot write (user and managed settings). Claude
    /// applies only these while the workspace is untrusted.
    outside_approved: Vec<String>,
    outside_enable_all: bool,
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
    /// Later layers override `enabledPlugins` and `enableAllProjectMcpServers`; list rules
    /// accumulate. `outside` marks a user or managed settings layer.
    fn absorb(&mut self, s: &Value, outside: bool, scan: &mut AgentScan) {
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
                    "`enabledPlugins` in a settings layer is not an object",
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
        let approved = strings(s.get("enabledMcpjsonServers"));
        if outside {
            self.outside_approved.extend(approved.iter().cloned());
        }
        self.approved.extend(approved);
        self.rejected
            .extend(strings(s.get("disabledMcpjsonServers")));
        if let Some(b) = s
            .get("enableAllProjectMcpServers")
            .and_then(|v| v.as_bool())
        {
            self.enable_all = b;
            if outside {
                self.outside_enable_all = b;
            }
        }
    }

    fn approves(&self, name: &str, trusted: bool) -> bool {
        if trusted {
            self.enable_all || self.approved.iter().any(|a| a == name)
        } else {
            self.outside_enable_all || self.outside_approved.iter().any(|a| a == name)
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
        return s.name == n;
    }
    if let Some(cmd) = rule.get("serverCommand").and_then(|v| v.as_array()) {
        let want: Vec<&str> = cmd.iter().filter_map(|x| x.as_str()).collect();
        let have: Vec<&str> = s
            .command
            .iter()
            .map(|c| c.as_str())
            .chain(s.args.iter().map(|a| a.as_str()))
            .collect();
        return !want.is_empty() && want == have;
    }
    if let Some(u) = rule.get("serverUrl").and_then(|v| v.as_str()) {
        return s.url.as_deref().is_some_and(|x| glob(u, x));
    }
    false
}

/// `projects[cwd]`, else `projects[project root]`.
fn project_entry<'a>(
    projects: &'a serde_json::Map<String, Value>,
    cwd: &Path,
    root: &Path,
) -> Option<(&'a String, &'a Value)> {
    [cwd, root].iter().find_map(|d| {
        let want = norm(&d.display().to_string());
        projects.iter().find(|(k, _)| norm(k) == want)
    })
}

pub fn discover(ctx: &Context) -> AgentScan {
    let mut scan = AgentScan::new(Agent::Claude);
    let state = read_json(&ctx.claude_json, SourceKind::ClaudeState, &mut scan);
    scan.present =
        state.is_some() || safefs::is_dir(&ctx.claude_dir) || scan.sources.iter().any(|s| s.found);
    let root = ctx.project_root();

    // Settings layers, lowest to highest precedence.
    let mut st = Settings::default();
    let mut layers = vec![
        (
            ctx.claude_dir.join("settings.json"),
            SourceKind::ClaudeUserSettings,
        ),
        (
            root.join(".claude").join("settings.json"),
            SourceKind::ClaudeProjectSettings,
        ),
        (
            root.join(".claude").join("settings.local.json"),
            SourceKind::ClaudeLocalSettings,
        ),
    ];
    let managed_dir = ctx.program_files.as_ref().map(|p| p.join("ClaudeCode"));
    if let Some(d) = &managed_dir {
        layers.push((
            d.join("managed-settings.json"),
            SourceKind::ClaudeManagedSettings,
        ));
    }
    for (f, kind) in &layers {
        if let Some(v) = read_json(f, *kind, &mut scan) {
            let outside = matches!(
                kind,
                SourceKind::ClaudeUserSettings | SourceKind::ClaudeManagedSettings
            );
            st.absorb(&v, outside, &mut scan);
        }
    }

    let mut servers: Vec<Server> = vec![];
    let mut trusted = false;
    let mut disabled_here: Vec<String> = vec![];

    if let Some(state) = &state {
        add_servers(
            &mut servers,
            &mut scan,
            &json!({ "mcpServers": state.get("mcpServers").cloned().unwrap_or(Value::Null) }),
            &Scope {
                kind: ScopeKind::User,
                path: None,
            },
            SourceKind::ClaudeState,
            true,
        );
        match state.get("projects") {
            Some(Value::Object(projects)) => {
                let here = project_entry(projects, &ctx.cwd, &root).map(|(k, _)| k.clone());
                for (key, p) in projects {
                    let applies = here.as_deref() == Some(key.as_str());
                    add_servers(
                        &mut servers,
                        &mut scan,
                        &json!({ "mcpServers": p.get("mcpServers").cloned().unwrap_or(Value::Null) }),
                        &Scope {
                            kind: ScopeKind::Local,
                            path: Some(key.clone()),
                        },
                        SourceKind::ClaudeState,
                        applies,
                    );
                    if applies {
                        trusted =
                            p.get("hasTrustDialogAccepted").and_then(|v| v.as_bool()) == Some(true);
                        disabled_here = strings(p.get("disabledMcpServers"));
                        st.absorb(p, false, &mut scan);
                    }
                }
            }
            Some(Value::Null) | None => {}
            Some(_) => unknown(
                &mut scan,
                "malformed-config",
                "`projects` in the global state file is not an object",
            ),
        }
    }

    // Project `.mcp.json`: working directory up to the project root (nearest first).
    let mut dir = Some(ctx.cwd.as_path());
    while let Some(d) = dir {
        let f = d.join(".mcp.json");
        if let Some(v) = read_json(&f, SourceKind::ProjectMcpJson, &mut scan) {
            let before = servers.len();
            add_servers(
                &mut servers,
                &mut scan,
                &v,
                &Scope {
                    kind: ScopeKind::Project,
                    path: Some(d.display().to_string()),
                },
                SourceKind::ProjectMcpJson,
                true,
            );
            for s in &mut servers[before..] {
                if s.state != State::Active {
                    continue;
                }
                // A rejection in any settings file applies; approvals from files a repository
                // can write apply only once the workspace is trusted.
                if st.rejected.contains(&s.name) {
                    s.state = State::Excluded;
                    s.state_reason = Some("rejected in the project approval list");
                } else if !st.approves(&s.name, trusted) {
                    s.state = State::Unknown;
                    s.state_reason = Some(if trusted {
                        "project .mcp.json server has no recorded approval"
                    } else {
                        "workspace trust is not recorded and no user or managed setting approves this project server"
                    });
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
        if let Some(v) = read_json(&f, SourceKind::ClaudeManagedMcp, &mut scan) {
            add_servers(
                &mut servers,
                &mut scan,
                &v,
                &Scope {
                    kind: ScopeKind::Managed,
                    path: None,
                },
                SourceKind::ClaudeManagedMcp,
                true,
            );
            managed = true;
            break;
        }
    }

    plugins(ctx, &root, &st.enabled_plugins, &mut servers, &mut scan);

    // Per-project disable list applies to every non-plugin definition of that name.
    for s in servers.iter_mut().filter(|s| s.applies_here) {
        if s.scope.kind != ScopeKind::Plugin
            && s.state != State::Excluded
            && disabled_here.contains(&s.name)
        {
            s.state = State::Excluded;
            s.state_reason = Some("disabled for this project");
        }
    }

    // Policy. The denylist has absolute precedence (managed servers included); an allowlist,
    // when present, must match (managed servers are exempt); managed-mcp.json is exclusive.
    for s in &mut servers {
        if s.state == State::Excluded {
            continue;
        }
        if st.denied.iter().any(|r| rule_matches(r, s)) {
            s.state = State::Excluded;
            s.state_reason = Some("denied by deniedMcpServers");
        } else if s.scope.kind == ScopeKind::Managed {
            continue;
        } else if st
            .allowed
            .as_ref()
            .is_some_and(|a| !a.iter().any(|r| rule_matches(r, s)))
        {
            s.state = State::Excluded;
            s.state_reason = Some("not permitted by allowedMcpServers");
        } else if managed {
            if s.scope.kind == ScopeKind::Plugin {
                s.state = State::Unknown;
                s.state_reason = Some(
                    "managed-mcp.json present; how plugin servers are treated under exclusive control is not documented",
                );
            } else {
                s.state = State::Excluded;
                s.state_reason = Some("managed-mcp.json present: exclusive control");
            }
        }
    }
    scan.servers = servers;
    super::resolve(&mut scan);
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
    root: &Path,
    enabled: &BTreeMap<String, bool>,
    servers: &mut Vec<Server>,
    scan: &mut AgentScan,
) {
    let Some(installed) = read_json(
        &ctx.claude_dir
            .join("plugins")
            .join("installed_plugins.json"),
        SourceKind::InstalledPlugins,
        scan,
    ) else {
        return;
    };
    let Some(map) = installed.get("plugins").and_then(|p| p.as_object()) else {
        unknown(
            scan,
            "malformed-config",
            "`plugins` in installed_plugins.json is not an object",
        );
        return;
    };
    let cwd = ctx.cwd.display().to_string();
    let root = root.display().to_string();
    for (id, entries) in map {
        let Some(entries) = entries.as_array() else {
            unknown(
                scan,
                "malformed-config",
                "an installed_plugins.json entry is not a list",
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
            let old = entries
                .into_iter()
                .filter(|(n, p)| safefs::is_dir(p) && Some(n.to_lowercase()) != live_name)
                .count();
            if old > 0 {
                excluded(
                    scan,
                    id,
                    Msg::new("{} obsolete plugin cache version(s) not loaded").arg(old),
                );
            }
        }

        if enabled.get(id) != Some(&true) {
            excluded(scan, id, "plugin disabled or not enabled in settings");
            continue;
        }
        let Some(lp) = live_path else { continue };
        let dir = Path::new(&lp);
        match safefs::kind(dir) {
            Err(_) => skipped(scan),
            Ok(Kind::Dir) => servers.extend(super::plugin_servers(
                id,
                dir,
                ".claude-plugin/plugin.json",
                scan,
            )),
            Ok(_) => {
                excluded(scan, id, "enabled plugin points at a missing install path");
                scan.findings.push(
                    Finding::problem(
                        Status::Verified,
                        "plugin-install-missing",
                        "an enabled plugin points at a missing install path (see excluded items)",
                    )
                    .for_agent(Agent::Claude),
                );
            }
        }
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
