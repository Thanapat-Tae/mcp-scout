//! OpenAI Codex adapter.
//!
//! Layers (read-only, via `safefs`), lowest to highest precedence: `$CODEX_HOME/config.toml`,
//! then `.codex/config.toml` of every directory from the nearest *trusted* project root down to
//! the working directory. Tables are deep-merged key by key, so a project layer that only says
//! `enabled = false` disables the user's definition. Plugins come from the merged `[plugins]`
//! table and the plugin cache; the active cached version is chosen as Codex does (`local`, else
//! highest version name), never by timestamp.
//!
//! What is inferred rather than read from Codex state is listed in the README.

use super::{add_servers, excluded, plugin_servers, read_toml, skipped, unknown};
use crate::model::*;
use crate::paths::{Context, is_under, norm};
use crate::public::public_name;
use crate::safefs::{self, Kind};
use serde_json::{Value, json};
use std::cmp::Ordering;
use std::path::{Path, PathBuf};

fn merge(base: &mut Value, over: &Value) {
    match (base, over) {
        (Value::Object(b), Value::Object(o)) => {
            for (k, v) in o {
                match b.get_mut(k) {
                    Some(slot) => merge(slot, v),
                    None => {
                        b.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        (slot, v) => *slot = v.clone(),
    }
}

struct Layer {
    cfg: Value,
    scope: Scope,
    file: PathBuf,
}

/// `[table]` merged across layers, remembering which layer last touched each entry.
fn merged_table(
    layers: &[Layer],
    key: &str,
    scan: &mut AgentScan,
) -> Vec<(String, Value, Scope, PathBuf)> {
    let mut out: Vec<(String, Value, Scope, PathBuf)> = vec![];
    for l in layers {
        match l.cfg.get(key) {
            None | Some(Value::Null) => {}
            Some(Value::Object(m)) => {
                for (name, def) in m {
                    match out.iter_mut().find(|e| &e.0 == name) {
                        Some(e) => {
                            merge(&mut e.1, def);
                            e.2 = l.scope.clone();
                            e.3 = l.file.clone();
                        }
                        None => {
                            out.push((name.clone(), def.clone(), l.scope.clone(), l.file.clone()))
                        }
                    }
                }
            }
            Some(_) => unknown(
                scan,
                "malformed-config",
                format!(
                    "{}: `{key}` is not a table",
                    crate::public::public_path(&l.file.display().to_string())
                ),
            ),
        }
    }
    out
}

fn version_key(n: &str) -> Option<Vec<u64>> {
    let parts: Vec<Option<u64>> = n.split(['.', '-', '+']).map(|p| p.parse().ok()).collect();
    match parts.first() {
        Some(Some(_)) => Some(parts.into_iter().map_while(|p| p).collect()),
        _ => None,
    }
}

/// Returns (index of the active version, whether the choice is a guess).
fn select_version(names: &[String]) -> (usize, bool) {
    if let Some(i) = names.iter().position(|n| n == "local") {
        return (i, false);
    }
    let cmp = |a: &String, b: &String| match (version_key(a), version_key(b)) {
        (Some(x), Some(y)) => x.cmp(&y).then_with(|| a.cmp(b)),
        (Some(_), None) => Ordering::Greater,
        (None, Some(_)) => Ordering::Less,
        (None, None) => a.cmp(b),
    };
    let best = (0..names.len())
        .max_by(|&i, &j| cmp(&names[i], &names[j]))
        .unwrap_or(0);
    (
        best,
        names.len() > 1 && names.iter().any(|n| version_key(n).is_none()),
    )
}

pub fn discover(ctx: &Context) -> AgentScan {
    let mut scan = AgentScan::new(Agent::Codex);
    let user_file = ctx.codex_home.join("config.toml");
    let user = read_toml(&user_file, &mut scan);
    scan.present =
        user.is_some() || safefs::is_dir(&ctx.codex_home) || scan.sources.iter().any(|s| s.found);
    let Some(user) = user else { return scan };

    // Trusted projects (path keys may use the `\\?\` prefix).
    let trusted: Vec<PathBuf> = match user.get("projects") {
        Some(Value::Object(m)) => m
            .iter()
            .filter(|(_, p)| p.get("trust_level").and_then(|t| t.as_str()) == Some("trusted"))
            .map(|(k, _)| PathBuf::from(k.trim_start_matches("\\\\?\\")))
            .collect(),
        Some(Value::Null) | None => vec![],
        Some(_) => {
            unknown(
                &mut scan,
                "malformed-config",
                "`projects` is not a table".into(),
            );
            vec![]
        }
    };
    let cwd = ctx.cwd.display().to_string();
    let anchor = trusted
        .iter()
        .filter(|t| is_under(&cwd, &t.display().to_string()))
        .max_by_key(|t| norm(&t.display().to_string()).len())
        .cloned();

    let mut layers = vec![Layer {
        cfg: user,
        scope: Scope {
            kind: ScopeKind::User,
            path: None,
        },
        file: user_file,
    }];
    if let Some(root) = &anchor {
        // root, then every directory down to the working directory.
        let mut chain: Vec<&Path> = ctx
            .cwd
            .ancestors()
            .take_while(|d| is_under(&d.display().to_string(), &root.display().to_string()))
            .collect();
        chain.reverse();
        for d in chain {
            let f = d.join(".codex").join("config.toml");
            if let Some(cfg) = read_toml(&f, &mut scan) {
                layers.push(Layer {
                    cfg,
                    scope: Scope {
                        kind: ScopeKind::Project,
                        path: Some(d.display().to_string()),
                    },
                    file: f,
                });
            }
        }
    }

    let mut servers: Vec<Server> = vec![];
    for (name, def, scope, file) in merged_table(&layers, "mcp_servers", &mut scan) {
        if def.get("command").is_none() && def.get("url").is_none() {
            unknown(
                &mut scan,
                "incomplete-definition",
                format!(
                    "`{}` is configured (e.g. `enabled`) but no layer defines its command or url",
                    public_name(&name)
                ),
            );
            continue;
        }
        add_servers(
            &mut servers,
            &mut scan,
            &json!({ "mcp_servers": { name: def } }),
            &scope,
            &file,
            true,
        );
    }

    // Other trusted projects: inventory only, not in effect for this directory.
    for t in trusted.iter().filter(|t| anchor.as_ref() != Some(t)) {
        let f = t.join(".codex").join("config.toml");
        if let Some(cfg) = read_toml(&f, &mut scan) {
            let scope = Scope {
                kind: ScopeKind::Project,
                path: Some(t.display().to_string()),
            };
            add_servers(
                &mut servers,
                &mut scan,
                &json!({ "mcp_servers": cfg.get("mcp_servers").cloned().unwrap_or(Value::Null) }),
                &scope,
                &f,
                is_under(&cwd, &t.display().to_string()),
            );
        }
    }

    plugins(ctx, &layers, &mut servers, &mut scan);
    scan.servers = servers;
    scan
}

fn plugins(ctx: &Context, layers: &[Layer], servers: &mut Vec<Server>, scan: &mut AgentScan) {
    let cache = ctx.codex_home.join("plugins").join("cache");
    for (id, tbl, _, _) in merged_table(layers, "plugins", scan) {
        let Some(t) = tbl.as_object() else {
            unknown(
                scan,
                "malformed-config",
                format!("plugin `{}` is not a table", public_name(&id)),
            );
            continue;
        };
        // Codex defaults `enabled` to true; only an explicit false disables.
        if t.get("enabled").and_then(|e| e.as_bool()) == Some(false) {
            excluded(scan, &id, "plugin disabled".into());
            continue;
        }
        let (name, marketplace) = id.split_once('@').unwrap_or((&id, ""));
        let base = cache.join(marketplace).join(name);
        let versions: Vec<(String, PathBuf)> = match safefs::read_dir(&base) {
            Ok(v) => v
                .into_iter()
                .filter(|(_, p)| safefs::kind(p) == Ok(Kind::Dir))
                .collect(),
            Err(_) => {
                skipped(scan, &base);
                continue;
            }
        };
        if versions.is_empty() {
            continue;
        }
        let names: Vec<String> = versions.iter().map(|(n, _)| n.clone()).collect();
        let (pick, guess) = select_version(&names);
        if versions.len() > 1 {
            let old: Vec<String> = names
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != pick)
                .map(|(_, n)| public_name(n))
                .collect();
            excluded(
                scan,
                &id,
                format!("other cached version(s) not selected: {}", old.join(", ")),
            );
        }
        if guess {
            unknown(
                scan,
                "plugin-version-ambiguous",
                format!(
                    "{}: cached versions include non-numeric names; selection of `{}` follows Codex's observable rule but is not read from Codex state",
                    public_name(&id),
                    public_name(&names[pick])
                ),
            );
        }
        servers.extend(plugin_servers(
            &id,
            &versions[pick].1,
            ".codex-plugin/plugin.json",
            scan,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn version_selection() {
        assert_eq!(select_version(&n(&["1.0.0", "2.0.0"])), (1, false));
        assert_eq!(
            select_version(&n(&["1.9.0", "1.10.0"])),
            (1, false),
            "numeric, not lexical"
        );
        assert_eq!(select_version(&n(&["9.0.0", "local"])), (1, false));
        assert_eq!(select_version(&n(&["latest", "26.1.2"])), (1, true));
    }

    #[test]
    fn deep_merge_keeps_unmentioned_keys() {
        let mut a = json!({"x": {"command": "a", "env": {"K": "1"}}});
        merge(&mut a, &json!({"x": {"enabled": false, "env": {"L": "2"}}}));
        assert_eq!(
            a,
            json!({"x": {"command": "a", "enabled": false, "env": {"K": "1", "L": "2"}}})
        );
    }
}
