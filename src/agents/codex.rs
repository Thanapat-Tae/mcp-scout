//! OpenAI Codex adapter.
//!
//! Layers (read-only, via `safefs`), lowest to highest precedence: `$CODEX_HOME/config.toml`,
//! then `.codex/config.toml` of every directory from the project root (nearest `.git`
//! ancestor, else the working directory) down to the working directory — only when the
//! directory is trusted. Trust is decided by the most specific `[projects."<dir>"]` entry
//! that contains the working directory, so an explicit `untrusted` below a trusted parent
//! wins. Tables are deep-merged key by key, so a project layer that only says
//! `enabled = false` disables the user's definition. Plugins come from the merged `[plugins]`
//! table and the plugin cache; the active cached version is `local`, else the highest SemVer
//! precedence, never a timestamp.
//!
//! What is inferred rather than read from Codex state is listed in the README.

use super::{add_servers, excluded, plugin_servers, read_toml, skipped, unknown};
use crate::model::*;
use crate::paths::{Context, is_under, norm};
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
    source: SourceKind,
}

/// `[table]` merged across layers, remembering which layer last touched each entry.
fn merged_table(
    layers: &[Layer],
    key: &str,
    scan: &mut AgentScan,
) -> Vec<(String, Value, Scope, SourceKind)> {
    let mut out: Vec<(String, Value, Scope, SourceKind)> = vec![];
    for l in layers {
        match l.cfg.get(key) {
            None | Some(Value::Null) => {}
            Some(Value::Object(m)) => {
                for (name, def) in m {
                    match out.iter_mut().find(|e| &e.0 == name) {
                        Some(e) => {
                            merge(&mut e.1, def);
                            e.2 = l.scope.clone();
                            e.3 = l.source;
                        }
                        None => out.push((name.clone(), def.clone(), l.scope.clone(), l.source)),
                    }
                }
            }
            Some(_) => unknown(
                scan,
                "malformed-config",
                "a Codex configuration table (`mcp_servers` or `plugins`) is not a table",
            ),
        }
    }
    out
}

// ---------- SemVer 2.0.0 precedence ----------

#[derive(Debug, PartialEq, Eq)]
struct SemVer<'a> {
    core: [u64; 3],
    pre: Vec<&'a str>,
}

fn numeric(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

fn parse_semver(s: &str) -> Option<SemVer<'_>> {
    let s = s
        .split_once('+')
        .map_or(s, |(v, build)| if build.is_empty() { "" } else { v });
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (s, None),
    };
    let nums: Vec<u64> = core.split('.').map(numeric).collect::<Option<_>>()?;
    let core: [u64; 3] = nums.try_into().ok()?;
    let pre: Vec<&str> = match pre {
        None => vec![],
        Some(p) => p.split('.').collect(),
    };
    let valid = |id: &&str| {
        !id.is_empty()
            && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && (!id.bytes().all(|b| b.is_ascii_digit()) || numeric(id).is_some())
    };
    pre.iter().all(valid).then_some(SemVer { core, pre })
}

fn semver_cmp(a: &SemVer, b: &SemVer) -> Ordering {
    a.core
        .cmp(&b.core)
        .then_with(|| match (a.pre.is_empty(), b.pre.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => {
                for (x, y) in a.pre.iter().zip(&b.pre) {
                    let o = match (numeric(x), numeric(y)) {
                        (Some(m), Some(n)) => m.cmp(&n),
                        (Some(_), None) => Ordering::Less,
                        (None, Some(_)) => Ordering::Greater,
                        (None, None) => x.cmp(y),
                    };
                    if o != Ordering::Equal {
                        return o;
                    }
                }
                a.pre.len().cmp(&b.pre.len())
            }
        })
}

/// Returns (index of the active version, whether the choice is a guess). `local` wins; then the
/// highest SemVer precedence. Non-SemVer names, or a precedence tie (build metadata only), make
/// the choice a guess.
fn select_version(names: &[String]) -> (usize, bool) {
    if let Some(i) = names.iter().position(|n| n == "local") {
        return (i, false);
    }
    let parsed: Vec<Option<SemVer>> = names.iter().map(|n| parse_semver(n)).collect();
    let cmp = |i: usize, j: usize| match (&parsed[i], &parsed[j]) {
        (Some(x), Some(y)) => semver_cmp(x, y),
        (Some(_), None) => Ordering::Greater,
        (None, Some(_)) => Ordering::Less,
        (None, None) => names[i].cmp(&names[j]),
    };
    let best = (0..names.len())
        .max_by(|&i, &j| cmp(i, j).then_with(|| names[i].cmp(&names[j])))
        .unwrap_or(0);
    let tie = (0..names.len()).any(|i| i != best && cmp(i, best) == Ordering::Equal);
    (
        best,
        names.len() > 1 && (tie || parsed.iter().any(|p| p.is_none())),
    )
}

/// Trust of `cwd`: the most specific `[projects]` entry containing it decides.
fn trusted(projects: &serde_json::Map<String, Value>, cwd: &str) -> bool {
    projects
        .iter()
        .map(|(k, p)| (k.trim_start_matches("\\\\?\\"), p))
        .filter(|(k, _)| is_under(cwd, k))
        .max_by_key(|(k, _)| norm(k).len())
        .is_some_and(|(_, p)| p.get("trust_level").and_then(|t| t.as_str()) == Some("trusted"))
}

pub fn discover(ctx: &Context) -> AgentScan {
    let mut scan = AgentScan::new(Agent::Codex);
    let user_file = ctx.codex_home.join("config.toml");
    let user = read_toml(&user_file, SourceKind::CodexUserConfig, &mut scan);
    scan.present =
        user.is_some() || safefs::is_dir(&ctx.codex_home) || scan.sources.iter().any(|s| s.found);
    let Some(user) = user else { return scan };

    let empty = serde_json::Map::new();
    let projects = match user.get("projects") {
        Some(Value::Object(m)) => m,
        Some(Value::Null) | None => &empty,
        Some(_) => {
            unknown(&mut scan, "malformed-config", "`projects` is not a table");
            &empty
        }
    };
    let cwd = ctx.cwd.display().to_string();
    let here_trusted = trusted(projects, &cwd);
    let root = ctx.project_root();

    let mut layers = vec![Layer {
        cfg: user.clone(),
        scope: Scope {
            kind: ScopeKind::User,
            path: None,
        },
        source: SourceKind::CodexUserConfig,
    }];
    if here_trusted {
        // Project root, then every directory down to the working directory.
        let mut chain: Vec<&Path> = ctx
            .cwd
            .ancestors()
            .take_while(|d| is_under(&d.display().to_string(), &root.display().to_string()))
            .collect();
        chain.reverse();
        for d in chain {
            let f = d.join(".codex").join("config.toml");
            if let Some(cfg) = read_toml(&f, SourceKind::CodexProjectConfig, &mut scan) {
                layers.push(Layer {
                    cfg,
                    scope: Scope {
                        kind: ScopeKind::Project,
                        path: Some(d.display().to_string()),
                    },
                    source: SourceKind::CodexProjectConfig,
                });
            }
        }
    }

    let mut servers: Vec<Server> = vec![];
    for (name, def, scope, source) in merged_table(&layers, "mcp_servers", &mut scan) {
        if def.get("command").is_none() && def.get("url").is_none() {
            scan.findings.push(
                Finding::problem(
                    Status::Unknown,
                    "incomplete-definition",
                    "configured (e.g. `enabled`) but no layer defines its command or url",
                )
                .for_name(Agent::Codex, &name),
            );
            continue;
        }
        add_servers(
            &mut servers,
            &mut scan,
            &json!({ "mcp_servers": { name: def } }),
            &scope,
            source,
            true,
        );
    }

    // Trusted projects that do not contain the working directory: inventory only.
    let others: Vec<PathBuf> = projects
        .iter()
        .filter(|(_, p)| p.get("trust_level").and_then(|t| t.as_str()) == Some("trusted"))
        .map(|(k, _)| PathBuf::from(k.trim_start_matches("\\\\?\\")))
        .filter(|t| !is_under(&cwd, &t.display().to_string()))
        .collect();
    for t in others {
        let f = t.join(".codex").join("config.toml");
        if let Some(cfg) = read_toml(&f, SourceKind::CodexProjectConfig, &mut scan) {
            add_servers(
                &mut servers,
                &mut scan,
                &json!({ "mcp_servers": cfg.get("mcp_servers").cloned().unwrap_or(Value::Null) }),
                &Scope {
                    kind: ScopeKind::Project,
                    path: Some(t.display().to_string()),
                },
                SourceKind::CodexProjectConfig,
                false,
            );
        }
    }

    plugins(ctx, &layers, &mut servers, &mut scan);
    scan.servers = servers;
    super::resolve(&mut scan);
    scan
}

fn plugins(ctx: &Context, layers: &[Layer], servers: &mut Vec<Server>, scan: &mut AgentScan) {
    let cache = ctx.codex_home.join("plugins").join("cache");
    for (id, tbl, _, _) in merged_table(layers, "plugins", scan) {
        let Some(t) = tbl.as_object() else {
            excluded(scan, &id, "plugin entry is not a table");
            unknown(scan, "malformed-config", "a `plugins` entry is not a table");
            continue;
        };
        // Codex defaults `enabled` to true; only an explicit false disables.
        if t.get("enabled").and_then(|e| e.as_bool()) == Some(false) {
            excluded(scan, &id, "plugin disabled");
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
                skipped(scan);
                continue;
            }
        };
        if versions.is_empty() {
            continue;
        }
        let names: Vec<String> = versions.iter().map(|(n, _)| n.clone()).collect();
        let (pick, guess) = select_version(&names);
        if versions.len() > 1 {
            excluded(
                scan,
                &id,
                Msg::new("{} other cached version(s) not selected").arg(versions.len() - 1),
            );
        }
        if guess {
            excluded(
                scan,
                &id,
                "cached version names are not all distinct SemVer versions; the selected version follows Codex's observable rule but is not read from Codex state",
            );
            unknown(
                scan,
                "plugin-version-ambiguous",
                "a plugin's active cached version could not be determined with certainty (see excluded items)",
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
        assert_eq!(select_version(&n(&["1.9.0", "1.10.0"])), (1, false));
        assert_eq!(select_version(&n(&["9.0.0", "local"])), (1, false));
        assert_eq!(select_version(&n(&["latest", "26.1.2"])), (1, true));
        assert_eq!(select_version(&n(&["1.0.0", "1.0.0-beta"])), (0, false));
        assert!(
            select_version(&n(&["1.0.0+a", "1.0.0+b"])).1,
            "build-only tie"
        );
    }

    #[test]
    fn semver_precedence_follows_the_spec() {
        // https://semver.org/#spec-item-11
        let chain = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
            "1.0.1",
            "1.1.0",
            "2.0.0",
        ];
        for w in chain.windows(2) {
            let (a, b) = (parse_semver(w[0]).unwrap(), parse_semver(w[1]).unwrap());
            assert_eq!(semver_cmp(&a, &b), Ordering::Less, "{} < {}", w[0], w[1]);
        }
        for bad in [
            "1.0",
            "01.0.0",
            "1.0.0-",
            "1.0.0-01",
            "v1.0.0",
            "1.0.0-a..b",
            "1.0.0+",
        ] {
            assert!(parse_semver(bad).is_none(), "{bad}");
        }
        assert_eq!(
            semver_cmp(
                &parse_semver("1.0.0+x").unwrap(),
                &parse_semver("1.0.0").unwrap()
            ),
            Ordering::Equal
        );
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

    #[test]
    fn most_specific_trust_entry_decides() {
        let p =
            json!({"C:\\a": {"trust_level":"trusted"}, "C:\\a\\b": {"trust_level":"untrusted"}});
        let p = p.as_object().unwrap();
        assert!(trusted(p, "C:\\a\\x"));
        assert!(!trusted(p, "C:\\a\\b\\c"));
        assert!(!trusted(p, "C:\\z"));
    }
}
