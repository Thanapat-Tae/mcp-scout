//! End-to-end tests against synthetic Claude/Codex homes (Windows paths).
//! Output channels are tested through the binary; assertions about *which* definition won
//! use `common::view`, the same scan with raw names restored (public output is opaque).

mod common;

use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

const SECRETS: &[&str] = &[
    "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
    "sk-live-ABCDEFGH12345",
    "tok_abcdef123456",
    "SECRETBEARER",
    "private@example.com",
    "SECRET-ORG",
    "USER-ID-123",
    "toml-secret-value-999",
];

struct Fixture {
    _dir: TempDir,
    home: PathBuf,
    proj: PathBuf,
}

fn write(p: &Path, s: &str) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, s).unwrap();
}

fn fixture() -> Fixture {
    let dir = TempDir::new().unwrap();
    let home = dir.path().join("home");
    let proj = dir.path().join("proj");
    fs::create_dir_all(&proj).unwrap();
    let cache = home.join(".claude/plugins/cache/mk");
    let live_new = cache.join("live/2.0.0");
    let live_old = cache.join("live/1.0.0");
    let off = cache.join("off/1.0.0");
    let mcp = |name: &str| {
        json!({"mcpServers": {name: {"command":"node","args":["${CLAUDE_PLUGIN_ROOT}/s.mjs"]}}})
            .to_string()
    };
    write(&live_new.join(".mcp.json"), &mcp("live-server"));
    write(&live_old.join(".mcp.json"), &mcp("stale-server"));
    write(&off.join(".mcp.json"), &mcp("off-server"));
    write(
        &home.join(".claude/plugins/installed_plugins.json"),
        &json!({"version":2,"plugins":{
            "live@mk":[{"scope":"user","installPath":live_new.display().to_string(),"version":"2.0.0"}],
            "off@mk":[{"scope":"user","installPath":off.display().to_string(),"version":"1.0.0"}]
        }})
        .to_string(),
    );
    write(
        &home.join(".claude/settings.json"),
        &json!({"enabledPlugins":{"live@mk":true,"off@mk":false},"deniedMcpServers":[{"serverName":"denied-one"}]}).to_string(),
    );
    write(
        &home.join(".claude.json"),
        &json!({
            "oauthAccount":{"emailAddress":"private@example.com","organizationName":"SECRET-ORG"},
            "userID":"USER-ID-123",
            "mcpServers":{
                "alpha":{"type":"stdio","command":"npx","args":["-y","@scope/alpha-mcp@1.0.0"],"env":{"ALPHA_TOKEN":"ghp_abcdefghijklmnopqrstuvwxyz0123456789"}},
                "shared":{"command":"node","args":["C:\\tools\\shared\\index.js","--api-key","sk-live-ABCDEFGH12345"]},
                "remote":{"type":"http","url":"https://api.example.com/mcp?token=tok_abcdef123456&x=1","headers":{"Authorization":"Bearer SECRETBEARER"}},
                "ephemeral":{"command":"node","args":["C:\\Users\\u\\AppData\\Local\\npm-cache\\_npx\\8f3a1c2b9d4e5f60\\node_modules\\x\\i.js"]},
                "denied-one":{"command":"node","args":["x.js"]}
            },
            "projects":{
                "C:/WINDOWS/System32":{"mcpServers":{"sysroot":{"command":"npx","args":["-y","sysroot"]}}},
                "C:/gone/project":{"mcpServers":{"orphan":{"command":"npx","args":["-y","orphan"]}}}
            }
        })
        .to_string(),
    );
    write(
        &home.join(".codex/config.toml"),
        r#"
[mcp_servers.shared]
command = "node"
args = ["C:\\tools\\shared\\index.js", "--api-key", "sk-live-ABCDEFGH12345"]

[mcp_servers.alpha]
command = "npx"
args = ["-y", "@scope/alpha-mcp@2.0.0"]
env = { ALPHA_TOKEN = "toml-secret-value-999" }

[mcp_servers.remote]
url = "https://api.example.com/mcp"
bearer_token_env_var = "REMOTE_TOKEN"

[mcp_servers.off]
command = "node"
enabled = false

[plugins."live@mk"]
enabled = false
"#,
    );
    Fixture {
        _dir: dir,
        home,
        proj,
    }
}

fn run(f: &Fixture, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_mcp-scout"))
        .args([
            "--home",
            f.home.to_str().unwrap(),
            "--cwd",
            f.proj.to_str().unwrap(),
        ])
        .args(args)
        .env("ProgramData", f._dir.path().join("pd")) // never read the real managed policy
        .output()
        .unwrap()
}

/// The scan `run(["scan", "--json", ..extra])` performs, with raw names.
fn scan_json(f: &Fixture, extra: &[&str]) -> Value {
    use mcp_scout::model::Agent;
    let which: &[Agent] = match extra {
        [] => &[Agent::Claude, Agent::Codex],
        ["--agent", "codex"] => &[Agent::Codex],
        _ => panic!("unsupported test arguments {extra:?}"),
    };
    common::view_for(&f.home, &f.proj, &f._dir.path().join("pd"), None, which)
}

fn names(v: &Value, agent: &str) -> Vec<String> {
    v["servers"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["agent"] == agent && s["state"] != "excluded")
        .map(|s| s["name"].as_str().unwrap().to_string())
        .collect()
}

fn has_finding(v: &Value, code: &str, server: Option<&str>) -> Option<Value> {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["code"] == code && server.is_none_or(|s| f["server"] == s))
        .cloned()
}

#[test]
fn effective_config_excludes_obsolete_caches_and_disabled_plugins() {
    let f = fixture();
    let v = scan_json(&f, &[]);
    let claude = names(&v, "claude");
    assert!(claude.contains(&"live-server".to_string()), "{claude:?}");
    assert!(
        !claude.contains(&"stale-server".to_string()),
        "obsolete cache leaked: {claude:?}"
    );
    assert!(
        !claude.contains(&"off-server".to_string()),
        "disabled plugin leaked: {claude:?}"
    );
    assert!(
        !claude.contains(&"denied-one".to_string()),
        "denied server active"
    );
    let excl = v["excluded"].to_string();
    // Version names are configuration-derived and no longer shown; the count is.
    assert!(
        excl.contains("1 obsolete plugin cache version(s)"),
        "{excl}"
    );
    assert!(excl.contains("off@mk"), "{excl}");
    // Plugin ids embed marketplace names: the CLI shows them as opaque ids.
    let cli = String::from_utf8_lossy(&run(&f, &["scan", "--json"]).stdout).to_string();
    let cv: Value = serde_json::from_str(&cli).unwrap();
    let cexcl = cv["excluded"].to_string();
    assert!(
        !cli.contains("off@mk") && cexcl.contains("plugin-"),
        "{cexcl}"
    );
    // Codex has the same plugin disabled.
    assert!(excl.contains("plugin disabled"));
    // disabled-in-config Codex server is listed but not active
    assert!(!names(&v, "codex").contains(&"off".to_string()));
}

#[test]
fn credentials_and_account_metadata_never_reach_any_output() {
    let f = fixture();
    for args in [
        vec!["scan"],
        vec!["scan", "--json"],
        vec!["diagnose", "alpha"],
        vec!["diagnose", "alpha", "--json"],
        vec!["diagnose", "remote", "--json"],
        vec!["diagnose", "shared"],
        vec!["resources"],
        vec!["resources", "--json"],
    ] {
        let o = run(&f, &args);
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        for s in SECRETS {
            assert!(!all.contains(s), "{args:?} leaked {s}");
        }
    }
    // The diagnosis still says that environment variables are configured (count only:
    // variable names are configuration-derived and are not shown).
    let o = run(&f, &["diagnose", "alpha"]);
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains("env:     1 variable(s)"), "{out}");
    assert!(!out.contains("ALPHA_TOKEN"), "{out}");
}

#[test]
fn drift_distinguishes_duplication_from_conflict() {
    let f = fixture();
    let v = scan_json(&f, &[]);
    let dup = has_finding(&v, "intentional-duplicate", Some("shared"))
        .expect("shared is an expected duplicate");
    assert_eq!(dup["severity"], "info");
    let drift = has_finding(&v, "arg-drift", Some("alpha")).expect("pinned versions differ");
    assert_eq!(drift["severity"], "problem");
    // remote: same endpoint, but the query string differs between agents
    assert!(has_finding(&v, "arg-drift", Some("remote")).is_some());
}

#[test]
fn fragile_paths_and_suspicious_scopes_are_reported() {
    let f = fixture();
    let v = scan_json(&f, &[]);
    let npx = has_finding(&v, "ephemeral-npx-cache", Some("ephemeral")).expect("npx cache");
    // Heuristic path findings are warnings (second review, item 5).
    assert_eq!(npx["status"], "warning");
    assert!(has_finding(&v, "suspicious-scope", Some("sysroot")).is_some());
    assert!(has_finding(&v, "orphaned-scope", Some("orphan")).is_some());
    assert!(has_finding(&v, "inline-credential", Some("alpha")).is_some());
    assert!(has_finding(&v, "path-missing", Some("shared")).is_some()); // C:\tools\... does not exist
}

#[test]
fn clean_config_produces_no_problem_findings() {
    let dir = TempDir::new().unwrap();
    let home = dir.path().join("home");
    let proj = dir.path().join("proj");
    fs::create_dir_all(&proj).unwrap();
    let tool = proj.join("srv.js");
    write(&tool, "//");
    let node = std::env::current_exe().unwrap(); // any existing absolute file
    let def = json!({"command": node.display().to_string(), "args":[tool.display().to_string()]});
    write(
        &home.join(".claude.json"),
        &json!({"mcpServers":{"good":def.clone()}}).to_string(),
    );
    write(
        &home.join(".codex/config.toml"),
        &format!(
            "[mcp_servers.good]\ncommand = '{}'\nargs = ['{}']\n",
            node.display(),
            tool.display()
        ),
    );
    let f = Fixture {
        _dir: dir,
        home,
        proj,
    };
    let v = scan_json(&f, &[]);
    let problems: Vec<_> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|x| x["severity"] == "problem")
        .collect();
    // temp dirs can legitimately match the temp-path heuristic; nothing else may appear
    assert!(
        problems.iter().all(|p| p["code"] == "ephemeral-temp"),
        "{problems:?}"
    );
    assert!(has_finding(&v, "intentional-duplicate", Some("good")).is_some());
}

#[test]
fn agent_filter_and_diagnose() {
    let f = fixture();
    let v = scan_json(&f, &["--agent", "codex"]);
    assert!(names(&v, "claude").is_empty());
    assert!(!names(&v, "codex").is_empty());
    assert!(
        has_finding(&v, "intentional-duplicate", None).is_none(),
        "no drift with a single agent"
    );

    // Selected by the exact configured name; reported under an opaque id.
    let o = run(&f, &["diagnose", "alpha", "--json"]);
    assert!(o.status.success());
    let d: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(d["definitions"].as_array().unwrap().len(), 2);
    let id = d["name"].as_str().unwrap().to_string();
    assert!(id.starts_with("server-"), "{id}");
    let o = run(&f, &["diagnose", &id, "--json"]);
    let again: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(
        again["definitions"], d["definitions"],
        "id selects the same server"
    );

    // Names are exact and nothing is suggested (suggestions would disclose names).
    for wrong in ["ALPHA", "alph"] {
        let o = run(&f, &["diagnose", wrong]);
        assert_eq!(o.status.code(), Some(2));
        assert!(
            !String::from_utf8_lossy(&o.stderr)
                .to_lowercase()
                .contains("alph")
        );
    }
}

fn snapshot(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = vec![];
    fn walk(p: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
        for e in fs::read_dir(p).unwrap().flatten() {
            let path = e.path();
            if path.is_dir() {
                walk(&path, out);
            } else {
                out.push((path.clone(), fs::read(&path).unwrap()));
            }
        }
    }
    walk(root, &mut out);
    out.sort();
    out
}

#[test]
fn scanning_never_modifies_config() {
    let f = fixture();
    let before = snapshot(f._dir.path());
    for args in [
        vec!["scan"],
        vec!["scan", "--json"],
        vec!["diagnose", "alpha"],
        vec!["resources"],
    ] {
        run(&f, &args);
    }
    assert!(
        before == snapshot(f._dir.path()),
        "files changed or were created"
    );
}

#[test]
fn unparseable_config_is_unknown_not_a_crash() {
    let f = fixture();
    write(
        &f.home.join(".codex/config.toml"),
        "this is = = not toml [[[ with ghp_abcdefghijklmnopqrstuvwxyz0123456789",
    );
    let o = run(&f, &["scan", "--json"]);
    assert!(o.status.success());
    let all = String::from_utf8_lossy(&o.stdout).to_string();
    let v: Value = serde_json::from_str(&all).unwrap();
    let f = has_finding(&v, "unreadable-config", None).expect("unknown finding");
    assert_eq!(f["status"], "unknown");
    assert!(!all.contains("ghp_"));
}
