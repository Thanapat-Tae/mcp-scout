//! Regression tests for the third independent review of 212f339.
//! Synthetic data only; no drive mapping is changed and no network path is contacted.

mod common;

use mcp_scout::model::{Agent, Scope, ScopeKind, Server, SourceKind, Status};
use mcp_scout::parse::parse_server;
use mcp_scout::procs::{RawProc, classify};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

struct T {
    dir: TempDir,
}

fn put(p: &Path, s: &str) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, s).unwrap();
}

impl T {
    fn new() -> T {
        let t = T {
            dir: TempDir::new().unwrap(),
        };
        fs::create_dir_all(t.proj()).unwrap();
        fs::create_dir_all(t.home()).unwrap();
        t
    }
    fn home(&self) -> PathBuf {
        self.dir.path().join("home")
    }
    fn proj(&self) -> PathBuf {
        self.dir.path().join("proj")
    }
    fn claude_json(&self, v: Value) {
        put(&self.home().join(".claude.json"), &v.to_string());
    }
    fn codex(&self, s: &str) {
        put(&self.home().join(".codex/config.toml"), s);
    }
    fn cmd_raw(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_mcp-scout"))
            .args(args)
            .env("ProgramData", self.dir.path().join("pd"))
            .env("ProgramW6432", self.dir.path().join("pf"))
            .env("ProgramFiles", self.dir.path().join("pf"))
            .output()
            .unwrap()
    }
    fn cmd(&self, args: &[&str]) -> Output {
        let (h, c) = (self.home(), self.proj());
        let mut a = vec!["--home", h.to_str().unwrap(), "--cwd", c.to_str().unwrap()];
        a.extend_from_slice(args);
        self.cmd_raw(&a)
    }
    fn view_in(&self, cwd: &Path) -> Value {
        let pf = self.dir.path().join("pf");
        common::view(&self.home(), cwd, &self.dir.path().join("pd"), Some(&pf))
    }
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn effective<'a>(v: &'a Value, agent: &str, name: &str) -> Vec<&'a Value> {
    v["servers"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["agent"] == agent && s["name"] == name)
        .collect()
}

fn active(v: &Value, agent: &str, name: &str) -> bool {
    effective(v, agent, name)
        .iter()
        .any(|s| s["state"] == "active")
}

// ---------- 1. CLI errors and public names ----------

#[test]
fn argument_parser_errors_do_not_echo_input() {
    let t = T::new();
    for args in [
        vec!["scan", "--agent", "sk-cliinputsynthetic999", "--json"],
        vec!["sk-cliinputsynthetic999"],
        vec!["scan", "--sk-cliinputsynthetic999"],
        vec!["diagnose"],
    ] {
        let o = t.cmd_raw(&args);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {}", text(&o));
        assert!(
            !text(&o).to_lowercase().contains("cliinputsynthetic"),
            "{args:?} echoed input: {}",
            text(&o)
        );
        assert!(!text(&o).is_empty(), "{args:?}: no error message at all");
    }
    // Help stays available.
    let h = t.cmd_raw(&["--help"]);
    assert!(h.status.success() && String::from_utf8_lossy(&h.stdout).contains("diagnose"));
}

#[test]
fn unknown_plain_server_name_is_not_echoed() {
    let t = T::new();
    t.claude_json(json!({"mcpServers":{"real":{"command":"node"}}}));
    for json in [false, true] {
        let mut a = vec!["diagnose", "syntheticMissingCredential"];
        if json {
            a.push("--json");
        }
        let o = t.cmd(&a);
        assert_eq!(o.status.code(), Some(2), "{}", text(&o));
        assert!(
            !text(&o)
                .to_lowercase()
                .contains("syntheticmissingcredential"),
            "{}",
            text(&o)
        );
    }
}

#[test]
fn configured_names_are_opaque_in_every_output() {
    let t = T::new();
    t.claude_json(json!({"mcpServers":{
        "demo:syntheticpw":{"command":"node","args":["s.js"]},
        "plainsyntheticname":{"command":"node","args":["t.js"]}
    }}));
    let mut outs = vec![];
    for args in [vec!["scan"], vec!["scan", "--json"]] {
        let o = t.cmd(&args);
        assert!(o.status.success(), "{}", text(&o));
        outs.push(text(&o));
    }
    // Diagnosis by the configured name still works (positive control) without echoing it.
    for name in ["demo:syntheticpw", "plainsyntheticname"] {
        for json in [false, true] {
            let mut a = vec!["diagnose", name];
            if json {
                a.push("--json");
            }
            let o = t.cmd(&a);
            assert!(o.status.success(), "diagnose {name}: {}", text(&o));
            outs.push(text(&o));
        }
    }
    let v: Value = serde_json::from_slice(&t.cmd(&["scan", "--json"]).stdout).unwrap();
    assert_eq!(v["servers"].as_array().unwrap().len(), 2, "{v}");
    for o in outs {
        assert!(
            !o.contains("syntheticpw") && !o.contains("plainsyntheticname"),
            "{o}"
        );
    }
}

#[test]
fn case_distinct_names_have_distinct_selectors() {
    let t = T::new();
    t.claude_json(json!({"mcpServers":{
        "Foo":{"command":"node","args":["a.js"]},
        "foo":{"command":"node","args":["b.js"]}
    }}));
    let o = t.cmd(&["diagnose", "foo", "--json"]);
    assert!(o.status.success(), "{}", text(&o));
    let d: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(d["definitions"].as_array().unwrap().len(), 1, "{d}");
}

// ---------- 3. path normalisation before trust, precedence and access ----------

#[test]
fn codex_trust_is_decided_for_the_normalised_directory() {
    let t = T::new();
    let base = t.dir.path().join("w");
    let (trusted, untrusted) = (base.join("trusted"), base.join("untrusted"));
    fs::create_dir_all(trusted.join(".git")).unwrap();
    fs::create_dir_all(untrusted.join(".git")).unwrap();
    put(
        &untrusted.join(".codex/config.toml"),
        "[mcp_servers.u]\ncommand = \"node\"\nargs = [\"u.js\"]\n",
    );
    t.codex(&format!(
        "[projects.'{}']\ntrust_level = \"trusted\"\n\n[projects.'{}']\ntrust_level = \"untrusted\"\n",
        trusted.display(),
        untrusted.display()
    ));
    let direct = t.view_in(&untrusted);
    assert!(effective(&direct, "codex", "u").is_empty(), "{direct}");
    let dotted = trusted.join("..").join("untrusted");
    let v = t.view_in(&dotted);
    assert!(
        effective(&v, "codex", "u").is_empty(),
        "untrusted project loaded through `..`: {v}"
    );
    // Positive control: the trusted sibling's layer is read through `..` too.
    put(
        &trusted.join(".codex/config.toml"),
        "[mcp_servers.tr]\ncommand = \"node\"\nargs = [\"t.js\"]\n",
    );
    let v = t.view_in(&untrusted.join("..").join("trusted"));
    assert!(active(&v, "codex", "tr"), "{v}");
}

#[test]
fn claude_project_entry_is_found_for_a_dotted_working_directory() {
    let t = T::new();
    fs::create_dir_all(t.proj().join(".git")).unwrap();
    fs::create_dir_all(t.proj().join("sub")).unwrap();
    t.claude_json(json!({"projects":{t.proj().display().to_string():
        {"mcpServers":{"loc":{"command":"node","args":["l.js"]}}}}}));
    let v = t.view_in(&t.proj().join("sub").join(".."));
    assert!(active(&v, "claude", "loc"), "{v}");
}

// ---------- 4. Claude approvals in an untrusted workspace ----------

#[test]
fn user_settings_approval_applies_in_an_untrusted_workspace() {
    let t = T::new();
    t.claude_json(json!({}));
    put(
        &t.proj().join(".mcp.json"),
        &json!({"mcpServers":{"pj":{"command":"node","args":["x.js"]},
                              "self":{"command":"node","args":["y.js"]}}})
        .to_string(),
    );
    put(
        &t.home().join(".claude/settings.json"),
        &json!({"enabledMcpjsonServers":["pj"]}).to_string(),
    );
    // A repository cannot approve its own servers while untrusted.
    put(
        &t.proj().join(".claude/settings.json"),
        &json!({"enabledMcpjsonServers":["self"]}).to_string(),
    );
    let v = t.view_in(&t.proj());
    assert!(active(&v, "claude", "pj"), "{v}");
    let s = effective(&v, "claude", "self");
    assert!(s.len() == 1 && s[0]["state"] == "unknown", "{v}");
}

#[test]
fn managed_settings_approval_applies_in_an_untrusted_workspace() {
    let t = T::new();
    t.claude_json(json!({}));
    put(
        &t.proj().join(".mcp.json"),
        &json!({"mcpServers":{"pj":{"command":"node","args":["x.js"]}}}).to_string(),
    );
    put(
        &t.dir.path().join("pf/ClaudeCode/managed-settings.json"),
        &json!({"enableAllProjectMcpServers":true}).to_string(),
    );
    assert!(active(&t.view_in(&t.proj()), "claude", "pj"));
}

// ---------- 5. process matching evidence ----------

fn srv(name: &str, v: Value) -> Server {
    parse_server(
        Agent::Claude,
        name,
        Scope {
            kind: ScopeKind::User,
            path: None,
        },
        SourceKind::Unspecified,
        &v,
    )
}

fn p(pid: u32, ppid: u32, name: &str, cmd: &[&str], run_secs: u64) -> RawProc {
    RawProc {
        pid,
        ppid: Some(ppid),
        name: name.into(),
        cmd: cmd.iter().map(|s| s.to_string()).collect(),
        rss: 10 << 20,
        cpu: 0.0,
        run_secs,
    }
}

fn host() -> RawProc {
    p(1, 0, "claude.exe", &["claude"], 1000)
}

fn conf(servers: &[Server], child: RawProc) -> (Option<Status>, Option<Agent>) {
    let r = classify(&[host(), child], servers, 999);
    let t = r.trees.iter().find(|t| t.pid == 2);
    (t.map(|t| t.confidence), t.and_then(|t| t.owner))
}

#[test]
fn exact_launch_under_its_agent_is_verified() {
    let s = [srv(
        "a",
        json!({"command":"node","args":[r"C:\x\agent.js","--port","1"]}),
    )];
    let ok = p(
        2,
        1,
        "node.exe",
        &["node", r"C:\x\agent.js", "--port=1"],
        10,
    );
    assert_eq!(conf(&s, ok), (Some(Status::Verified), Some(Agent::Claude)));
    let n = [srv(
        "n",
        json!({"command":"npx","args":["-y","review-mcp@1.0.0"]}),
    )];
    let wrapped = p(
        2,
        1,
        "cmd.exe",
        &[
            r"C:\WINDOWS\system32\cmd.exe",
            "/d",
            "/s",
            "/c",
            "npx -y review-mcp@1.0.0",
        ],
        10,
    );
    // Grouped and attributed, but a cmd.exe wrapper is at most a warning (sixth review).
    assert_eq!(conf(&n, wrapped).0, Some(Status::Warning));
}

#[test]
fn a_different_interpreter_is_not_verified() {
    let s = [srv(
        "a",
        json!({"command":"node","args":[r"C:\x\agent.js"]}),
    )];
    let c = conf(&s, p(2, 1, "python.exe", &["python", r"C:\x\agent.js"], 10)).0;
    assert!(c.is_some() && c != Some(Status::Verified), "{c:?}");
}

#[test]
fn the_script_as_an_argument_of_another_script_is_not_verified() {
    let s = [srv(
        "a",
        json!({"command":"node","args":[r"C:\x\agent.js"]}),
    )];
    let c = conf(
        &s,
        p(
            2,
            1,
            "node.exe",
            &["node", r"C:\x\other.js", r"C:\x\agent.js"],
            10,
        ),
    )
    .0;
    assert!(c.is_some() && c != Some(Status::Verified), "{c:?}");
}

#[test]
fn a_different_version_pin_is_not_verified() {
    let s = [srv(
        "n",
        json!({"command":"npx","args":["-y","review-mcp@1.0.0"]}),
    )];
    let c = conf(
        &s,
        p(2, 1, "npx.exe", &["npx", "-y", "review-mcp@2.0.0"], 10),
    )
    .0;
    assert!(c.is_some() && c != Some(Status::Verified), "{c:?}");
}

#[test]
fn a_parent_newer_than_its_child_is_not_an_owner() {
    let s = [srv(
        "a",
        json!({"command":"node","args":[r"C:\x\agent.js"]}),
    )];
    let young_host = p(1, 0, "claude.exe", &["claude"], 5);
    let child = p(2, 1, "node.exe", &["node", r"C:\x\agent.js"], 100);
    let r = classify(&[young_host, child], &s, 999);
    let t = r
        .trees
        .iter()
        .find(|t| t.pid == 2)
        .expect("process still listed");
    assert_eq!(t.owner, None, "{r:?}");
    assert_ne!(t.confidence, Status::Verified, "{r:?}");
}

// ---------- 6. versions and path heuristics ----------

#[test]
fn invalid_semver_is_never_authoritative() {
    let t = T::new();
    let cache = t.home().join(".codex/plugins/cache/mk/pl");
    for (ver, name) in [("1.0.0", "good"), ("1.0.0-rc.1", "rc"), ("99.0.0+!", "bad")] {
        put(
            &cache.join(ver).join(".mcp.json"),
            &json!({"mcpServers":{name:{"command":"node","args":["s.js"]}}}).to_string(),
        );
    }
    t.codex("[plugins.\"pl@mk\"]\nenabled = true\n");
    let v = t.view_in(&t.proj());
    assert!(active(&v, "codex", "good"), "{v}");
    assert!(effective(&v, "codex", "bad").is_empty(), "{v}");
    assert!(
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "plugin-version-ambiguous" && f["status"] == "unknown"),
        "{}",
        v["findings"]
    );
}

#[test]
fn npx_cache_heuristic_needs_the_cache_hash_shape() {
    let t = T::new();
    t.claude_json(json!({"mcpServers":{
        "legit":{"command":"node","args":[r"C:\work\_npx\12345678legitimate\x.js"]},
        "cache":{"command":"node","args":[r"C:\Users\x\AppData\Local\npm-cache\_npx\8f3a1c2b9d4e5f60\node_modules\x\i.js"]}
    }}));
    let v = t.view_in(&t.proj());
    let hit = |n: &str| {
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "ephemeral-npx-cache" && f["server"] == n)
    };
    assert!(hit("cache"), "positive control: {}", v["findings"]);
    assert!(!hit("legit"), "{}", v["findings"]);
}
