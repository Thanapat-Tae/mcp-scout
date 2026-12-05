//! Regression tests for the independent review of afd9682 (findings F1-F8).
//! Output channels are tested through the binary; assertions about *which* definition won
//! use `common::view`, the same scan with raw names restored (public output is opaque).
//! Every test uses synthetic data only. Written first and run against the original
//! implementation to confirm each defect, then kept to prove the fix.

mod common;

use mcp_scout::model::{Agent, Scope, ScopeKind, Server, SourceKind};
use mcp_scout::parse::parse_server;
use mcp_scout::procs::{RawProc, classify};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

// ---------- harness ----------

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
    fn cmd(&self, cwd: &Path, args: &[&str], envs: &[(&str, &str)]) -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_mcp-scout"));
        c.args([
            "--home",
            self.home().to_str().unwrap(),
            "--cwd",
            cwd.to_str().unwrap(),
        ])
        .args(args);
        c.env("ProgramData", self.dir.path().join("pd"))
            .env("ProgramW6432", self.dir.path().join("pf"))
            .env("ProgramFiles", self.dir.path().join("pf"));
        for (k, v) in envs {
            c.env(k, v);
        }
        c.output().unwrap()
    }
    /// The scan `cmd(cwd, ["scan", "--json"])` performs, with raw names.
    fn scan_in(&self, cwd: &Path) -> Value {
        let pf = self.dir.path().join("pf");
        common::view(&self.home(), cwd, &self.dir.path().join("pd"), Some(&pf))
    }
    fn scan(&self) -> Value {
        self.scan_in(&self.proj())
    }
}

fn server<'a>(v: &'a Value, agent: &str, name: &str) -> Option<&'a Value> {
    v["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["agent"] == agent && s["name"] == name)
}
fn active(v: &Value, agent: &str, name: &str) -> bool {
    server(v, agent, name).is_some_and(|s| s["state"] == "active")
}
fn finding(v: &Value, code: &str, name: &str) -> Option<Value> {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["code"] == code && f["server"] == name)
        .cloned()
}
fn any_problem(v: &Value, name: &str) -> bool {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["server"] == name && f["severity"] == "problem")
}

// ---------- F1: credential leakage ----------

const LEAKS: &[&str] = &[
    "SYNTHDASH9f8e7d",
    "SYNTHPWhunter2",
    "SUFFIXSYNTH123",
    "sk_live_SYNTHCMDKEY0001",
    "SYNTHENVVALUE777",
    "SYNTHQUERY555",
    "SYNTHENVMAP",
    "SYNTHUSER",
    "SYNTHPASS",
    "SYNTHFRAG",
];

fn leak_fixture() -> T {
    let t = T::new();
    t.claude_json(json!({"mcpServers":{
        "s_dash":{"command":"node","args":["srv.js","--token","-SYNTHDASH9f8e7d"]},
        "s_cmd":{"command":"cmd","args":["/c","tool.exe --password \"SYNTHPWhunter2 x\" --flag"]},
        "s_suffix":{"command":"node","args":["srv.js","--token=${SOME_VAR}SUFFIXSYNTH123"]},
        "s_skcmd":{"command":"sk_live_SYNTHCMDKEY0001"},
        "s_envexp":{"command":"%SYNTH_ENV_DIR%\\missing\\x.exe"},
        "s_url":{"url":"https://api.example.com/mcp?api%5Fkey=SYNTHQUERY555&ok=1"},
        "s_ctl":{"url":"https://SYNTHUSER:SYNTHPASS@api.example.com/mcp#SYNTHFRAG","env":{"K":"SYNTHENVMAP"}}
    }}));
    t
}

#[test]
fn f1_no_credential_reaches_scan_or_diagnose_output() {
    let t = leak_fixture();
    let envs = [("SYNTH_ENV_DIR", "SYNTHENVVALUE777")];
    let mut outs: Vec<(String, String)> = vec![];
    for args in [vec!["scan"], vec!["scan", "--json"]] {
        let o = t.cmd(&t.proj(), &args, &envs);
        outs.push((
            format!("{args:?}"),
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
        ));
    }
    for name in [
        "s_dash", "s_cmd", "s_suffix", "s_skcmd", "s_envexp", "s_url", "s_ctl",
    ] {
        for json in [false, true] {
            let mut args = vec!["diagnose", name];
            if json {
                args.push("--json");
            }
            let o = t.cmd(&t.proj(), &args, &envs);
            outs.push((
                format!("{args:?}"),
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                ),
            ));
        }
    }
    // Positive controls: scan lists every server (by id) and each diagnosis succeeded.
    let ids = outs[0].1.matches("server-").count();
    assert!(ids >= 7, "scan must still list servers: {}", outs[0].1);
    assert!(
        outs[2..]
            .iter()
            .all(|(_, o)| o.contains("diagnose") || o.contains("definitions")),
        "a diagnosis failed"
    );
    for (what, out) in &outs {
        for s in LEAKS {
            assert!(!out.contains(s), "{what} leaked {s}");
        }
    }
}

fn proc(pid: u32, ppid: u32, name: &str, cmd: &[&str], mb: u64) -> RawProc {
    RawProc {
        pid,
        ppid: Some(ppid),
        name: name.into(),
        cmd: cmd.iter().map(|s| s.to_string()).collect(),
        rss: mb << 20,
        cpu: 0.0,
        run_secs: 10,
    }
}
fn srv(agent: Agent, name: &str, kind: ScopeKind, v: Value) -> Server {
    parse_server(
        agent,
        name,
        Scope { kind, path: None },
        SourceKind::Unspecified,
        &v,
    )
}

#[test]
fn f1_process_command_lines_expose_no_argument_values() {
    let servers = vec![srv(
        Agent::Claude,
        "srv",
        ScopeKind::User,
        json!({"command":"node","args":["srv.js"]}),
    )];
    let raw = vec![
        proc(1, 0, "claude.exe", &["claude"], 10),
        proc(
            2,
            1,
            "node.exe",
            &[
                "node",
                "srv.js",
                "--token",
                "-PROCDASH123",
                "--opt",
                "weirdvalue123",
                "positionalsecret456",
            ],
            10,
        ),
    ];
    let r = classify(&raw, &servers, 999);
    assert_eq!(r.trees.len(), 1, "process should still be attributed");
    let labels = mcp_scout::public::Labels::build(
        servers.iter().map(|s| s.name.as_str()),
        std::iter::empty(),
    );
    let p = mcp_scout::public::resources(&r, &labels);
    let j = serde_json::to_string(&p).unwrap() + &mcp_scout::report::render_resources(&p);
    for s in ["PROCDASH123", "weirdvalue123", "positionalsecret456"] {
        assert!(!j.contains(s), "process output leaked {s}: {j}");
    }
}

// ---------- F2: Claude approvals, deny rules, managed policy ----------

#[test]
fn f2_user_settings_approval_activates_project_mcp_json() {
    let t = T::new();
    // No workspace trust: an approval in user settings applies regardless (third review).
    t.claude_json(json!({}));
    put(
        &t.proj().join(".mcp.json"),
        &json!({"mcpServers":{"pj":{"command":"node","args":["x.js"]}}}).to_string(),
    );
    put(
        &t.home().join(".claude/settings.json"),
        &json!({"enabledMcpjsonServers":["pj"]}).to_string(),
    );
    let v = t.scan();
    assert!(
        active(&v, "claude", "pj"),
        "{:?}",
        server(&v, "claude", "pj")
    );
}

#[test]
fn f2_denied_command_rule_excludes_matching_server_only() {
    let t = T::new();
    t.claude_json(json!({"mcpServers":{
        "d":{"command":"node","args":["deny.js"]},
        "k":{"command":"node","args":["keep.js"]}}}));
    put(
        &t.home().join(".claude/settings.json"),
        &json!({"deniedMcpServers":[{"serverCommand":["node","deny.js"]}]}).to_string(),
    );
    let v = t.scan();
    assert!(!active(&v, "claude", "d"));
    assert!(active(&v, "claude", "k"));
}

#[test]
fn f2_managed_mcp_json_in_program_files_takes_exclusive_control() {
    let t = T::new();
    t.claude_json(json!({"mcpServers":{"u":{"command":"node","args":["u.js"]}}}));
    put(
        &t.dir.path().join("pf/ClaudeCode/managed-mcp.json"),
        &json!({"mcpServers":{"managed":{"command":"node","args":["m.js"]}}}).to_string(),
    );
    let v = t.scan();
    assert!(active(&v, "claude", "managed"));
    assert!(
        !active(&v, "claude", "u"),
        "unmanaged server must not be active under exclusive control"
    );
}

// ---------- F3: discovery layers and overrides ----------

fn trust(t: &T, extra: &str) {
    t.codex(&format!(
        "[projects.'{}']\ntrust_level = \"trusted\"\n\n{extra}",
        t.proj().display()
    ));
}

#[test]
fn f3_codex_nested_project_override_wins() {
    let t = T::new();
    trust(
        &t,
        "[mcp_servers.x]\ncommand = \"npx\"\nargs = [\"-y\", \"pkg-user\"]\n",
    );
    let nested = t.proj().join("nested");
    put(
        &t.proj().join(".codex/config.toml"),
        "[mcp_servers.x]\ncommand = \"npx\"\nargs = [\"-y\", \"pkg-root\"]\n",
    );
    put(
        &nested.join(".codex/config.toml"),
        "[mcp_servers.x]\ncommand = \"npx\"\nargs = [\"-y\", \"pkg-nested\"]\n",
    );
    let v = t.scan_in(&nested);
    let x = server(&v, "codex", "x").expect("x");
    assert_eq!(x["source"], "codex-project-config", "{x}");
    // Arguments are not part of the public output; check the winner at library level.
    let ctx = mcp_scout::paths::Context::detect(Some(t.home()), Some(nested.clone())).unwrap();
    let scan = mcp_scout::agents::codex::discover(&ctx);
    let eff: Vec<_> = scan.effective().filter(|s| s.name == "x").collect();
    assert_eq!(eff.len(), 1);
    assert_eq!(eff[0].args, ["-y", "pkg-nested"]);
    assert_eq!(
        v["servers"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|s| s["agent"] == "codex" && s["name"] == "x" && s["state"] == "active")
            .count(),
        1
    );
}

#[test]
fn f3_codex_project_disable_overrides_user_definition() {
    let t = T::new();
    trust(
        &t,
        "[mcp_servers.u]\ncommand = \"npx\"\nargs = [\"-y\", \"pkg-u\"]\n",
    );
    put(
        &t.proj().join(".codex/config.toml"),
        "[mcp_servers.u]\nenabled = false\n",
    );
    let v = t.scan();
    assert!(!active(&v, "codex", "u"), "{:?}", server(&v, "codex", "u"));
}

#[test]
fn f3_codex_home_and_claude_config_dir_are_honoured() {
    let t = T::new();
    let (cx, cc, empty) = (
        t.dir.path().join("cx"),
        t.dir.path().join("cc"),
        t.dir.path().join("emptyhome"),
    );
    fs::create_dir_all(&empty).unwrap();
    put(
        &cx.join("config.toml"),
        "[mcp_servers.cx]\ncommand = \"npx\"\nargs = [\"-y\", \"pkg-cx\"]\n",
    );
    put(
        &cc.join(".claude.json"),
        &json!({"mcpServers":{"cc":{"command":"npx","args":["-y","pkg-cc"]}}}).to_string(),
    );
    let o = Command::new(env!("CARGO_BIN_EXE_mcp-scout"))
        .args(["--cwd", t.proj().to_str().unwrap(), "scan", "--json"])
        .env("USERPROFILE", &empty)
        .env("HOME", &empty)
        .env("CODEX_HOME", &cx)
        .env("CLAUDE_CONFIG_DIR", &cc)
        .env("ProgramData", t.dir.path().join("pd"))
        .env("ProgramFiles", t.dir.path().join("pf"))
        .output()
        .unwrap();
    // Names are opaque in output; each home holds exactly one server.
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    let live = |agent: &str| {
        v["servers"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|s| s["agent"] == agent && s["state"] == "active")
            .count()
    };
    assert_eq!(live("codex"), 1, "CODEX_HOME ignored: {v}");
    assert_eq!(live("claude"), 1, "CLAUDE_CONFIG_DIR ignored: {v}");
}

// ---------- F4: plugins ----------

fn claude_plugin(t: &T, enabled_in_user: bool) -> PathBuf {
    let ip = t.home().join(".claude/plugins/cache/mk/p/1.0.0");
    put(
        &ip.join(".mcp.json"),
        &json!({"mcpServers":{"ps":{"command":"node","args":["${CLAUDE_PLUGIN_ROOT}/s.mjs"]}}})
            .to_string(),
    );
    put(
        &t.home().join(".claude/plugins/installed_plugins.json"),
        &json!({"version":2,"plugins":{"p@mk":[{"scope":"user","installPath":ip.display().to_string(),"version":"1.0.0"}]}}).to_string(),
    );
    put(
        &t.home().join(".claude/settings.json"),
        &json!({"enabledPlugins":{"p@mk":enabled_in_user}}).to_string(),
    );
    t.claude_json(json!({}));
    ip
}

#[test]
fn f4_claude_project_local_plugin_disable_applies_from_subdirectories() {
    let t = T::new();
    claude_plugin(&t, true);
    fs::create_dir_all(t.proj().join(".git")).unwrap();
    put(
        &t.proj().join(".claude/settings.local.json"),
        &json!({"enabledPlugins":{"p@mk":false}}).to_string(),
    );
    let sub = t.proj().join("sub");
    fs::create_dir_all(&sub).unwrap();
    assert!(
        !active(&t.scan_in(&t.proj()), "claude", "ps"),
        "disabled at project root"
    );
    assert!(
        !active(&t.scan_in(&sub), "claude", "ps"),
        "reappeared one directory below the project root"
    );
}

fn codex_plugin_cache(t: &T, version: &str, server: &str) {
    put(
        &t.home()
            .join(format!(".codex/plugins/cache/m/p/{version}/.mcp.json")),
        &json!({"mcpServers":{server:{"command":"node","args":["s.js"]}}}).to_string(),
    );
}

#[test]
fn f4_codex_plugin_disabled_by_trusted_project_config() {
    let t = T::new();
    trust(&t, "[plugins.\"p@m\"]\nenabled = true\n");
    put(
        &t.proj().join(".codex/config.toml"),
        "[plugins.\"p@m\"]\nenabled = false\n",
    );
    codex_plugin_cache(&t, "1.0.0", "cp");
    assert!(!active(&t.scan(), "codex", "cp"));
}

#[test]
fn f4_codex_plugin_with_empty_table_defaults_to_enabled() {
    let t = T::new();
    t.codex("[plugins.\"p@m\"]\n");
    codex_plugin_cache(&t, "1.0.0", "cp");
    assert!(active(&t.scan(), "codex", "cp"));
}

#[test]
fn f4_codex_selects_highest_version_not_newest_timestamp() {
    let t = T::new();
    t.codex("[plugins.\"p@m\"]\nenabled = true\n");
    codex_plugin_cache(&t, "2.0.0", "v2");
    std::thread::sleep(std::time::Duration::from_millis(60));
    codex_plugin_cache(&t, "1.0.0", "v1"); // newer timestamp, lower version
    let v = t.scan();
    assert!(active(&v, "codex", "v2"));
    assert!(!active(&v, "codex", "v1"));
}

#[test]
fn f4_codex_prefers_local_plugin_directory() {
    let t = T::new();
    t.codex("[plugins.\"p@m\"]\nenabled = true\n");
    codex_plugin_cache(&t, "local", "vl");
    std::thread::sleep(std::time::Duration::from_millis(60));
    codex_plugin_cache(&t, "9.0.0", "v9"); // newer timestamp and higher version
    let v = t.scan();
    assert!(active(&v, "codex", "vl"));
    assert!(!active(&v, "codex", "v9"));
}

// ---------- F5: drift ----------

fn drift_fixture(claude: Value, codex: &str) -> Value {
    let t = T::new();
    t.claude_json(claude);
    t.codex(codex);
    t.scan()
}

#[test]
fn f5_out_of_scope_project_definition_does_not_create_conflict() {
    let v = drift_fixture(
        json!({"mcpServers":{"x":{"command":"npx","args":["-y","pkg"]}},
               "projects":{"C:/elsewhere/other":{"mcpServers":{"x":{"command":"npx","args":["-y","other-pkg"]}}}}}),
        "[mcp_servers.x]\ncommand = \"npx\"\nargs = [\"-y\", \"pkg\"]\n",
    );
    assert!(
        finding(&v, "name-conflict", "x").is_none(),
        "out-of-scope definition drove drift"
    );
    assert!(finding(&v, "intentional-duplicate", "x").is_some());
}

#[test]
fn f5_same_basename_different_directory_is_not_equivalent() {
    let v = drift_fixture(
        json!({"mcpServers":{"x":{"command":"C:\\a\\tool.exe","args":["serve"]}}}),
        "[mcp_servers.x]\ncommand = 'C:\\b\\tool.exe'\nargs = [\"serve\"]\n",
    );
    assert!(
        finding(&v, "equivalent-duplicate", "x").is_none()
            && finding(&v, "intentional-duplicate", "x").is_none()
    );
    assert!(
        any_problem(&v, "x") && v["findings"].to_string().contains("drift")
            || v["findings"].to_string().contains("conflict")
    );
}

#[test]
fn f5_differing_url_query_values_are_drift() {
    let v = drift_fixture(
        json!({"mcpServers":{"x":{"url":"https://h.example.com/mcp?api_key=AAA111"}}}),
        "[mcp_servers.x]\nurl = \"https://h.example.com/mcp?api_key=BBB222\"\n",
    );
    assert!(
        finding(&v, "intentional-duplicate", "x").is_none()
            && finding(&v, "equivalent-duplicate", "x").is_none()
    );
    assert!(any_problem(&v, "x"));
}

#[test]
fn f5_agent_name_variant_is_limited_to_context_style_flags() {
    let v = drift_fixture(
        json!({"mcpServers":{"x":{"command":"serve","args":["--data-dir=C:\\claude\\data"]},"y":{"command":"serve","args":["--context=claude-code"]}}}),
        "[mcp_servers.x]\ncommand = \"serve\"\nargs = [\"--data-dir=C:\\\\codex\\\\data\"]\n[mcp_servers.y]\ncommand = \"serve\"\nargs = [\"--context=codex\"]\n",
    );
    assert!(
        finding(&v, "agent-specific-variant", "x").is_none(),
        "data dirs are real drift"
    );
    assert!(any_problem(&v, "x"));
    assert!(
        finding(&v, "agent-specific-variant", "y").is_some(),
        "context flag stays an expected variant"
    );
}

// ---------- F6: process matching, ownership, tree boundaries ----------

#[test]
fn f6_backup_script_is_not_a_verified_match() {
    let servers = vec![srv(
        Agent::Claude,
        "x",
        ScopeKind::User,
        json!({"command":"node","args":["x-mcp.js"]}),
    )];
    let raw = vec![proc(2, 0, "node.exe", &["node", "test-x-mcp.js.bak"], 10)];
    let r = classify(&raw, &servers, 999);
    assert!(
        r.trees.iter().all(|t| t.servers.is_empty()),
        "backup file matched as server: {:?}",
        r.trees
    );
}

#[test]
fn f6_lookalike_host_name_is_not_an_agent() {
    let servers = vec![srv(
        Agent::Codex,
        "x",
        ScopeKind::User,
        json!({"command":"node","args":["x-mcp.js"]}),
    )];
    let raw = vec![
        proc(1, 0, "codex-backup.exe", &["codex-backup"], 10),
        proc(2, 1, "node.exe", &["node", "x-mcp.js"], 10),
    ];
    let r = classify(&raw, &servers, 999);
    assert!(
        r.trees[0].owner.is_none(),
        "codex-backup.exe accepted as Codex: {:?}",
        r.trees[0].owner
    );
}

#[test]
fn f6_active_definition_suppresses_disabled_warning() {
    let mut off = srv(
        Agent::Claude,
        "x",
        ScopeKind::Local,
        json!({"command":"node","args":["x.js"]}),
    );
    off.state = mcp_scout::model::State::Excluded;
    let on = srv(
        Agent::Claude,
        "x",
        ScopeKind::User,
        json!({"command":"node","args":["x.js"]}),
    );
    let r = classify(
        &[proc(2, 0, "node.exe", &["node", "x.js"], 10)],
        &[off, on],
        999,
    );
    assert!(
        r.findings.iter().all(|f| f.code != "running-but-disabled"),
        "{:?}",
        r.findings
    );
}

#[test]
fn f6_tree_excludes_the_agent_host_and_its_other_children() {
    let servers = vec![srv(
        Agent::Claude,
        "x",
        ScopeKind::User,
        json!({"command":"node","args":["x.js"]}),
    )];
    let raw = vec![
        proc(10, 0, "node.exe", &["node", "x.js"], 60),
        proc(11, 10, "claude.exe", &["claude"], 600),
        proc(12, 11, "node.exe", &["node", "other.js"], 40),
    ];
    let r = classify(&raw, &servers, 999);
    for t in &r.trees {
        assert!(
            t.rss_mb < 100.0,
            "tree swallowed the agent: {} MB, {} procs",
            t.rss_mb,
            t.processes
        );
    }
}

// ---------- F7: no filesystem access to non-local paths ----------

#[test]
fn f7_unc_paths_are_skipped_and_reported_unknown() {
    let t = T::new();
    let unc = r"\\127.0.0.1\mcp-scout-synthetic\x.exe";
    t.claude_json(json!({
        "mcpServers":{"net":{"command":unc,"args":[r"\\127.0.0.1\mcp-scout-synthetic\a.js"]}},
        "projects":{r"\\127.0.0.1\mcp-scout-synthetic\proj":{"mcpServers":{"netproj":{"command":"node"}}}}
    }));
    let v = t.scan();
    assert!(
        finding(&v, "command-missing", "net").is_none(),
        "filesystem was queried for a UNC path"
    );
    assert!(finding(&v, "path-missing", "net").is_none());
    assert!(finding(&v, "orphaned-scope", "netproj").is_none());
    let skipped = finding(&v, "remote-path-skipped", "net").expect("skip must be reported");
    assert_eq!(skipped["status"], "unknown");
}

// ---------- F8: path-check certainty and input errors ----------

#[test]
fn f8_relative_executable_resolves_under_cwd_and_is_never_verified_missing() {
    let t = T::new();
    put(&t.proj().join("bin/tool.exe"), "x");
    t.claude_json(json!({"mcpServers":{
        "present":{"command":".\\bin\\tool.exe"},
        "absent":{"command":".\\bin\\nothere.exe"}}}));
    let v = t.scan();
    assert!(
        finding(&v, "command-missing", "present").is_none(),
        "relative executable under --cwd reported missing"
    );
    if let Some(f) = finding(&v, "command-missing", "absent") {
        assert_ne!(
            f["status"], "verified",
            "relative path base is unknown; must not be verified"
        );
    }
}

#[test]
fn f8_directory_as_executable_is_reported() {
    let t = T::new();
    t.claude_json(json!({"mcpServers":{"d":{"command": t.proj().display().to_string()}}}));
    assert!(finding(&t.scan(), "command-not-file", "d").is_some());
}

#[test]
fn f8_url_arguments_are_not_path_heuristics() {
    let t = T::new();
    t.claude_json(json!({"mcpServers":{"u":{"command":"node","args":["srv.js","https://example.com/tmp/x"]}}}));
    assert!(finding(&t.scan(), "ephemeral-temp", "u").is_none());
}

#[test]
fn f8_loopback_urls_are_not_remote() {
    let t = T::new();
    t.claude_json(json!({"mcpServers":{
        "v6":{"url":"http://[::1]:8080/mcp"},
        "lo2":{"url":"http://127.0.0.2/mcp"},
        "remote6":{"url":"http://[2001:db8::1]/mcp"}}}));
    let v = t.scan();
    assert!(finding(&v, "insecure-transport", "v6").is_none());
    assert!(finding(&v, "insecure-transport", "lo2").is_none());
    assert!(finding(&v, "insecure-transport", "remote6").is_some());
}

#[test]
fn f8_directory_at_config_path_is_unreadable_not_absent() {
    let t = T::new();
    fs::create_dir_all(t.home().join(".codex/config.toml")).unwrap();
    fs::create_dir_all(t.home().join(".claude.json")).unwrap();
    let v = t.scan();
    let n = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["code"] == "unreadable-config" && f["status"] == "unknown")
        .count();
    assert!(n >= 2, "directories at config paths silently ignored ({n})");
}
