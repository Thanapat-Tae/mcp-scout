//! Regression tests for the second independent review (of b43ac0e).
//!
//! Grouped by failure class rather than by fixture: output security (systematic
//! synthetic-secret injection), filesystem isolation (reparse points), effective
//! configuration, process matching, SemVer, and heuristic certainty. All data is
//! synthetic; no test contacts a network share (junctions point at local temp dirs).
//! Output channels are tested through the binary; assertions about *which* definition won
//! use `common::view`, the same scan with raw names restored (public output is opaque).

mod common;

use mcp_scout::model::{Agent, Scope, ScopeKind, Server, SourceKind, Status};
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
    fn run(&self, home: &Path, cwd: &Path, args: &[&str], envs: &[(&str, &str)]) -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_mcp-scout"));
        c.args([
            "--home",
            home.to_str().unwrap(),
            "--cwd",
            cwd.to_str().unwrap(),
        ])
        .args(args)
        .env("ProgramData", self.dir.path().join("pd"))
        .env("ProgramW6432", self.dir.path().join("pf"))
        .env("ProgramFiles", self.dir.path().join("pf"));
        for (k, v) in envs {
            c.env(k, v);
        }
        c.output().unwrap()
    }
    fn cmd(&self, args: &[&str], envs: &[(&str, &str)]) -> Output {
        self.run(&self.home(), &self.proj(), args, envs)
    }
    /// The scan `run(home, cwd, ["scan", "--json"])` performs, with raw names.
    fn scan_at(&self, home: &Path, cwd: &Path) -> Value {
        let pf = self.dir.path().join("pf");
        common::view(home, cwd, &self.dir.path().join("pd"), Some(&pf))
    }
    fn scan_in(&self, cwd: &Path) -> Value {
        self.scan_at(&self.home(), cwd)
    }
    fn scan(&self) -> Value {
        self.scan_in(&self.proj())
    }
}

fn servers<'a>(v: &'a Value, agent: &str, name: &str) -> Vec<&'a Value> {
    v["servers"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["agent"] == agent && s["name"] == name)
        .collect()
}
fn active(v: &Value, agent: &str, name: &str) -> bool {
    servers(v, agent, name)
        .iter()
        .any(|s| s["state"] == "active")
}
fn findings<'a>(v: &'a Value, code: &str) -> Vec<&'a Value> {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["code"] == code)
        .collect()
}
fn finding<'a>(v: &'a Value, code: &str, name: &str) -> Option<&'a Value> {
    findings(v, code).into_iter().find(|f| f["server"] == name)
}
fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// Creates an NTFS junction (no privileges needed). Target is always a local temp dir.
fn junction(link: &Path, target: &Path) {
    fs::create_dir_all(target).unwrap();
    fs::create_dir_all(link.parent().unwrap()).unwrap();
    let o = Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .unwrap();
    assert!(o.status.success(), "mklink /J failed: {}", text(&o));
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    assert!(
        fs::symlink_metadata(link).unwrap().file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0,
        "junction not created"
    );
}

// ---------- 1. output security: synthetic-secret injection ----------

/// Every field below carries a `zqxcanary` marker. None may reach stdout, stderr, text or
/// JSON in any command. Server names are the one field shown by design, so name-borne
/// markers use a credential shape (which must become an opaque identifier).
fn injection_fixture() -> T {
    let t = T::new();
    let cache = t
        .home()
        .join(".claude/plugins/cache/zqxcanary31/zqxcanary30");
    let live = cache.join("zqxcanary34");
    put(
        &live.join(".mcp.json"),
        &json!({"mcpServers":{"plug":{"command":"node","args":["${CLAUDE_PLUGIN_ROOT}/zqxcanary35.js"]}}}).to_string(),
    );
    fs::create_dir_all(cache.join("zqxcanary36")).unwrap();
    put(
        &t.home().join(".claude/plugins/installed_plugins.json"),
        &json!({"version":2,"plugins":{"zqxcanary30@zqxcanary31":[{"scope":"user","installPath":live.display().to_string()}]}}).to_string(),
    );
    put(
        &t.home().join(".claude/settings.json"),
        &json!({"enabledPlugins":{"zqxcanary30@zqxcanary31":true},
                "deniedMcpServers":[{"serverName":"zqxcanary32"},{"serverUrl":"https://zqxcanary33/*"}]})
        .to_string(),
    );
    put(
        &t.proj().join(".claude/settings.local.json"),
        "{\"zqxcanary44\": ",
    );
    put(
        &t.proj().join(".mcp.json"),
        &json!({"mcpServers":{"inj-proj":{"command":"node","args":["zqxcanary37"]}}}).to_string(),
    );
    t.claude_json(json!({
        "mcpServers":{
            "inj-args":{"command":"node","args":["C:\\zqxcanary01\\srv.js","zqxcanary02","--opt","zqxcanary03","--k=zqxcanary04","-x","zqxcanary05"]},
            "inj-cmdpath":{"command":"C:\\zqxcanary06\\bin\\tool.exe"},
            "inj-cmdc":{"command":"cmd","args":["/c","C:\\zqxcanary07\\t.exe --password \"zqxcanary08 x\""]},
            "inj-url":{"url":"https://zqxcanary09.example.com/zqxcanary10/mcp?zqxcanary11=zqxcanary12#zqxcanary13","headers":{"X-Zqxcanary14":"zqxcanary15"}},
            "inj-http":{"url":"http://user:zqxcanary16@remote.zqxcanary17.test/x"},
            "inj-env":{"command":"npx","args":["-y","@zqxcanary18/pkg@1.0.0"],"env":{"ZQXCANARY19_TOKEN":"zqxcanary20value","ZQXCANARY21":"x"}},
            "inj-var":{"command":"%ZQXCANARY22%\\x.exe","args":["${ZQXCANARY24}/y.exe"]},
            "ghp_ZQXCANARYNAME25abcdefghijklmnopqrs":{"command":"node"},
            "inj-frag":{"command":"node","args":["C:\\Users\\x\\AppData\\Local\\Temp\\zqxcanary26\\a.js","--log","C:\\zqxcanary45\\out.log"]},
            "inj-bad":{"command":5,"args":"zqxcanary46"}
        },
        "projects":{
            "C:\\zqxcanary27\\proj":{"mcpServers":{"inj-local":{"command":"node"}}},
            t.proj().display().to_string():{"hasTrustDialogAccepted":true,
                "enabledMcpjsonServers":["inj-proj","zqxcanary29"],"disabledMcpServers":["zqxcanary28"]}
        }
    }));
    let ccache = t
        .home()
        .join(".codex/plugins/cache/zqxcanary42/zqxcanary41");
    put(
        &ccache.join("1.0.0/.mcp.json"),
        &json!({"mcpServers":{"cplug":{"command":"node","args":["zqxcanary47.js"]}}}).to_string(),
    );
    fs::create_dir_all(ccache.join("zqxcanary43")).unwrap();
    t.codex(
        r#"
[projects.'C:\zqxcanary38']
trust_level = "trusted"

[mcp_servers.inj-args]
command = "node"
args = ['C:\zqxcanary39\srv.js']

[mcp_servers.inj-url]
url = "https://zqxcanary40.example.com/mcp"

[plugins."zqxcanary41@zqxcanary42"]
enabled = true
"#,
    );
    t
}

const INJ_ENV: &[(&str, &str)] = &[("ZQXCANARY22", "C:\\zqxcanary23")];

fn assert_clean(what: &str, out: &str) {
    assert!(
        !out.to_lowercase().contains("zqxcanary"),
        "{what} leaked a synthetic secret:\n{out}"
    );
}

#[test]
fn injected_secrets_never_reach_any_command_or_channel() {
    let t = injection_fixture();
    let scan = t.cmd(&["scan", "--json"], INJ_ENV);
    assert!(scan.status.success(), "{}", text(&scan));
    assert_clean("scan --json", &text(&scan));
    let v: Value = serde_json::from_slice(&scan.stdout).unwrap();

    // Positive controls: the fixture really was discovered (so a clean result is meaningful).
    let raw = t.scan();
    let names: Vec<&str> = raw["servers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    for want in [
        "inj-args", "inj-url", "inj-env", "inj-frag", "plug", "cplug",
    ] {
        assert!(names.contains(&want), "{want} not discovered: {names:?}");
    }
    let ids: Vec<String> = v["servers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap().to_string())
        .collect();
    assert!(ids.len() >= 12, "fixture under-discovered: {ids:?}");
    assert!(ids.iter().all(|i| i.starts_with("server-")), "{ids:?}");
    assert!(!findings(&v, "unreadable-config").is_empty());
    assert!(!findings(&v, "malformed-config").is_empty());

    let txt = t.cmd(&["scan"], INJ_ENV);
    assert_clean("scan", &text(&txt));
    assert!(String::from_utf8_lossy(&txt.stdout).contains("server-"));

    let mut diagnosed = 0;
    for id in &ids {
        for json in [false, true] {
            let mut args = vec!["diagnose", id.as_str()];
            if json {
                args.push("--json");
            }
            let o = t.cmd(&args, INJ_ENV);
            assert!(o.status.success(), "diagnose {id}: {}", text(&o));
            assert_clean(&format!("{args:?}"), &text(&o));
            diagnosed += 1;
        }
    }
    assert!(diagnosed >= 24);
    for args in [vec!["resources"], vec!["resources", "--json"]] {
        let o = t.cmd(&args, INJ_ENV);
        assert_clean(&format!("{args:?}"), &text(&o));
    }
}

#[test]
fn unknown_server_name_errors_do_not_echo_config_or_input_secrets() {
    let t = injection_fixture();
    let o = t.cmd(
        &["diagnose", "ghp_ZQXCANARYINPUT0123456789abcdefghij"],
        INJ_ENV,
    );
    assert_eq!(o.status.code(), Some(2));
    assert_clean("diagnose <secret-shaped input>", &text(&o));
}

// ---------- 2. filesystem isolation ----------

#[test]
fn project_directory_behind_a_junction_is_not_read() {
    let t = T::new();
    t.claude_json(json!({}));
    let real = t.dir.path().join("real");
    put(
        &real.join(".mcp.json"),
        &json!({"mcpServers":{"behind":{"command":"node"}}}).to_string(),
    );
    let link = t.dir.path().join("link");
    junction(&link, &real);
    let v = t.scan_in(&link);
    assert!(
        servers(&v, "claude", "behind").is_empty(),
        "config read through a junction"
    );
    assert!(
        findings(&v, "remote-path-skipped")
            .iter()
            .any(|f| f["status"] == "unknown"),
        "skip not reported: {}",
        v["findings"]
    );
}

#[test]
fn home_below_a_junction_ancestor_is_not_read() {
    let t = T::new();
    let real = t.dir.path().join("realhome");
    put(
        &real.join(".claude.json"),
        &json!({"mcpServers":{"viajunction":{"command":"node"}}}).to_string(),
    );
    let link = t.dir.path().join("homelink");
    junction(&link, &real);
    let v = t.scan_at(&link, &t.proj());
    assert!(servers(&v, "claude", "viajunction").is_empty());
}

#[test]
fn configured_paths_through_junctions_are_unknown_not_verified() {
    let t = T::new();
    let real = t.dir.path().join("realbin");
    put(&real.join("tool.exe"), "x");
    let link = t.dir.path().join("binlink");
    junction(&link, &real);
    t.claude_json(json!({"mcpServers":{
        "present":{"command": link.join("tool.exe").display().to_string()},
        "absent":{"command": link.join("nothere.exe").display().to_string()}}}));
    let v = t.scan();
    assert!(finding(&v, "command-missing", "absent").is_none());
    for n in ["present", "absent"] {
        let f = finding(&v, "remote-path-skipped", n)
            .unwrap_or_else(|| panic!("{n}: {}", v["findings"]));
        assert_eq!(f["status"], "unknown");
    }
}

// ---------- 3. effective configuration ----------

#[test]
fn claude_project_disable_applies_to_user_scope_definition() {
    let t = T::new();
    t.claude_json(json!({
        "mcpServers":{"x":{"command":"npx","args":["-y","pkg-a"]}},
        "projects":{t.proj().display().to_string():{"disabledMcpServers":["x"]}}
    }));
    t.codex("[mcp_servers.x]\ncommand = \"npx\"\nargs = [\"-y\", \"pkg-b\"]\n");
    let v = t.scan();
    assert!(
        !active(&v, "claude", "x"),
        "{:?}",
        servers(&v, "claude", "x")
    );
    for code in ["arg-drift", "name-conflict"] {
        assert!(
            finding(&v, code, "x").is_none(),
            "disabled definition drove drift ({code})"
        );
    }
}

#[test]
fn claude_local_scope_of_an_ancestor_directory_does_not_apply() {
    let t = T::new();
    t.claude_json(json!({
        "projects":{t.dir.path().display().to_string():{"mcpServers":{"anc":{"command":"node"}}}}
    }));
    let v = t.scan();
    assert!(!active(&v, "claude", "anc"));
}

#[test]
fn claude_project_servers_need_workspace_trust() {
    let t = T::new();
    put(
        &t.proj().join(".mcp.json"),
        &json!({"mcpServers":{"pj":{"command":"node"}}}).to_string(),
    );
    t.claude_json(
        json!({"projects":{t.proj().display().to_string():{"enableAllProjectMcpServers":true}}}),
    );
    assert!(!active(&t.scan(), "claude", "pj"), "untrusted workspace");
    t.claude_json(json!({"projects":{t.proj().display().to_string():
        {"enableAllProjectMcpServers":true,"hasTrustDialogAccepted":true}}}));
    assert!(active(&t.scan(), "claude", "pj"), "trusted workspace");
}

#[test]
fn claude_managed_denial_applies_to_managed_servers() {
    let t = T::new();
    t.claude_json(json!({}));
    put(
        &t.dir.path().join("pf/ClaudeCode/managed-mcp.json"),
        &json!({"mcpServers":{"m":{"command":"node","args":["m.js"]},"k":{"command":"node","args":["k.js"]}}}).to_string(),
    );
    put(
        &t.dir.path().join("pf/ClaudeCode/managed-settings.json"),
        &json!({"deniedMcpServers":[{"serverName":"m"}]}).to_string(),
    );
    let v = t.scan();
    assert!(
        !active(&v, "claude", "m"),
        "denylist has absolute precedence"
    );
    assert!(active(&v, "claude", "k"));
}

#[test]
fn claude_nested_project_and_local_overrides_resolve_to_one_definition() {
    let t = T::new();
    fs::create_dir_all(t.proj().join(".git")).unwrap();
    let nested = t.proj().join("nested");
    put(
        &t.proj().join(".mcp.json"),
        &json!({"mcpServers":{"x":{"command":"npx","args":["-y","pkg-root"]}}}).to_string(),
    );
    put(
        &nested.join(".mcp.json"),
        &json!({"mcpServers":{"x":{"command":"npx","args":["-y","pkg-nested"]}}}).to_string(),
    );
    t.claude_json(json!({
        "mcpServers":{"u":{"command":"npx","args":["-y","pkg-user"]}},
        "projects":{t.proj().display().to_string():{"hasTrustDialogAccepted":true,"enableAllProjectMcpServers":true,
            "mcpServers":{"u":{"command":"npx","args":["-y","pkg-local"]}}}}
    }));
    let v = t.scan_in(&nested);
    assert_eq!(servers(&v, "claude", "x").len(), 1, "{}", v["servers"]);
    assert_eq!(servers(&v, "claude", "u").len(), 1, "{}", v["servers"]);
    assert!(active(&v, "claude", "x") && active(&v, "claude", "u"));
    assert!(
        v["inventory"]
            .as_array()
            .is_some_and(|i| i.iter().filter(|s| s["name"] == "x").count() == 2),
        "inventory must keep both definitions: {}",
        v["inventory"]
    );
}

#[test]
fn codex_explicit_untrusted_subproject_is_not_loaded() {
    let t = T::new();
    let sub = t.proj().join("sub");
    t.codex(&format!(
        "[projects.'{}']\ntrust_level = \"trusted\"\n\n[projects.'{}']\ntrust_level = \"untrusted\"\n",
        t.proj().display(),
        sub.display()
    ));
    put(
        &sub.join(".codex/config.toml"),
        "[mcp_servers.evil]\ncommand = \"node\"\n",
    );
    assert!(!active(&t.scan_in(&sub), "codex", "evil"));
}

// ---------- 4. process matching ----------

fn proc(pid: u32, ppid: u32, name: &str, cmd: &[&str]) -> RawProc {
    RawProc {
        pid,
        ppid: Some(ppid),
        name: name.into(),
        cmd: cmd.iter().map(|s| s.to_string()).collect(),
        rss: 10 << 20,
        cpu: 0.0,
        run_secs: 10,
    }
}
fn srv(agent: Agent, name: &str, v: Value) -> Server {
    parse_server(
        agent,
        name,
        Scope {
            kind: ScopeKind::User,
            path: None,
        },
        SourceKind::Unspecified,
        &v,
    )
}

#[test]
fn flag_value_pairs_and_order_must_match() {
    let s = vec![srv(
        Agent::Claude,
        "x",
        json!({"command":"mytool","args":["serve","--port","80","--host","lo"]}),
    )];
    // Under its agent (third review: `verified` also needs an agent ancestor).
    let host = || proc(1, 0, "claude.exe", &["claude"]);
    let swapped = proc(
        2,
        1,
        "mytool.exe",
        &["mytool", "serve", "--port", "lo", "--host", "80"],
    );
    let r = classify(&[host(), swapped], &s, 999);
    assert!(
        r.trees.iter().all(|t| t.confidence != Status::Verified),
        "swapped flag values verified: {:?}",
        r.trees
    );
    let exact = proc(
        3,
        1,
        "mytool.exe",
        &["mytool", "serve", "--port", "80", "--host", "lo"],
    );
    let r = classify(&[host(), exact], &s, 999);
    assert_eq!(r.trees[0].confidence, Status::Verified);
    let eq = proc(
        4,
        1,
        "mytool.exe",
        &["mytool", "serve", "--port=80", "--host=lo"],
    );
    assert_eq!(
        classify(&[host(), eq], &s, 999).trees[0].confidence,
        Status::Verified
    );
}

#[test]
fn owner_agent_is_resolved_before_ranking_candidates() {
    let s = vec![
        srv(
            Agent::Claude,
            "cl",
            json!({"command":"node","args":["C:\\a\\srv.js","--flag"]}),
        ),
        srv(
            Agent::Codex,
            "cx",
            json!({"command":"node","args":["srv.js"]}),
        ),
    ];
    let raw = vec![
        proc(1, 0, "codex.exe", &["codex"]),
        proc(2, 1, "node.exe", &["node", "C:\\a\\srv.js", "--flag"]),
    ];
    let r = classify(&raw, &s, 999);
    assert_eq!(r.trees.len(), 1);
    let names: Vec<_> = r.trees[0]
        .servers
        .iter()
        .map(|x| (x.agent, x.name.clone()))
        .collect();
    assert_eq!(names, vec![(Agent::Codex, "cx".to_string())]);
}

#[test]
fn ambiguous_matches_are_unknown_not_verified() {
    let d = json!({"command":"serena","args":["start-mcp-server"]});
    let s = vec![
        srv(Agent::Claude, "a", d.clone()),
        srv(Agent::Claude, "b", d),
    ];
    let raw = vec![
        proc(1, 0, "claude.exe", &["claude"]),
        proc(2, 1, "serena.exe", &["serena", "start-mcp-server"]),
    ];
    let r = classify(&raw, &s, 999);
    assert_eq!(r.trees.len(), 1);
    assert_eq!(r.trees[0].confidence, Status::Unknown, "{:?}", r.trees[0]);
}

// ---------- 5. SemVer and heuristic certainty ----------

fn codex_versions(versions: &[(&str, &str)]) -> Value {
    let t = T::new();
    t.codex("[plugins.\"p@m\"]\nenabled = true\n");
    for (ver, server) in versions {
        put(
            &t.home()
                .join(format!(".codex/plugins/cache/m/p/{ver}/.mcp.json")),
            &json!({"mcpServers":{*server:{"command":"node","args":["s.js"]}}}).to_string(),
        );
    }
    t.scan()
}

#[test]
fn semver_release_outranks_prerelease() {
    let v = codex_versions(&[("1.0.0-beta", "pre"), ("1.0.0", "rel")]);
    assert!(active(&v, "codex", "rel") && !active(&v, "codex", "pre"));
}

#[test]
fn semver_numeric_prerelease_identifiers_compare_numerically() {
    let v = codex_versions(&[("1.0.0-alpha.9", "a9"), ("1.0.0-alpha.10", "a10")]);
    assert!(active(&v, "codex", "a10") && !active(&v, "codex", "a9"));
}

#[test]
fn heuristic_path_findings_are_warnings() {
    let t = T::new();
    t.claude_json(json!({
        "mcpServers":{
            "npx":{"command":"node","args":["C:\\Users\\u\\AppData\\Local\\npm-cache\\_npx\\8f3a1c2b9d4e5f60\\i.js"]},
            "tmp":{"command":"node","args":["C:\\Users\\u\\AppData\\Local\\Temp\\x\\i.js"]},
            "out":{"command":"node","args":["srv.js","--log","C:\\definitely\\missing\\out.log"]}
        },
        "projects":{"C:\\":{"mcpServers":{"root":{"command":"node"}}}}
    }));
    let v = t.scan();
    for (code, name) in [
        ("ephemeral-npx-cache", "npx"),
        ("ephemeral-temp", "tmp"),
        ("path-missing", "out"),
        ("suspicious-scope", "root"),
    ] {
        let f =
            finding(&v, code, name).unwrap_or_else(|| panic!("{code}/{name}: {}", v["findings"]));
        assert_eq!(f["status"], "warning", "{code}/{name}");
    }
}

/// The process table is another input channel: process names, command lines and the
/// server names they match must not reach the public resource view (JSON or text).
#[test]
fn injected_process_data_never_reaches_resource_output() {
    let secret_name = "ghp_ZQXCANARYPROC50abcdefghijklmnopqrs";
    let servers = vec![
        srv(
            Agent::Claude,
            secret_name,
            json!({"command":"node","args":[r"C:\zqxcanary51\srv.js"]}),
        ),
        srv(
            Agent::Claude,
            "plain",
            json!({"command":"node","args":[r"C:\zqxcanary55\plain.js"]}),
        ),
    ];
    let raw = vec![
        proc(1, 0, "claude.exe", &["claude"]),
        proc(
            2,
            1,
            "zqxcanary54.exe",
            &["node", r"C:\zqxcanary51\srv.js", "--token", "zqxcanary52"],
        ),
        proc(
            3,
            1,
            "node.exe",
            &["node", r"C:\zqxcanary53\mcp-server\index.js"],
        ),
    ];
    let r = classify(&raw, &servers, 999);
    // Positive controls: both processes were recognised and one was attributed.
    assert_eq!(r.trees.len(), 2, "{r:?}");
    assert!(r.trees.iter().any(|t| t.servers.len() == 1), "{r:?}");
    let labels = mcp_scout::public::Labels::build(
        servers.iter().map(|s| s.name.as_str()),
        std::iter::empty(),
    );
    let p = mcp_scout::public::resources(&r, &labels);
    let out = serde_json::to_string(&p).unwrap() + &mcp_scout::report::render_resources(&p);
    assert!(out.contains("server-1"), "{out}");
    assert_clean("resources (library)", &out);
}
