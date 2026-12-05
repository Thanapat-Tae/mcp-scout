//! Regression tests for the fourth independent review of 302506d.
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

// ---------- 2. process matching ----------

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

fn p(cmd: &[&str]) -> RawProc {
    RawProc {
        pid: 2,
        ppid: Some(1),
        name: "node.exe".into(),
        cmd: cmd.iter().map(|s| s.to_string()).collect(),
        rss: 10 << 20,
        cpu: 0.0,
        run_secs: 10,
    }
}

fn host() -> RawProc {
    RawProc {
        pid: 1,
        ppid: Some(0),
        name: "claude.exe".into(),
        cmd: vec!["claude".into()],
        rss: 10 << 20,
        cpu: 0.0,
        run_secs: 1000,
    }
}

/// Confidence and attributed servers of the tree rooted at the child (pid 2).
fn conf(servers: &[Server], cmd: &[&str]) -> (Option<Status>, Vec<String>) {
    let r = classify(&[host(), p(cmd)], servers, 999);
    let t = r.trees.iter().find(|t| t.pid == 2);
    (
        t.map(|t| t.confidence),
        t.map(|t| t.servers.iter().map(|s| s.name.clone()).collect())
            .unwrap_or_default(),
    )
}

fn verified(servers: &[Server], cmd: &[&str]) -> bool {
    conf(servers, cmd).0 == Some(Status::Verified)
}

#[test]
fn argument_values_are_case_sensitive() {
    let s = [srv(
        "a",
        json!({"command":"node","args":[r"C:\x\agent.js","--mode","Prod"]}),
    )];
    // Positive controls: the exact launch, `--flag=value` form, and an absolute path whose
    // case differs (Windows paths are case-insensitive).
    assert!(verified(&s, &["node", r"C:\x\agent.js", "--mode", "Prod"]));
    assert!(verified(&s, &["node", r"C:\x\agent.js", "--mode=Prod"]));
    assert!(verified(&s, &["node", r"c:\X\AGENT.js", "--mode", "Prod"]));
    // A different value is a different launch: at most a heuristic warning.
    for cmd in [
        &["node", r"C:\x\agent.js", "--mode", "prod"][..],
        &["node", r"C:\x\agent.js", "--mode=prod"][..],
    ] {
        let c = conf(&s, cmd).0;
        assert_eq!(c, Some(Status::Warning), "{cmd:?}");
    }
}

#[test]
fn flag_names_are_case_sensitive() {
    let s = [srv(
        "a",
        json!({"command":"node","args":[r"C:\x\agent.js","-v","--Token=abc"]}),
    )];
    // Positive controls: the exact flags, in either form. (A template would cap the match
    // at `warning`; see tests/review5.rs.)
    assert!(verified(
        &s,
        &["node", r"C:\x\agent.js", "-v", "--Token=abc"]
    ));
    assert!(verified(
        &s,
        &["node", r"C:\x\agent.js", "-v", "--Token", "abc"]
    ));
    for cmd in [
        &["node", r"C:\x\agent.js", "-V", "--Token=abc"][..],
        &["node", r"C:\x\agent.js", "-v", "--token=abc"][..],
    ] {
        let c = conf(&s, cmd).0;
        assert_eq!(c, Some(Status::Warning), "{cmd:?}");
    }
}

#[test]
fn servers_differing_only_in_argument_case_are_distinguished() {
    let s = [
        srv(
            "upper",
            json!({"command":"node","args":[r"C:\x\agent.js","Prod"]}),
        ),
        srv(
            "lower",
            json!({"command":"node","args":[r"C:\x\agent.js","prod"]}),
        ),
    ];
    assert_eq!(
        conf(&s, &["node", r"C:\x\agent.js", "prod"]),
        (Some(Status::Verified), vec!["lower".to_string()])
    );
    assert_eq!(
        conf(&s, &["node", r"C:\x\agent.js", "Prod"]),
        (Some(Status::Verified), vec!["upper".to_string()])
    );
}

#[test]
fn executable_extension_is_significant() {
    // (`.com`: a direct launch. Batch files run under cmd.exe and are at most a warning;
    // see tests/review6.rs.)
    let abs = [srv("t", json!({"command":r"C:\tools\srv.com"}))];
    assert!(verified(&abs, &[r"C:\tools\srv.com"]));
    assert!(verified(&abs, &[r"c:\TOOLS\SRV.COM"]));
    for other in [
        r"C:\tools\srv.exe",
        r"C:\tools\srv.bat",
        r"C:\tools\srv.cmd",
        r"C:\tools\srv",
    ] {
        let c = conf(&abs, &[other]).0;
        assert_eq!(c, Some(Status::Warning), "{other}");
    }
    // No extension configured: the file Windows would resolve it to is not evidence (fifth
    // review); only the name as configured verifies.
    let bare_abs = [srv("t", json!({"command":r"C:\tools\srv"}))];
    assert!(verified(&bare_abs, &[r"C:\tools\srv"]));
    assert!(!verified(&bare_abs, &[r"C:\tools\srv.exe"]));
    assert!(!verified(&bare_abs, &[r"C:\tools\srv.cmd"]));
    assert!(!verified(&bare_abs, &[r"C:\tools\srv.ps1"]));

    let named = [srv("t", json!({"command":"tool.com","args":["serve"]}))];
    assert!(verified(&named, &[r"C:\bin\tool.com", "serve"]));
    assert!(verified(&named, &["tool.com", "serve"]));
    assert!(!verified(&named, &[r"C:\bin\tool.exe", "serve"]));
    assert!(!verified(&named, &["tool.exe", "serve"]));
    let plain = [srv("t", json!({"command":"tool","args":["serve"]}))];
    assert!(!verified(&plain, &[r"C:\bin\tool.exe", "serve"]));
    assert!(verified(&plain, &["tool", "serve"]));
    assert!(!verified(&plain, &[r"C:\bin\tool.ps1", "serve"]));
    assert!(!verified(&plain, &[r"C:\bin\toolx.exe", "serve"]));
}

#[test]
fn full_paths_are_significant() {
    let s = [srv(
        "t",
        json!({"command":r"C:\a\tool.exe","args":["serve"]}),
    )];
    assert!(verified(&s, &[r"C:\a\tool.exe", "serve"]));
    assert!(verified(&s, &[r"C:\a\..\a\tool.exe", "serve"]));
    for other in [r"C:\b\tool.exe", r"D:\a\tool.exe", "tool.exe", "tool"] {
        assert!(!verified(&s, &[other, "serve"]), "{other}");
    }
    // A relative path is only the same program when it is written the same way.
    let rel = [srv(
        "t",
        json!({"command":r".\bin\tool.exe","args":["serve"]}),
    )];
    assert!(verified(&rel, &[r".\bin\tool.exe", "serve"]));
    assert!(!verified(&rel, &[r"C:\elsewhere\tool.exe", "serve"]));
    assert!(!verified(&rel, &[r".\lib\tool.exe", "serve"]));
}

#[test]
fn heuristic_identity_matches_stay_warnings() {
    // The package appears in the command line but the launch differs (case of the package
    // spec, extra argument): heuristics may attribute it, never verify it.
    let s = [srv(
        "n",
        json!({"command":"npx","args":["-y","Review-MCP@1.0.0"]}),
    )];
    assert!(verified(&s, &["npx", "-y", "Review-MCP@1.0.0"]));
    for cmd in [
        &["npx", "-y", "review-mcp@1.0.0"][..],
        &["npx", "-y", "Review-MCP@1.0.0", "--extra"][..],
        &["node", r"C:\npm\npx-cli.js", "-y", "Review-MCP@1.0.0"][..],
    ] {
        assert_eq!(conf(&s, cmd).0, Some(Status::Warning), "{cmd:?}");
    }
}

// ---------- 3. diagnosis selectors ----------

struct T {
    dir: TempDir,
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
        let p: &Path = &self.home().join(".claude.json");
        fs::write(p, v.to_string()).unwrap();
    }
    fn cmd(&self, args: &[&str]) -> Output {
        let (h, c) = (self.home(), self.proj());
        Command::new(env!("CARGO_BIN_EXE_mcp-scout"))
            .args(["--home", h.to_str().unwrap(), "--cwd", c.to_str().unwrap()])
            .args(args)
            .env("ProgramData", self.dir.path().join("pd"))
            .env("ProgramW6432", self.dir.path().join("pf"))
            .env("ProgramFiles", self.dir.path().join("pf"))
            .output()
            .unwrap()
    }
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// Argument count of the one definition `diagnose` selected (distinguishes the servers).
fn diagnosed_args(t: &T, args: &[&str]) -> usize {
    let mut a = vec!["diagnose"];
    a.extend_from_slice(args);
    a.push("--json");
    let o = t.cmd(&a);
    assert!(o.status.success(), "{args:?}: {}", text(&o));
    let d: Value = serde_json::from_slice(&o.stdout).unwrap();
    let defs = d["definitions"].as_array().unwrap();
    assert_eq!(defs.len(), 1, "{d}");
    defs[0]["launch"]["arguments"].as_u64().unwrap() as usize
}

/// Two servers: `aaa` (1 argument, id `server-1`) and one configured as `server-1`
/// (3 arguments, id `server-2`).
fn colliding() -> T {
    let t = T::new();
    t.claude_json(json!({"mcpServers":{
        "aaa":{"command":"node","args":["a.js"]},
        "server-1":{"command":"node","args":["b.js","x","y"]}
    }}));
    t
}

#[test]
fn a_name_that_is_another_servers_id_is_ambiguous_as_a_positional_selector() {
    let t = colliding();
    for json in [false, true] {
        let mut a = vec!["diagnose", "server-1"];
        if json {
            a.push("--json");
        }
        let o = t.cmd(&a);
        assert_eq!(o.status.code(), Some(2), "{}", text(&o));
        assert!(o.stdout.is_empty(), "{}", text(&o));
        assert!(!text(&o).contains("server-1"), "{}", text(&o));
        assert!(!text(&o).contains("aaa"), "{}", text(&o));
    }
    // Positive controls: unambiguous positional selectors still work.
    assert_eq!(diagnosed_args(&t, &["aaa"]), 1);
    assert_eq!(diagnosed_args(&t, &["server-2"]), 3);
}

#[test]
fn explicit_id_and_name_selectors_are_unambiguous() {
    let t = colliding();
    assert_eq!(diagnosed_args(&t, &["--id", "server-1"]), 1);
    assert_eq!(diagnosed_args(&t, &["--name", "server-1"]), 3);
    assert_eq!(diagnosed_args(&t, &["--id", "server-2"]), 3);
    assert_eq!(diagnosed_args(&t, &["--name", "aaa"]), 1);
    // `--id` takes only ids and `--name` only exact configured names.
    for args in [
        vec!["--id", "aaa"],
        vec!["--name", "server-2"],
        vec!["--name", "AAA"],
        vec!["--id", "server-9"],
    ] {
        let mut a = vec!["diagnose"];
        a.extend_from_slice(&args);
        let o = t.cmd(&a);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {}", text(&o));
        assert!(!text(&o).contains("aaa") && !text(&o).contains("AAA"));
        assert!(!text(&o).contains("server-9") && !text(&o).contains("server-2"));
    }
}

#[test]
fn selector_forms_are_exclusive_and_errors_do_not_echo() {
    let t = colliding();
    for args in [
        vec!["diagnose", "aaa", "--id", "server-1"],
        vec!["diagnose", "--id", "server-1", "--name", "aaa"],
        vec!["diagnose", "--name", "sk-selectorsynthetic999"],
        vec!["diagnose", "--id", "sk-selectorsynthetic999"],
        vec!["diagnose"],
    ] {
        let o = t.cmd(&args);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {}", text(&o));
        assert!(
            !text(&o).contains("selectorsynthetic") && !text(&o).contains("aaa"),
            "{args:?}: {}",
            text(&o)
        );
    }
}

#[test]
fn a_credential_shaped_name_is_selectable_and_never_shown() {
    let t = T::new();
    t.claude_json(json!({"mcpServers":{
        "sk-namesynthetic999":{"command":"node","args":["a.js","b"]}
    }}));
    assert_eq!(diagnosed_args(&t, &["--name", "sk-namesynthetic999"]), 2);
    assert_eq!(diagnosed_args(&t, &["sk-namesynthetic999"]), 2);
    for json in [false, true] {
        let mut a = vec!["diagnose", "--name", "sk-namesynthetic999"];
        if json {
            a.push("--json");
        }
        let o = t.cmd(&a);
        assert!(o.status.success(), "{}", text(&o));
        assert!(!text(&o).contains("namesynthetic"), "{}", text(&o));
    }
}

// ---------- helper: the raw-name view is aligned with the public rows ----------

#[test]
fn raw_name_view_rows_line_up_with_opaque_rows() {
    let t = T::new();
    t.claude_json(json!({"mcpServers":{
        "b":{"command":"node","args":["b.js"]},
        "a":{"command":"node","args":["a.js"]}
    }}));
    let pd = t.dir.path().join("pd");
    let v = common::view(&t.home(), &t.proj(), &pd, None);
    let names: Vec<&str> = v["servers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(sorted, ["a", "b"]);
}
