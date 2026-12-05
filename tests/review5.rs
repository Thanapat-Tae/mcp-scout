//! Regression tests for the fifth independent review of ebd7c0f (process matching).
//! Synthetic process tables only.

use mcp_scout::model::{Agent, Scope, ScopeKind, Server, SourceKind, Status};
use mcp_scout::parse::parse_server;
use mcp_scout::procs::{RawProc, classify};
use serde_json::{Value, json};

fn srv(v: Value) -> Server {
    parse_server(
        Agent::Claude,
        "s",
        Scope {
            kind: ScopeKind::User,
            path: None,
        },
        SourceKind::Unspecified,
        &v,
    )
}

fn proc_(pid: u32, ppid: u32, name: &str, cmd: &[&str], run_secs: u64) -> RawProc {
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

/// Confidence of the tree rooted at a child of a Claude host.
fn conf(s: Value, cmd: &[&str]) -> Option<Status> {
    let host = proc_(1, 0, "claude.exe", &["claude"], 1000);
    let child = proc_(2, 1, "x.exe", cmd, 10);
    let r = classify(&[host, child], &[srv(s)], 999);
    r.trees.iter().find(|t| t.pid == 2).map(|t| t.confidence)
}

// ---------- 1. executable extensions ----------

#[test]
fn an_explicit_extension_never_matches_an_appended_one() {
    for (configured, running) in [
        (r"C:\t\srv.ps1", r"C:\t\srv.ps1.exe"),
        (r"C:\t\srv.js", r"C:\t\srv.js.cmd"),
        (r"C:\t\srv.cmd", r"C:\t\srv.cmd.exe"),
        ("srv.py", r"C:\bin\srv.py.exe"),
        ("python3.11", r"C:\py\python3.11.exe"),
    ] {
        let c = conf(
            json!({"command": configured, "args": ["serve"]}),
            &[running, "serve"],
        );
        assert_ne!(c, Some(Status::Verified), "{configured} vs {running}");
    }
}

#[test]
fn an_explicit_extension_never_matches_a_different_one() {
    for (configured, running) in [
        (r"C:\t\srv.cmd", r"C:\t\srv.exe"),
        (r"C:\t\srv.exe", r"C:\t\srv.com"),
        ("srv.bat", r"C:\bin\srv.cmd"),
        ("srv.ps1", r"C:\bin\srv.exe"),
    ] {
        let c = conf(
            json!({"command": configured, "args": ["serve"]}),
            &[running, "serve"],
        );
        assert_ne!(c, Some(Status::Verified), "{configured} vs {running}");
    }
}

#[test]
fn inferred_executable_resolution_is_not_verified() {
    // Which file Windows picks for a name without an extension depends on PATHEXT and the
    // directory contents, which a passive scan does not see.
    for (configured, running) in [
        (r"C:\t\srv", r"C:\t\srv.exe"),
        (r"C:\t\srv", r"C:\t\srv.cmd"),
        ("tool", r"C:\bin\tool.exe"),
        ("tool", "tool.cmd"),
    ] {
        let c = conf(
            json!({"command": configured, "args": ["serve"]}),
            &[running, "serve"],
        );
        assert_ne!(c, Some(Status::Verified), "{configured} vs {running}");
    }
}

#[test]
fn the_exact_configured_program_is_verified() {
    for (configured, running) in [
        (r"C:\t\srv.com", r"C:\t\srv.com"),
        (r"C:\t\srv.com", r"c:\T\SRV.COM"),
        (r"C:\t\srv", r"C:\t\srv"),
        ("tool.exe", r"C:\bin\tool.exe"),
        ("tool.exe", "TOOL.EXE"),
        ("tool", "tool"),
        ("tool", r"C:\bin\tool"),
    ] {
        let c = conf(
            json!({"command": configured, "args": ["serve"]}),
            &[running, "serve"],
        );
        assert_eq!(c, Some(Status::Verified), "{configured} vs {running}");
    }
}

// ---------- 2. unresolved environment templates ----------

#[test]
fn an_unresolved_template_prevents_verified() {
    for (args, running) in [
        (
            json!(["a.js", "--token", "${TOKEN}"]),
            vec!["node", "a.js", "--token", "abc"],
        ),
        (
            json!(["a.js", "--token=${TOKEN}"]),
            vec!["node", "a.js", "--token=abc"],
        ),
        (
            json!(["a.js", "--token=${TOKEN}"]),
            vec!["node", "a.js", "--token", "abc"],
        ),
        (
            json!(["a.js", "--x=pre${A}post"]),
            vec!["node", "a.js", "--x=preVpost"],
        ),
        (json!(["a.js", "${A:-dflt}"]), vec!["node", "a.js", "dflt"]),
        (
            json!(["a.js", r"%DATA%\x"]),
            vec!["node", "a.js", r"C:\d\x"],
        ),
        // The template happens to equal the running text: still not proof of the launch.
        (
            json!(["a.js", "${TOKEN}"]),
            vec!["node", "a.js", "${TOKEN}"],
        ),
    ] {
        let s = json!({"command": "node", "args": args});
        let c = conf(s.clone(), &running);
        // Heuristic attribution stays: the script is in the command line.
        assert_eq!(c, Some(Status::Warning), "{s} vs {running:?}");
    }
    let c = conf(
        json!({"command": "${NODE_BIN}", "args": ["a.js"]}),
        &[r"C:\n\node.exe", "a.js"],
    );
    assert_ne!(c, Some(Status::Verified));
}

#[test]
fn the_same_launch_without_templates_is_verified() {
    for (args, running) in [
        (
            json!(["a.js", "--token", "abc"]),
            vec!["node", "a.js", "--token", "abc"],
        ),
        (
            json!(["a.js", "--token=abc"]),
            vec!["node", "a.js", "--token", "abc"],
        ),
        (
            json!(["a.js", "--x=pre$post"]),
            vec!["node", "a.js", "--x=pre$post"],
        ),
        (json!(["a.js", "100%"]), vec!["node", "a.js", "100%"]),
    ] {
        let s = json!({"command": "node", "args": args});
        assert_eq!(conf(s.clone(), &running), Some(Status::Verified), "{s}");
    }
}
