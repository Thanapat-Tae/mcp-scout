//! Regression tests for the sixth independent review of 95ea798 (shell-mediated launches).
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

fn proc_(pid: u32, ppid: u32, image: &str, cmd: &[&str], run_secs: u64) -> RawProc {
    RawProc {
        pid,
        ppid: Some(ppid),
        name: image.into(),
        cmd: cmd.iter().map(|s| s.to_string()).collect(),
        rss: 10 << 20,
        cpu: 0.0,
        run_secs,
    }
}

/// Confidence of the tree rooted at a child (image `image`) of a Claude host.
fn conf(s: Value, image: &str, cmd: &[&str]) -> Option<Status> {
    let host = proc_(1, 0, "claude.exe", &["claude"], 1000);
    let child = proc_(2, 1, image, cmd, 10);
    let r = classify(&[host, child], &[srv(s)], 999);
    r.trees.iter().find(|t| t.pid == 2).map(|t| t.confidence)
}

// ---------- the two reported cases ----------

#[test]
fn cmd_expansion_of_a_variable_name_with_spaces_is_not_verified() {
    let s = json!({"command":"cmd","args":["/c","review-tool","%MY TOKEN%"]});
    let c = conf(s, "cmd.exe", &["cmd", "/c", "review-tool", "%MY TOKEN%"]);
    assert_eq!(c, Some(Status::Warning));
}

#[test]
fn delayed_expansion_is_not_verified() {
    let s = json!({"command":"cmd","args":["/v:on","/c","review-tool","!TOKEN!"]});
    let c = conf(
        s,
        "cmd.exe",
        &["cmd", "/v:on", "/c", "review-tool", "!TOKEN!"],
    );
    assert_eq!(c, Some(Status::Warning));
}

// ---------- the invariant behind them ----------

#[test]
fn every_shell_mediated_launch_is_at_most_a_warning() {
    for (s, image, cmd) in [
        // A cmd wrapper with nothing to expand.
        (
            json!({"command":"cmd","args":["/c","npx","-y","review-mcp@1.0.0"]}),
            "cmd.exe",
            vec!["cmd", "/c", "npx", "-y", "review-mcp@1.0.0"],
        ),
        // A wrapper the agent added, around a direct configuration.
        (
            json!({"command":"npx","args":["-y","review-mcp@1.0.0"]}),
            "cmd.exe",
            vec![
                r"C:\WINDOWS\system32\cmd.exe",
                "/d",
                "/s",
                "/c",
                "npx -y review-mcp@1.0.0",
            ],
        ),
        // Batch files run under cmd.exe, which expands their command line.
        (
            json!({"command":r"C:\t\review-tool.cmd","args":["!TOKEN!"]}),
            "cmd.exe",
            vec![r"C:\t\review-tool.cmd", "!TOKEN!"],
        ),
        (
            json!({"command":"review-tool.bat","args":["serve"]}),
            "cmd.exe",
            vec!["review-tool.bat", "serve"],
        ),
        // argv[0] names the configured program but the image is a shell.
        (
            json!({"command":"review-tool","args":["serve"]}),
            "cmd.exe",
            vec!["review-tool", "serve"],
        ),
        // Other shells evaluate their arguments too.
        (
            json!({"command":"powershell","args":["-File",r"C:\t\review-tool.ps1"]}),
            "powershell.exe",
            vec!["powershell", "-File", r"C:\t\review-tool.ps1"],
        ),
        (
            json!({"command":"bash","args":["-c","review-tool $TOKEN"]}),
            "bash.exe",
            vec!["bash", "-c", "review-tool $TOKEN"],
        ),
    ] {
        let c = conf(s.clone(), image, &cmd);
        assert_eq!(c, Some(Status::Warning), "{s} as {image} {cmd:?}");
    }
}

// ---------- positive controls: direct launches ----------

#[test]
fn direct_launches_stay_verified() {
    for (s, image, cmd) in [
        (
            json!({"command":"node","args":[r"C:\x\agent.js","--port","1"]}),
            "node.exe",
            vec!["node", r"C:\x\agent.js", "--port=1"],
        ),
        // Characters a shell would interpret are literal in a direct launch.
        (
            json!({"command":r"C:\t\review-tool.exe","args":["!TOKEN!","%MY TOKEN%","100%"]}),
            "review-tool.exe",
            vec![r"C:\t\review-tool.exe", "!TOKEN!", "%MY TOKEN%", "100%"],
        ),
        (
            json!({"command":"review-tool.exe","args":["serve"]}),
            "review-tool.exe",
            vec![r"C:\bin\review-tool.exe", "serve"],
        ),
    ] {
        let c = conf(s.clone(), image, &cmd);
        assert_eq!(c, Some(Status::Verified), "{s} as {image} {cmd:?}");
    }
}

#[test]
fn a_direct_launch_differing_in_one_argument_is_still_a_warning() {
    let s = json!({"command":"node","args":[r"C:\x\agent.js","--port","1"]});
    let c = conf(s, "node.exe", &["node", r"C:\x\agent.js", "--port=2"]);
    assert_eq!(c, Some(Status::Warning));
}
