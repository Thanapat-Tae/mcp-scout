//! Passive per-server checks. Nothing here executes a server: PATH resolution and
//! file-existence tests only.

use crate::model::*;
use crate::paths::{Context, is_drive_root, looks_absolute, norm};
use crate::redact::split_command_line;
use regex::Regex;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// The environment used to resolve bare command names.
#[derive(Clone, Debug, Default)]
pub struct Env {
    pub path: String,
    pub pathext: String,
}

impl Env {
    pub fn from_process() -> Self {
        Env {
            path: std::env::var("PATH").unwrap_or_default(),
            pathext: std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into()),
        }
    }
}

/// What the agent actually launches, with `cmd /c` shells unwrapped.
#[derive(Clone, Debug, PartialEq)]
pub struct Launch {
    pub program: String,
    pub args: Vec<String>,
}

pub fn basename(p: &str) -> String {
    p.rsplit(['\\', '/']).next().unwrap_or(p).to_string()
}

/// Lowercased program name without directory or Windows executable extension.
pub fn canonical_program(p: &str) -> String {
    let b = basename(p).to_lowercase();
    for ext in [".exe", ".cmd", ".bat", ".ps1", ".com"] {
        if let Some(s) = b.strip_suffix(ext) {
            return s.to_string();
        }
    }
    b
}

pub fn launch(s: &Server) -> Option<Launch> {
    let program = s.command.clone()?;
    let mut l = Launch {
        program,
        args: s.args.clone(),
    };
    if matches!(canonical_program(&l.program).as_str(), "cmd") {
        let i = l
            .args
            .iter()
            .position(|a| matches!(a.to_lowercase().as_str(), "/c" | "/k"))?;
        let mut inner: Vec<String> = l.args[i + 1..].to_vec();
        if inner.len() == 1 && inner[0].contains(' ') {
            inner = split_command_line(&inner[0]);
        }
        if inner.is_empty() {
            return None;
        }
        if inner[0].eq_ignore_ascii_case("call") && inner.len() > 1 {
            inner.remove(0);
        }
        l = Launch {
            program: inner.remove(0),
            args: inner,
        };
    }
    Some(l)
}

pub fn resolve_on_path(prog: &str, env: &Env) -> Option<PathBuf> {
    let exts: Vec<&str> = env.pathext.split(';').filter(|e| !e.is_empty()).collect();
    let has_ext = Path::new(prog).extension().is_some();
    for dir in env.path.split(';').filter(|d| !d.is_empty()) {
        let base = Path::new(dir.trim_matches('"')).join(prog);
        if has_ext && base.is_file() {
            return Some(base);
        }
        for e in &exts {
            let cand = PathBuf::from(format!("{}{}", base.display(), e.to_lowercase()));
            if cand.is_file() {
                return Some(cand);
            }
            let cand = PathBuf::from(format!("{}{}", base.display(), e));
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

struct Fragile {
    code: &'static str,
    status: Status,
    re: Regex,
    why: &'static str,
}

static FRAGILE: LazyLock<Vec<Fragile>> = LazyLock::new(|| {
    let f = |code, status, re: &str, why| Fragile {
        code,
        status,
        re: Regex::new(re).unwrap(),
        why,
    };
    vec![
        f(
            "ephemeral-npx-cache",
            Status::Verified,
            r"(?i)[\\/]_npx[\\/][0-9a-f]{8,}",
            "hashed npx cache directory; npm may delete or rotate it",
        ),
        f(
            "ephemeral-temp",
            Status::Verified,
            r"(?i)[\\/](temp|tmp)[\\/]",
            "temporary directory; contents are not durable",
        ),
        f(
            "ephemeral-uv-archive",
            Status::Verified,
            r"(?i)[\\/]archive-v\d+[\\/][a-z0-9_-]{8,}",
            "uv cache archive; hashed and prunable",
        ),
        f(
            "ephemeral-dlx",
            Status::Verified,
            r"(?i)[\\/](dlx|bunx-\d+)[\\/-]",
            "pnpm/bun one-shot download cache",
        ),
        f(
            "ephemeral-shell-session",
            Status::Verified,
            r"(?i)fnm_multishells",
            "per-shell fnm path; disappears with that shell",
        ),
        f(
            "version-windowsapps",
            Status::Warning,
            r"(?i)[\\/]WindowsApps[\\/][^\\/]+_\d+(\.\d+)+_[^\\/]*__[a-z0-9]{13}",
            "version-specific MSIX app directory; changes on every app update",
        ),
        f(
            "version-app-dir",
            Status::Warning,
            r"(?i)[\\/]app-\d+(\.\d+){1,3}[\\/]",
            "version-specific app directory (Squirrel style); changes on update",
        ),
        f(
            "version-node-manager",
            Status::Warning,
            r"(?i)[\\/](nvm|node-versions|versions[\\/]node)[\\/]v?\d+\.\d+\.\d+",
            "node-version-manager path; breaks when that node version is switched or removed",
        ),
        f(
            "version-python",
            Status::Warning,
            r"(?i)[\\/]programs[\\/]python[\\/]python\d{2,3}[\\/]|[\\/]pyenv-win[\\/]versions[\\/]\d",
            "version-specific Python install directory",
        ),
        f(
            "version-scoop",
            Status::Warning,
            r"(?i)[\\/]scoop[\\/]apps[\\/][^\\/]+[\\/]\d",
            "version-specific scoop app directory (use the `current` junction)",
        ),
        f(
            "version-plugin-cache",
            Status::Warning,
            r"(?i)[\\/]plugins[\\/]cache[\\/][^\\/]+[\\/][^\\/]+[\\/]v?\d+\.\d+(\.\d+)?",
            "hard-coded versioned plugin cache path; stale after a plugin update",
        ),
    ]
});

/// Environment-variable expansion. `Err(name)` = unresolvable variable.
fn expand(s: &str) -> Result<String, String> {
    static VAR: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"%([A-Za-z0-9_]+)%|\$\{([A-Za-z0-9_]+)\}").unwrap());
    let mut missing = None;
    let out = VAR.replace_all(s, |c: &regex::Captures| {
        let name = c.get(1).or(c.get(2)).unwrap().as_str();
        match std::env::var(name) {
            Ok(v) => v,
            Err(_) => {
                missing.get_or_insert(name.to_string());
                String::new()
            }
        }
    });
    match missing {
        Some(m) => Err(m),
        None => Ok(out.into_owned()),
    }
}

/// Variables the agent itself substitutes at launch; paths using them are not checked.
fn agent_template(s: &str) -> bool {
    s.contains("${CLAUDE_PLUGIN_ROOT}")
        || s.contains("${CLAUDE_PLUGIN_DATA}")
        || s.contains("${CODEX_PLUGIN_ROOT}")
}

pub fn check_server(s: &Server, ctx: &Context, env: &Env) -> Vec<Finding> {
    let mut out = vec![];
    if s.state == State::Excluded {
        return out;
    }
    out.extend(scope_findings(s, ctx));
    for c in &s.inline_credentials {
        out.push(
            Finding::problem(Status::Verified, "inline-credential", format!("credential stored inline in config ({c}); value hidden. Prefer an environment-variable reference"))
                .for_server(s),
        );
    }
    match s.transport {
        Transport::Http => {
            if let Some(u) = &s.url
                && let Some(rest) = u.strip_prefix("http://")
            {
                let host = rest.split(['/', ':', '?']).next().unwrap_or("");
                let host = host.rsplit('@').next().unwrap_or(host);
                if !matches!(host, "localhost" | "127.0.0.1" | "[::1]") {
                    out.push(
                        Finding::problem(
                            Status::Verified,
                            "insecure-transport",
                            format!("remote server over plain http: {u}"),
                        )
                        .for_server(s),
                    );
                }
            }
        }
        Transport::Stdio => out.extend(launch_findings(s, env)),
    }
    out
}

fn launch_findings(s: &Server, env: &Env) -> Vec<Finding> {
    let mut out = vec![];
    let Some(l) = launch(s) else {
        out.push(
            Finding::problem(
                Status::Unknown,
                "no-command",
                "stdio server without a resolvable command",
            )
            .for_server(s),
        );
        return out;
    };

    // Existence of the executable.
    if agent_template(&l.program) {
        // resolved by the agent at launch
    } else {
        match expand(&l.program) {
            Err(var) => out.push(
                Finding::problem(
                    Status::Unknown,
                    "unresolved-variable",
                    format!("command uses ${{{var}}}, not set in this shell"),
                )
                .for_server(s),
            ),
            Ok(p) if looks_absolute(&p) || p.contains(['\\', '/']) => {
                if !Path::new(&p).exists() {
                    out.push(
                        Finding::problem(
                            Status::Verified,
                            "command-missing",
                            format!("executable does not exist: {p}"),
                        )
                        .for_server(s),
                    );
                }
            }
            Ok(p) => {
                if resolve_on_path(&p, env).is_none() {
                    out.push(Finding::problem(Status::Warning, "command-not-on-path", format!("`{p}` not found on this shell's PATH (the agent may use a different PATH)")).for_server(s));
                }
            }
        }
    }

    // Absolute script/binary arguments must exist.
    for a in &l.args {
        if agent_template(a) {
            continue;
        }
        if looks_absolute(a)
            && !a.contains(['*', '?'])
            && Path::new(a).extension().is_some()
            && !Path::new(a).exists()
        {
            out.push(
                Finding::problem(
                    Status::Verified,
                    "path-missing",
                    format!("argument path does not exist: {a}"),
                )
                .for_server(s),
            );
        }
    }

    // Fragile locations in the command or any argument.
    let mut seen = vec![];
    for text in std::iter::once(&l.program).chain(l.args.iter()) {
        if agent_template(text) {
            continue;
        }
        for f in FRAGILE.iter() {
            if f.re.is_match(text) && !seen.contains(&f.code) {
                seen.push(f.code);
                out.push(Finding::problem(f.status, f.code, f.why.to_string()).for_server(s));
            }
        }
    }
    out
}

pub fn scope_findings(s: &Server, ctx: &Context) -> Vec<Finding> {
    let mut out = vec![];
    if !matches!(s.scope.kind, ScopeKind::Local | ScopeKind::Project) {
        return out;
    }
    let Some(p) = &s.scope.path else { return out };
    let n = norm(p);
    let mut add = |st: Status, code: &str, msg: String| {
        out.push(Finding::problem(st, code, msg).for_server(s))
    };
    static SYSTEM: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^[a-z]:\\(windows|program files( \(x86\))?|programdata)(\\|$)").unwrap()
    });
    static TEMP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\\(temp|tmp)(\\|$)").unwrap());
    if is_drive_root(p) {
        add(
            Status::Verified,
            "suspicious-scope",
            format!("scoped to a drive root ({p}); applies to everything under it"),
        );
    } else if SYSTEM.is_match(&n) {
        add(
            Status::Verified,
            "suspicious-scope",
            format!(
                "scoped to a system directory ({p}); likely created by launching the agent from the wrong folder"
            ),
        );
    } else if n == norm(&ctx.home.display().to_string()) {
        add(
            Status::Verified,
            "suspicious-scope",
            format!("scoped to the whole user profile ({p}); applies to every project under it"),
        );
    } else if TEMP.is_match(&n) {
        add(
            Status::Warning,
            "suspicious-scope",
            format!("scoped to a temporary directory ({p})"),
        );
    } else if s.scope.kind == ScopeKind::Local && !Path::new(p).exists() {
        add(
            Status::Verified,
            "orphaned-scope",
            format!("project directory no longer exists ({p}); this server can never load"),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::parse_server;
    use serde_json::json;

    fn srv(v: serde_json::Value) -> Server {
        parse_server(
            Agent::Claude,
            "t",
            Scope {
                kind: ScopeKind::User,
                path: None,
            },
            "f",
            &v,
        )
    }
    fn codes(f: &[Finding]) -> Vec<String> {
        f.iter().map(|x| x.code.clone()).collect()
    }
    fn ctx() -> Context {
        Context {
            home: PathBuf::from("C:\\Users\\me"),
            cwd: PathBuf::from("C:\\Users\\me\\proj"),
            program_data: None,
        }
    }
    fn env() -> Env {
        Env {
            path: String::new(),
            pathext: ".EXE".into(),
        }
    }

    #[test]
    fn unwraps_cmd_shell() {
        let s = srv(json!({"command":"cmd","args":["/c","npx","-y","pkg"]}));
        let l = launch(&s).unwrap();
        assert_eq!(l.program, "npx");
        assert_eq!(l.args, vec!["-y", "pkg"]);
    }

    #[test]
    fn npx_hash_cache_is_ephemeral_verified() {
        let s = srv(
            json!({"command":"node","args":["C:\\Users\\me\\AppData\\Local\\npm-cache\\_npx\\8f3a1c2b9d4e5f60\\node_modules\\x\\i.js"]}),
        );
        let f = check_server(&s, &ctx(), &env());
        let hit = f.iter().find(|x| x.code == "ephemeral-npx-cache").unwrap();
        assert_eq!(hit.status, Status::Verified);
    }

    #[test]
    fn versioned_app_dirs_warn() {
        for p in [
            "C:\\Program Files\\WindowsApps\\OpenAI.Codex_26.1123.13983.0_x64__2p2nqsd0c76g0\\app\\node_repl.exe",
            "C:\\Users\\me\\AppData\\Local\\Foo\\app-1.2.3\\foo.exe",
            "C:\\Users\\me\\AppData\\Roaming\\nvm\\v20.11.0\\node.exe",
        ] {
            let f = check_server(&srv(json!({"command": p})), &ctx(), &env());
            assert!(
                f.iter()
                    .any(|x| x.code.starts_with("version-") && x.status == Status::Warning),
                "{p}: {:?}",
                codes(&f)
            );
        }
    }

    #[test]
    fn stable_locations_are_not_flagged() {
        for p in [
            "C:\\Program Files\\nodejs\\node.exe",
            "C:\\Users\\me\\.caveman\\bin\\caveman-mcp.exe",
            "C:\\Users\\me\\.cargo\\bin\\serena.exe",
        ] {
            let f = check_server(&srv(json!({"command": p})), &ctx(), &env());
            assert!(
                !f.iter()
                    .any(|x| x.code.starts_with("ephemeral") || x.code.starts_with("version-")),
                "{p}: {:?}",
                codes(&f)
            );
        }
        // a pinned package version is not a fragile path
        let f = check_server(
            &srv(json!({"command":"npx","args":["-y","@scope/pkg@1.2.3"]})),
            &ctx(),
            &env(),
        );
        assert!(
            !f.iter()
                .any(|x| x.code.starts_with("version-") || x.code.starts_with("ephemeral"))
        );
    }

    #[test]
    fn plugin_root_templates_are_not_flagged() {
        let s = srv(json!({"command":"node","args":["${CLAUDE_PLUGIN_ROOT}/server.mjs"]}));
        let f = check_server(
            &s,
            &ctx(),
            &Env {
                path: String::new(),
                pathext: String::new(),
            },
        );
        assert!(
            !f.iter()
                .any(|x| x.code == "path-missing" || x.code.starts_with("version-"))
        );
    }

    #[test]
    fn missing_command_and_script_are_verified() {
        let f = check_server(
            &srv(
                json!({"command":"C:\\definitely\\missing\\x.exe","args":["C:\\definitely\\missing\\a.js"]}),
            ),
            &ctx(),
            &env(),
        );
        assert!(
            f.iter()
                .any(|x| x.code == "command-missing" && x.status == Status::Verified)
        );
        assert!(f.iter().any(|x| x.code == "path-missing"));
    }

    #[test]
    fn bare_command_off_path_is_only_a_warning() {
        let f = check_server(
            &srv(json!({"command":"nonexistent-tool-xyz"})),
            &ctx(),
            &env(),
        );
        assert_eq!(
            f.iter()
                .find(|x| x.code == "command-not-on-path")
                .unwrap()
                .status,
            Status::Warning
        );
    }

    #[test]
    fn suspicious_scopes() {
        let mk = |p: &str, kind| {
            let mut s = srv(json!({"command":"x"}));
            s.scope = Scope {
                kind,
                path: Some(p.into()),
            };
            scope_findings(&s, &ctx())
        };
        assert!(!mk("C:/WINDOWS/System32", ScopeKind::Local).is_empty());
        assert!(!mk("C:\\", ScopeKind::Project).is_empty());
        assert!(!mk("C:/Users/me", ScopeKind::Local).is_empty());
        assert!(!mk("C:/Users/me/AppData/Local/Temp/x", ScopeKind::Local).is_empty());
        assert!(!mk("C:/no/such/dir", ScopeKind::Local).is_empty()); // orphaned
        assert!(mk("C:/Users/me/proj", ScopeKind::Project).is_empty());
    }

    #[test]
    fn inline_credentials_flagged_without_value() {
        let s = srv(
            json!({"command":"x","env":{"API_TOKEN":"supersecretvalue123","LOG_LEVEL":"debug","KEY2_TOKEN":"${FROM_ENV}"}}),
        );
        let f = check_server(&s, &ctx(), &env());
        let hit: Vec<_> = f.iter().filter(|x| x.code == "inline-credential").collect();
        assert_eq!(hit.len(), 1);
        assert!(!hit[0].message.contains("supersecret"));
    }

    #[test]
    fn plain_http_remote_flagged_localhost_not() {
        assert!(
            check_server(
                &srv(json!({"url":"http://api.example.com/mcp"})),
                &ctx(),
                &env()
            )
            .iter()
            .any(|x| x.code == "insecure-transport")
        );
        assert!(
            check_server(
                &srv(json!({"url":"http://localhost:8080/mcp"})),
                &ctx(),
                &env()
            )
            .is_empty()
        );
        assert!(
            check_server(
                &srv(json!({"url":"https://api.example.com/mcp"})),
                &ctx(),
                &env()
            )
            .is_empty()
        );
    }
}
