//! The public reporting model: an allowlist, not a scrubber.
//!
//! Anything that reaches output (text or JSON) is rendered here. A token is shown only
//! if it matches a short list of known-safe shapes; everything else becomes a
//! placeholder. Unknown argument values, environment values, header values, URL
//! userinfo/query values/fragments and raw process command lines are never shown.
//! Raw values live only in `model::Raw` and are used for in-memory comparison.

use regex::Regex;
use std::sync::LazyLock;

pub const ARG: &str = "<arg>";
pub const VALUE: &str = "<value>";
pub const COMMAND: &str = "<command>";
pub const NAME: &str = "<name>";
pub const PATH: &str = "<path>";
pub const NON_LOCAL: &str = "<non-local path>";

fn re(s: &str) -> Regex {
    Regex::new(s).unwrap()
}

static SECRET_KEY: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)(token|secret|passw(or)?d|passwd|pwd|api[-_]?key|apikey|auth|bearer|credential|private[-_]?key|access[-_]?key|cookie|session|signature)",
    )
});
/// Well-known credential shapes at the start of a token or after a separator.
static TOKEN_SHAPE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)(^|[^a-z0-9])(sk-[a-z0-9_-]{8,}|sk_(live|test)_[a-z0-9]{8,}|gh[pousr]_[a-z0-9]{20,}|github_pat_[a-z0-9_]{20,}|xox[abprs]-[a-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9a-z_-]{30,}|eyJ[a-z0-9_-]{10,}\.[a-z0-9_-]{10,}\.[a-z0-9_-]{5,}|npm_[a-z0-9]{30,}|glpat-[a-z0-9_-]{15,})",
    )
});
static OPAQUE: LazyLock<Regex> = LazyLock::new(|| re(r"^[A-Za-z0-9_-]{20,}$"));
static FLAG: LazyLock<Regex> = LazyLock::new(|| re(r"^--[a-z][a-z0-9]*(-[a-z0-9]+)*$"));
static SHORT_FLAG: LazyLock<Regex> = LazyLock::new(|| re(r"^-[A-Za-z]$"));
static BARE: LazyLock<Regex> = LazyLock::new(|| re(r"^[A-Za-z0-9._+-]{1,64}$"));
static PACKAGE: LazyLock<Regex> = LazyLock::new(|| {
    re(r"^(@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*((@|==)[A-Za-z0-9._^~<>=*-]+)?$")
});
static LOCAL_ABS: LazyLock<Regex> = LazyLock::new(|| re(r#"^[A-Za-z]:[\\/][^"<>|?*\r\n]{0,200}$"#));
static REL_PATH: LazyLock<Regex> = LazyLock::new(|| re(r"^\.{1,2}[\\/][A-Za-z0-9._ \\/-]{1,200}$"));
static SCRIPT: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)^[A-Za-z0-9._\\/ :~@+-]{1,200}\.(js|mjs|cjs|ts|py|exe|cmd|bat|ps1|jar|dll|sh)$")
});
static TEMPLATE_CMD: LazyLock<Regex> =
    LazyLock::new(|| re(r"^(\$\{[A-Za-z0-9_]+\}|%[A-Za-z0-9_]+%)[\\/][A-Za-z0-9._ \\/-]{1,200}$"));
static LABEL: LazyLock<Regex> = LazyLock::new(|| re(r"^[A-Za-z0-9._@:+ /\\()#,'-]{1,64}$"));
static SEGMENT: LazyLock<Regex> = LazyLock::new(|| re(r"^[A-Za-z0-9._~-]{1,32}$"));
static HOST: LazyLock<Regex> = LazyLock::new(|| re(r"^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]{1,253})$"));
static QUERY_KEY: LazyLock<Regex> = LazyLock::new(|| re(r"^[A-Za-z0-9_.-]{1,32}$"));

const SAFE_VALUE_FLAGS: &[&str] = &[
    "--context",
    "--transport",
    "--mode",
    "--log-level",
    "--agent",
    "--client",
    "--port",
];
const BOOLEAN_FLAGS: &[&str] = &[
    "--yes",
    "--stdio",
    "--mcp",
    "--quiet",
    "--silent",
    "--verbose",
    "--project-from-cwd",
    "--help",
    "--version",
    "--read-only",
    "--headless",
    "--no-color",
    "--no-warnings",
    "--enable-source-maps",
    "--no-open",
    "--stdio-only",
];
const BOOLEAN_PREFIXES: &[&str] = &["--no-", "--enable-", "--disable-", "--experimental-"];
const SUBCOMMANDS: &[&str] = &[
    "start",
    "serve",
    "run",
    "dlx",
    "exec",
    "x",
    "tool",
    "mcp",
    "stdio",
    "server",
    "start-mcp-server",
    "proxy",
    "-y",
    "-p",
    "-q",
    "-v",
    "mcp-server",
    "serve-mcp",
];
const LAUNCHERS: &[&str] = &[
    "npx", "uvx", "bunx", "pnpm", "pipx", "uv", "npm", "yarn", "bun", "deno",
];

pub fn is_secret_key(name: &str) -> bool {
    SECRET_KEY.is_match(name)
}

pub fn is_env_reference(v: &str) -> bool {
    let v = v.trim();
    v.starts_with("${") || v.starts_with('$') || (v.starts_with('%') && v.ends_with('%'))
}

/// Defense in depth on top of the allowlist: shapes that look like credentials.
pub fn looks_secret(s: &str) -> bool {
    TOKEN_SHAPE.is_match(s)
        || (OPAQUE.is_match(s)
            && s.chars().any(|c| c.is_ascii_digit())
            && s.chars().any(|c| c.is_ascii_alphabetic()))
}

fn program_name(p: &str) -> String {
    let b = p.rsplit(['\\', '/']).next().unwrap_or(p).to_lowercase();
    for ext in [".exe", ".cmd", ".bat", ".ps1", ".com"] {
        if let Some(s) = b.strip_suffix(ext) {
            return s.to_string();
        }
    }
    b
}

/// Free-text labels (server names, env/header key names, plugin ids).
pub fn public_name(s: &str) -> String {
    if LABEL.is_match(s) && !looks_secret(s) {
        s.to_string()
    } else {
        NAME.to_string()
    }
}

/// Paths shown in messages: local-looking drive paths only.
pub fn public_path(s: &str) -> String {
    let t = s.trim();
    if t.starts_with(r"\\") || t.starts_with("//") {
        return NON_LOCAL.to_string();
    }
    if (LOCAL_ABS.is_match(t) || REL_PATH.is_match(t)) && !looks_secret(t) && !t.contains("${") {
        t.to_string()
    } else {
        PATH.to_string()
    }
}

pub fn public_command(cmd: &str) -> String {
    let c = cmd.trim();
    if c.starts_with(r"\\") || c.starts_with("//") {
        return NON_LOCAL.to_string();
    }
    if TEMPLATE_CMD.is_match(c) && !looks_secret(c) {
        return c.to_string();
    }
    if (BARE.is_match(c) || LOCAL_ABS.is_match(c) || REL_PATH.is_match(c))
        && !looks_secret(c)
        && !c.contains("${")
    {
        return c.to_string();
    }
    COMMAND.to_string()
}

fn is_boolean_flag(f: &str) -> bool {
    BOOLEAN_FLAGS.contains(&f) || BOOLEAN_PREFIXES.iter().any(|p| f.starts_with(p))
}

fn tokens(args: &[String]) -> Vec<String> {
    let mut out = vec![];
    let mut prev_shell = false;
    for a in args {
        if prev_shell && a.contains(char::is_whitespace) {
            out.extend(split_command_line(a));
        } else {
            out.push(a.clone());
        }
        prev_shell = matches!(a.to_lowercase().as_str(), "/c" | "/k");
    }
    out
}

/// Renders arguments for display. `program` is the launched program (decides which
/// positional token may be a package name).
pub fn public_args(program: &str, args: &[String]) -> Vec<String> {
    let launcher = LAUNCHERS.contains(&program_name(program).as_str());
    let mut out = vec![];
    let mut consume_value = false;
    let mut package_slot = launcher;
    for tok in tokens(args) {
        if consume_value {
            consume_value = false;
            out.push(VALUE.to_string());
            continue;
        }
        let low = tok.to_lowercase();
        if matches!(low.as_str(), "/c" | "/k" | "/d" | "/s") || SUBCOMMANDS.contains(&low.as_str())
        {
            out.push(tok);
            continue;
        }
        if tok.starts_with('-') {
            if let Some((name, val)) = tok.split_once('=') {
                out.push(
                    if FLAG.is_match(name)
                        && SAFE_VALUE_FLAGS.contains(&name)
                        && !looks_secret(val)
                        && BARE.is_match(val)
                    {
                        tok.clone()
                    } else if FLAG.is_match(name) {
                        format!("{name}={VALUE}")
                    } else {
                        ARG.to_string()
                    },
                );
            } else if FLAG.is_match(&tok) {
                consume_value = !is_boolean_flag(&tok);
                out.push(tok);
            } else if SHORT_FLAG.is_match(&tok) {
                consume_value = true;
                out.push(tok);
            } else {
                out.push(ARG.to_string());
            }
            continue;
        }
        if package_slot && PACKAGE.is_match(&tok) && tok.len() <= 100 && !looks_secret(&tok) {
            package_slot = false;
            out.push(tok);
        } else if (SCRIPT.is_match(&tok) || LOCAL_ABS.is_match(&tok))
            && !tok.starts_with(r"\\")
            && !looks_secret(&tok)
        {
            out.push(tok);
        } else {
            out.push(ARG.to_string());
        }
    }
    out
}

/// scheme://host[:port]/safe-path?key=<value>. Userinfo and fragment are dropped.
pub fn public_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return "<url>".into();
    };
    if !matches!(
        scheme.to_lowercase().as_str(),
        "http" | "https" | "ws" | "wss"
    ) {
        return "<url>".into();
    }
    let rest = rest.split('#').next().unwrap_or("");
    let (main, query) = match rest.split_once('?') {
        Some((m, q)) => (m, Some(q)),
        None => (rest, None),
    };
    let (authority, path) = match main.find('/') {
        Some(i) => (&main[..i], &main[i..]),
        None => (main, ""),
    };
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = match hostport.rfind(':') {
        Some(i)
            if !hostport.ends_with(']')
                && hostport[i + 1..].chars().all(|c| c.is_ascii_digit()) =>
        {
            (&hostport[..i], &hostport[i..])
        }
        _ => (hostport, ""),
    };
    let mut out = format!(
        "{scheme}://{}{}",
        if HOST.is_match(host) { host } else { "<host>" },
        if port.len() <= 6 { port } else { "" }
    );
    for seg in path.split('/').skip(1).take(8) {
        out.push('/');
        out.push_str(
            if seg.is_empty() || (SEGMENT.is_match(seg) && !looks_secret(seg)) {
                seg
            } else {
                "<segment>"
            },
        );
    }
    if let Some(q) = query {
        let keys: Vec<String> = q
            .split('&')
            .filter(|p| !p.is_empty())
            .take(8)
            .map(|p| {
                let k = p.split('=').next().unwrap_or("");
                format!(
                    "{}={VALUE}",
                    if QUERY_KEY.is_match(k) && !looks_secret(k) {
                        k
                    } else {
                        "<param>"
                    }
                )
            })
            .collect();
        if !keys.is_empty() {
            out.push('?');
            out.push_str(&keys.join("&"));
        }
    }
    out
}

/// Splits a Windows-style command line into tokens, honouring double quotes.
pub fn split_command_line(s: &str) -> Vec<String> {
    let mut out = vec![];
    let mut cur = String::new();
    let mut in_q = false;
    let mut any = false;
    for ch in s.chars() {
        match ch {
            '"' => {
                in_q = !in_q;
                any = true;
            }
            c if c.is_whitespace() && !in_q => {
                if any || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            c => cur.push(c),
        }
    }
    if any || !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// One-line, allowlisted rendering of a command + arguments.
pub fn public_launch(program: &str, args: &[String]) -> String {
    let mut parts = vec![public_command(program)];
    parts.extend(public_args(program, args));
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn value_after_flag_is_hidden_even_when_it_starts_with_a_dash() {
        assert_eq!(
            public_args("node", &s(&["srv.js", "--token", "-SYNTH", "--port", "80"])),
            s(&["srv.js", "--token", VALUE, "--port", VALUE])
        );
    }

    #[test]
    fn unknown_positionals_and_equals_values_are_hidden() {
        assert_eq!(
            public_args("node", &s(&["srv.js", "positional-secret", "--opt=abc"])),
            s(&["srv.js", ARG, "--opt=<value>"])
        );
    }

    #[test]
    fn known_safe_shapes_survive() {
        assert_eq!(
            public_args(
                "npx",
                &s(&[
                    "-y",
                    "@scope/pkg@1.2.3",
                    "--context=claude-code",
                    "--project-from-cwd",
                    "C:\\data"
                ])
            ),
            s(&[
                "-y",
                "@scope/pkg@1.2.3",
                "--context=claude-code",
                "--project-from-cwd",
                "C:\\data"
            ])
        );
        assert_eq!(
            public_args("serena", &s(&["start-mcp-server"])),
            s(&["start-mcp-server"])
        );
    }

    #[test]
    fn only_the_package_slot_may_be_a_bare_word() {
        assert_eq!(
            public_args("npx", &s(&["-y", "pkg", "other-word"])),
            s(&["-y", "pkg", ARG])
        );
        assert_eq!(public_args("node", &s(&["pkg"])), s(&[ARG]));
    }

    #[test]
    fn cmd_c_inner_command_line_is_tokenised_and_filtered() {
        let out = public_args(
            "cmd",
            &s(&["/c", "tool.exe --password \"hunter2 x\" --flag"]),
        );
        assert_eq!(out, s(&["/c", "tool.exe", "--password", VALUE, "--flag"]));
    }

    #[test]
    fn credential_shaped_tokens_never_pass() {
        assert_eq!(public_command("sk_live_ABCDEFGH12345"), COMMAND);
        assert_eq!(
            public_args("npx", &s(&["ghp_abcdefghijklmnopqrstuvwxyz0123456789"])),
            s(&[ARG])
        );
        assert_eq!(public_name("sk-live-ABCDEFGH12345"), NAME);
        assert_eq!(public_path("C:\\x\\sk-live-ABCDEFGH12345"), PATH);
    }

    #[test]
    fn commands_templates_and_unc() {
        assert_eq!(public_command("node"), "node");
        assert_eq!(
            public_command(r"C:\Program Files\nodejs\node.exe"),
            r"C:\Program Files\nodejs\node.exe"
        );
        assert_eq!(public_command(r"%TOOLS%\bin\x.exe"), r"%TOOLS%\bin\x.exe");
        assert_eq!(public_command("${A}literalsecret"), COMMAND);
        assert_eq!(public_command(r"\\host\share\x.exe"), NON_LOCAL);
    }

    #[test]
    fn urls_show_shape_only() {
        assert_eq!(
            public_url("https://user:pw@api.example.com:8443/mcp?api%5Fkey=S&ok=1#frag"),
            "https://api.example.com:8443/mcp?<param>=<value>&ok=<value>"
        );
        assert_eq!(
            public_url("https://mcp.example.com/sse"),
            "https://mcp.example.com/sse"
        );
        assert!(
            !public_url("https://h.example.com/Zk3jD9sLm2Qp7Xv1Nb8Rt4Yw6Hc0Fg5A/sse")
                .contains("Zk3j")
        );
        assert_eq!(public_url("file:///etc/x"), "<url>");
    }

    #[test]
    fn command_line_split() {
        assert_eq!(
            split_command_line(r#""C:\Program Files\nodejs\node.exe" srv.js --x "a b""#),
            s(&[r"C:\Program Files\nodejs\node.exe", "srv.js", "--x", "a b"])
        );
    }
}
