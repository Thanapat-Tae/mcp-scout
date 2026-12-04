//! Credential redaction. Anything that can reach output goes through here.

use regex::Regex;
use std::sync::LazyLock;

pub const REDACTED: &str = "<redacted>";

static SECRET_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(token|secret|passw(or)?d|passwd|pwd|api[-_]?key|apikey|auth|bearer|credential|private[-_]?key|access[-_]?key|cookie|session|signature)",
    )
    .unwrap()
});

/// Well-known credential shapes, matched anywhere inside a string.
static TOKEN_SHAPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(sk-[a-z0-9_-]{8,}|sk_(live|test)_[a-z0-9]{8,}|gh[pousr]_[a-z0-9]{20,}|github_pat_[a-z0-9_]{20,}|xox[abprs]-[a-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9a-z_-]{30,}|eyJ[a-z0-9_-]{10,}\.[a-z0-9_-]{10,}\.[a-z0-9_-]{5,}|npm_[a-z0-9]{30,}|glpat-[a-z0-9_-]{15,})",
    )
    .unwrap()
});

static AUTH_SCHEME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(bearer|basic)\s+\S+").unwrap());

/// `Header-Name: value` or `Name=value` where the name looks secret.
static NAMED_PAIR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?P<k>[A-Za-z0-9_.\-]+)\s*(?P<sep>[:=])\s*(?P<v>.+)$").unwrap());

static OPAQUE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_-]{32,}$").unwrap());

pub fn is_secret_key(name: &str) -> bool {
    SECRET_KEY.is_match(name)
}

fn looks_opaque(s: &str) -> bool {
    OPAQUE.is_match(s)
        && s.chars().any(|c| c.is_ascii_digit())
        && s.chars().any(|c| c.is_ascii_alphabetic())
}

/// True for values that reference a variable instead of embedding a secret.
pub fn is_env_reference(v: &str) -> bool {
    let v = v.trim();
    v.starts_with("${") || v.starts_with('$') || (v.starts_with('%') && v.ends_with('%'))
}

fn scrub_inline(s: &str) -> String {
    let s = AUTH_SCHEME.replace_all(s, |c: &regex::Captures| format!("{} {REDACTED}", &c[1]));
    TOKEN_SHAPE.replace_all(&s, REDACTED).into_owned()
}

/// Redacts an argument vector. Returns the safe args plus the removed secret
/// values (for in-memory digesting only; callers must not print them).
pub fn redact_args(args: &[String]) -> (Vec<String>, Vec<String>) {
    let mut out = Vec::with_capacity(args.len());
    let mut removed = Vec::new();
    let mut redact_next = false;
    for a in args {
        if redact_next {
            redact_next = false;
            if !a.starts_with('-') {
                removed.push(a.clone());
                out.push(REDACTED.to_string());
                continue;
            }
        }
        // --flag=value / KEY=value / Header: value
        if let Some(c) = NAMED_PAIR.captures(a)
            && is_secret_key(&c["k"])
            && !is_env_reference(&c["v"])
        {
            removed.push(c["v"].to_string());
            out.push(format!("{}{}{REDACTED}", &c["k"], &c["sep"]));
            continue;
        }
        if a.starts_with('-') && !a.contains('=') {
            redact_next = is_secret_key(a);
            out.push(a.clone());
            continue;
        }
        if looks_opaque(a) {
            removed.push(a.clone());
            out.push(REDACTED.to_string());
            continue;
        }
        let scrubbed = scrub_inline(a);
        if scrubbed != *a {
            removed.push(a.clone());
        }
        out.push(scrubbed);
    }
    (out, removed)
}

/// Strips userinfo, secret-looking query values and token-like path segments.
pub fn redact_url(url: &str) -> String {
    let (base, frag) = match url.split_once('#') {
        Some((b, _)) => (b, true),
        None => (url, false),
    };
    let (main, query) = match base.split_once('?') {
        Some((m, q)) => (m, Some(q)),
        None => (base, None),
    };
    let (scheme, rest) = match main.split_once("://") {
        Some((s, r)) => (Some(s), r),
        None => (None, main),
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let authority = match authority.rsplit_once('@') {
        Some((_, host)) => format!("{REDACTED}@{host}"),
        None => authority.to_string(),
    };
    let path: String = path
        .split('/')
        .map(|seg| {
            if looks_opaque(seg) || TOKEN_SHAPE.is_match(seg) {
                REDACTED
            } else {
                seg
            }
        })
        .collect::<Vec<_>>()
        .join("/");
    let mut out = String::new();
    if let Some(s) = scheme {
        out.push_str(s);
        out.push_str("://");
    }
    out.push_str(&authority);
    out.push_str(&path);
    if let Some(q) = query {
        let pairs: Vec<String> = q
            .split('&')
            .map(|p| match p.split_once('=') {
                Some((k, v)) if is_secret_key(k) || looks_opaque(v) || TOKEN_SHAPE.is_match(v) => {
                    format!("{k}={REDACTED}")
                }
                _ => p.to_string(),
            })
            .collect();
        out.push('?');
        out.push_str(&pairs.join("&"));
    }
    if frag {
        out.push_str("#<redacted>");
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

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn flag_value_pairs_are_redacted() {
        let (out, removed) =
            redact_args(&s(&["--api-key", "abc123", "--port", "80", "--token=zzz"]));
        assert_eq!(
            out,
            s(&["--api-key", REDACTED, "--port", "80", "--token=<redacted>"])
        );
        assert_eq!(removed.len(), 2);
    }

    #[test]
    fn known_token_shapes_and_bearer() {
        let (out, _) = redact_args(&s(&[
            "-e",
            "fetch('x',{headers:{Authorization:'Bearer abcdef123456'}}) ghp_abcdefghijklmnopqrstuvwxyz0123456789",
        ]));
        assert!(!out[1].contains("abcdef123456"));
        assert!(!out[1].contains("ghp_abcdef"));
    }

    #[test]
    fn header_style_arg() {
        let (out, _) = redact_args(&s(&["--header", "Authorization: Bearer topsecretvalue"]));
        assert!(out[1].starts_with("Authorization:") && !out[1].contains("topsecretvalue"));
    }

    #[test]
    fn env_references_and_plain_args_survive() {
        let (out, _) = redact_args(&s(&[
            "-y",
            "@modelcontextprotocol/server-filesystem@1.2.3",
            "C:\\Users\\x\\.npm\\_npx\\8f3a1c2b9d4e5f60\\node_modules",
            "--token=${MY_TOKEN}",
            "--auth-mode",
            "oauth",
        ]));
        assert_eq!(out[1], "@modelcontextprotocol/server-filesystem@1.2.3");
        assert!(out[2].contains("_npx"));
        assert_eq!(out[3], "--token=${MY_TOKEN}");
        assert_eq!(out[5], REDACTED); // `--auth-mode oauth`: secret-like flag, value hidden (conservative)
    }

    #[test]
    fn opaque_blob_redacted_but_hash_dir_not() {
        let (out, _) = redact_args(&s(&["Zk3jD9sLm2Qp7Xv1Nb8Rt4Yw6Hc0Fg5A"]));
        assert_eq!(out[0], REDACTED);
    }

    #[test]
    fn urls() {
        assert_eq!(
            redact_url("https://user:pw@api.example.com/mcp?api_key=abc&x=1"),
            "https://<redacted>@api.example.com/mcp?api_key=<redacted>&x=1"
        );
        assert_eq!(
            redact_url("https://mcp.example.com/sse"),
            "https://mcp.example.com/sse"
        );
        assert!(
            !redact_url("https://h.example.com/Zk3jD9sLm2Qp7Xv1Nb8Rt4Yw6Hc0Fg5A/sse")
                .contains("Zk3j")
        );
    }

    #[test]
    fn command_line_split() {
        assert_eq!(
            split_command_line(r#""C:\Program Files\nodejs\node.exe" srv.js --x "a b""#),
            s(&[r"C:\Program Files\nodejs\node.exe", "srv.js", "--x", "a b"])
        );
    }
}
