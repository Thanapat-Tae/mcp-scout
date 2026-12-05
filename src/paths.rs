//! Path helpers and the environment a scan runs against.

use std::path::{Path, PathBuf};

/// Everything a scan needs to know about the machine. Overridable so tests can
/// point at synthetic directories.
#[derive(Clone, Debug)]
pub struct Context {
    pub home: PathBuf,
    pub cwd: PathBuf,
    /// Claude settings directory (`~/.claude`, or `CLAUDE_CONFIG_DIR`).
    pub claude_dir: PathBuf,
    /// Claude global state file (`~/.claude.json`, or `$CLAUDE_CONFIG_DIR/.claude.json`).
    pub claude_json: PathBuf,
    /// Codex home (`~/.codex`, or `CODEX_HOME`).
    pub codex_home: PathBuf,
    pub program_data: Option<PathBuf>,
    pub program_files: Option<PathBuf>,
}

impl Context {
    /// Explicit `--home` wins over `CLAUDE_CONFIG_DIR` / `CODEX_HOME` (used for isolation).
    pub fn detect(home: Option<PathBuf>, cwd: Option<PathBuf>) -> anyhow::Result<Self> {
        let explicit = home.is_some();
        let home = match home {
            Some(h) => h,
            None => std::env::var_os("USERPROFILE")
                .or_else(|| std::env::var_os("HOME"))
                .map(PathBuf::from)
                .ok_or_else(|| anyhow::anyhow!("cannot determine home directory; pass --home"))?,
        };
        let cwd = match cwd {
            Some(c) if c.is_absolute() => c,
            Some(c) => std::env::current_dir()?.join(c),
            None => std::env::current_dir()?,
        };
        let env_dir = |k: &str| {
            if explicit {
                None
            } else {
                std::env::var_os(k)
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            }
        };
        let (claude_dir, claude_json) = match env_dir("CLAUDE_CONFIG_DIR") {
            Some(d) => (d.clone(), d.join(".claude.json")),
            None => (home.join(".claude"), home.join(".claude.json")),
        };
        let codex_home = env_dir("CODEX_HOME").unwrap_or_else(|| home.join(".codex"));
        // Every path is normalised once, here, by the same lexical rules `safefs` opens by,
        // so trust checks, project-entry lookup, precedence and file access agree.
        let n = |p: PathBuf| PathBuf::from(lexical(&p.display().to_string()));
        Ok(Context {
            home: n(home),
            cwd: n(cwd),
            claude_dir: n(claude_dir),
            claude_json: n(claude_json),
            codex_home: n(codex_home),
            program_data: std::env::var_os("ProgramData").map(|p| n(p.into())),
            // `ProgramW6432` is the 64-bit Program Files regardless of this process's bitness.
            program_files: std::env::var_os("ProgramW6432")
                .or_else(|| std::env::var_os("ProgramFiles"))
                .map(|p| n(p.into())),
        })
    }

    /// Project root for Claude: nearest ancestor of the working directory containing `.git`,
    /// else the working directory itself. (Claude's exact rule is not documented.)
    pub fn project_root(&self) -> PathBuf {
        let mut d = Some(self.cwd.as_path());
        while let Some(dir) = d {
            match crate::safefs::kind(&dir.join(".git")) {
                Ok(crate::safefs::Kind::Missing) => d = dir.parent(),
                Ok(_) => return dir.to_path_buf(),
                Err(_) => break,
            }
        }
        self.cwd.clone()
    }
}

/// Lexical normal form of a drive path (`.`/`..` resolved; `\\?\`, duplicate and trailing
/// separators removed; upper-case drive letter), exactly as `safefs` resolves it. Paths
/// `safefs` refuses are returned unchanged: they are never opened.
pub fn lexical(p: &str) -> String {
    match crate::safefs::plan(p) {
        Ok(pl) => format!("{}:\\{}", pl.drive, pl.components.join("\\")),
        Err(_) => p.to_string(),
    }
}

/// Canonical comparison form: the lexical form, lowercase, backslashes, no trailing slash.
pub fn norm(p: &str) -> String {
    let mut s = lexical(p).replace('/', "\\").to_lowercase();
    if let Some(r) = s.strip_prefix("\\\\?\\") {
        s = r.to_string();
    }
    while s.len() > 3 && s.ends_with('\\') {
        s.pop();
    }
    s
}

pub fn is_under(child: &str, parent: &str) -> bool {
    let (c, p) = (norm(child), norm(parent));
    c == p || c.starts_with(&format!("{}\\", p.trim_end_matches('\\')))
}

/// Replaces the home prefix with `~` for compact display.
pub fn tilde(path: &Path, home: &Path) -> String {
    let p = path.display().to_string();
    let h = home.display().to_string();
    if is_under(&p, &h) && p.len() >= h.len() {
        format!("~{}", &p[h.len()..])
    } else {
        p
    }
}

pub fn is_drive_root(p: &str) -> bool {
    let n = norm(p);
    n.len() <= 3 && n.chars().nth(1) == Some(':')
}

pub fn looks_absolute(s: &str) -> bool {
    let b = s.as_bytes();
    (b.len() >= 3 && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/') && b[0].is_ascii_alphabetic())
        || s.starts_with("\\\\")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalises() {
        assert_eq!(norm("C:/Users/X/"), "c:\\users\\x");
        assert_eq!(norm("\\\\?\\C:\\A"), "c:\\a");
        assert!(is_under("C:/Users/X/proj", "c:\\users\\x"));
        assert!(!is_under("C:/Users/XY", "C:/Users/X"));
        assert!(is_drive_root("C:\\"));
        assert!(!is_drive_root("C:\\a"));
        assert_eq!(norm(r"C:\w\trusted\..\untrusted\."), r"c:\w\untrusted");
        assert_eq!(lexical(r"c:/a//b/../c/"), r"C:\a\c");
        assert!(!is_under(r"C:\w\trusted\..\untrusted", r"C:\w\trusted"));
    }
}
