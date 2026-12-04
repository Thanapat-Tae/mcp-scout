//! Path helpers and the environment a scan runs against.

use std::path::{Path, PathBuf};

/// Everything a scan needs to know about the machine. Overridable so tests can
/// point at synthetic directories.
#[derive(Clone, Debug)]
pub struct Context {
    pub home: PathBuf,
    pub cwd: PathBuf,
    pub program_data: Option<PathBuf>,
}

impl Context {
    pub fn detect(home: Option<PathBuf>, cwd: Option<PathBuf>) -> anyhow::Result<Self> {
        let home = match home {
            Some(h) => h,
            None => std::env::var_os("USERPROFILE")
                .or_else(|| std::env::var_os("HOME"))
                .map(PathBuf::from)
                .ok_or_else(|| anyhow::anyhow!("cannot determine home directory; pass --home"))?,
        };
        let cwd = match cwd {
            Some(c) => c,
            None => std::env::current_dir()?,
        };
        Ok(Context {
            home,
            cwd,
            program_data: std::env::var_os("ProgramData").map(PathBuf::from),
        })
    }
}

/// Canonical comparison form: backslashes, lowercase, no `\\?\`, no trailing slash.
pub fn norm(p: &str) -> String {
    let mut s = p.replace('/', "\\").to_lowercase();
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
    }
}
