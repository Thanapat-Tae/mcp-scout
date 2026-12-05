//! The only module allowed to touch the filesystem.
//!
//! Every path that comes from configuration (or from the user) is checked here before
//! any operation. Windows can start SMB traffic when it opens a UNC path or a path on a
//! mapped network drive, so anything that is not provably on a local fixed drive is
//! skipped and the caller reports `unknown`. Checks use string analysis plus
//! `GetDriveTypeW`, which reads the local drive table and does not contact the network.
//!
//! Not detected (documented limitation): symlinks/junctions whose target is remote.

use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Locality {
    Local,
    Remote,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriveKind {
    Fixed,
    Remote,
    Other,
}

/// Raised instead of touching a path whose locality is not established.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Skipped;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Other,
    Missing,
}

#[cfg(windows)]
fn system_drive_kind(letter: char) -> Option<DriveKind> {
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    // GetDriveType return values (stable Win32 ABI).
    const DRIVE_FIXED: u32 = 3;
    const DRIVE_REMOTE: u32 = 4;
    let root: Vec<u16> = format!("{}:\\", letter.to_ascii_uppercase())
        .encode_utf16()
        .chain(Some(0))
        .collect();
    // SAFETY: `root` is a valid NUL-terminated UTF-16 string that outlives the call.
    let t = unsafe { GetDriveTypeW(root.as_ptr()) };
    Some(match t {
        DRIVE_FIXED => DriveKind::Fixed,
        DRIVE_REMOTE => DriveKind::Remote,
        _ => DriveKind::Other,
    })
}

#[cfg(not(windows))]
fn system_drive_kind(_letter: char) -> Option<DriveKind> {
    None
}

/// Classifies an absolute path. Relative paths are `Unknown`: resolve them first.
pub fn locality(p: &str) -> Locality {
    locality_with(p, system_drive_kind)
}

pub fn locality_with(p: &str, drive: impl Fn(char) -> Option<DriveKind>) -> Locality {
    let s = p.trim();
    // `\\?\C:\x` is the extended form of a drive path; everything else under `\\` is a
    // UNC share or a device namespace.
    let s = match s.strip_prefix(r"\\?\").or_else(|| s.strip_prefix("//?/")) {
        Some(r) if r.len() >= 2 && r.as_bytes()[1] == b':' => r,
        Some(_) => return Locality::Remote,
        None => s,
    };
    if s.starts_with(r"\\") || s.starts_with("//") {
        return Locality::Remote;
    }
    let b = s.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
    {
        return match drive(b[0] as char) {
            Some(DriveKind::Fixed) => Locality::Local,
            Some(DriveKind::Remote) => Locality::Remote,
            _ => Locality::Unknown,
        };
    }
    if cfg!(not(windows)) && s.starts_with('/') {
        return Locality::Local;
    }
    Locality::Unknown
}

fn guard(p: &Path) -> Result<(), Skipped> {
    match locality(&p.display().to_string()) {
        Locality::Local => Ok(()),
        _ => Err(Skipped),
    }
}

pub fn kind(p: &Path) -> Result<Kind, Skipped> {
    guard(p)?;
    Ok(match std::fs::metadata(p) {
        Ok(m) if m.is_file() => Kind::File,
        Ok(m) if m.is_dir() => Kind::Dir,
        Ok(_) => Kind::Other,
        Err(_) => Kind::Missing,
    })
}

pub fn is_dir(p: &Path) -> bool {
    matches!(kind(p), Ok(Kind::Dir))
}

pub fn is_file(p: &Path) -> bool {
    matches!(kind(p), Ok(Kind::File))
}

pub fn exists(p: &Path) -> Result<bool, Skipped> {
    Ok(kind(p)? != Kind::Missing)
}

pub fn read_to_string(p: &Path) -> Result<std::io::Result<String>, Skipped> {
    guard(p)?;
    Ok(std::fs::read_to_string(p))
}

/// Child entries (name, path, modified-time not exposed on purpose: selection never uses it).
pub fn read_dir(p: &Path) -> Result<Vec<(String, std::path::PathBuf)>, Skipped> {
    guard(p)?;
    Ok(std::fs::read_dir(p)
        .map(|rd| {
            rd.flatten()
                .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
                .collect()
        })
        .unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake(c: char) -> Option<DriveKind> {
        match c.to_ascii_uppercase() {
            'C' => Some(DriveKind::Fixed),
            'Z' => Some(DriveKind::Remote),
            'E' => Some(DriveKind::Other),
            _ => None,
        }
    }

    #[test]
    fn unc_and_device_paths_are_never_local() {
        for p in [
            r"\\host\share\x.exe",
            "//host/share/x",
            r"\\?\UNC\host\share\x",
            r"\\.\pipe\x",
            r"\\?\GLOBALROOT\x",
            r"\\127.0.0.1\s\x",
        ] {
            assert_eq!(locality_with(p, fake), Locality::Remote, "{p}");
        }
    }

    #[test]
    fn mapped_and_removable_drives_are_not_trusted() {
        assert_eq!(locality_with(r"Z:\tools\x.exe", fake), Locality::Remote);
        assert_eq!(locality_with(r"E:\x", fake), Locality::Unknown);
        assert_eq!(
            locality_with(r"Q:\x", fake),
            Locality::Unknown,
            "unmapped letter"
        );
        assert_eq!(locality_with(r"C:\tools\x.exe", fake), Locality::Local);
        assert_eq!(locality_with(r"\\?\C:\tools\x.exe", fake), Locality::Local);
        assert_eq!(locality_with(r"c:/tools/x", fake), Locality::Local);
    }

    #[test]
    fn relative_and_drive_relative_paths_are_unknown() {
        assert_eq!(locality_with(r".\bin\x", fake), Locality::Unknown);
        assert_eq!(locality_with(r"C:bin\x", fake), Locality::Unknown);
        assert_eq!(locality_with("x.exe", fake), Locality::Unknown);
    }

    #[test]
    fn guarded_operations_refuse_remote_paths() {
        assert_eq!(kind(Path::new(r"\\127.0.0.1\share\x")), Err(Skipped));
        assert_eq!(exists(Path::new(r"\\127.0.0.1\share\x")), Err(Skipped));
        assert!(read_dir(Path::new(r"\\127.0.0.1\share")).is_err());
        assert!(read_to_string(Path::new(r"\\127.0.0.1\share\f")).is_err());
        assert!(!is_file(Path::new(r"\\127.0.0.1\share\f")));
    }
}
