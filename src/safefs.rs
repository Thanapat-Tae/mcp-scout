//! The only module allowed to touch the filesystem.
//!
//! Guarantee (Windows): a path is opened only if
//!   1. it is a fully qualified drive path (`C:\…` or `\\?\C:\…`) with no stream, device or
//!      ambiguous component (`:`, trailing dot/space, wildcard);
//!   2. the drive letter's target is read from the object manager (`QueryDosDeviceW`: a
//!      symbolic-link lookup, no file-system or network I/O) and must be a local disk volume
//!      (`\Device\HarddiskVolumeN`). Mapped, `subst` and network drives, and letters that are
//!      not assigned, fail closed **before anything is opened**, so no redirector is contacted;
//!   3. the root is opened through that volume device (`\Device\HarddiskVolumeN\`), never
//!      through the re-pointable drive-letter alias, and that **handle** is validated: its
//!      device is a local, non-removable disk (`NtQueryVolumeInformationFile`,
//!      `FileFsDeviceInformation`) and the object it refers to is exactly the root of the same
//!      volume (`GetFinalPathNameByHandleW`). Re-pointing the drive letter at any time cannot
//!      change what is opened or read;
//!   4. every operation, including those on the root itself, opens relative to that validated
//!      handle in one `NtCreateFile` call with `OBJ_DONT_REPARSE`. The kernel then refuses to
//!      traverse any reparse point (junction, symlink, mount point, cloud placeholder, app-exec
//!      link) anywhere in the path, including the final component. The check *is* the open, so
//!      an ancestor swapped for a junction after any earlier look is still refused.
//!
//! Every operation works on the handle it opened (metadata, read, directory listing), so the
//! object inspected is the object validated. Anything else — including access-denied and
//! unexpected status codes — is `Skipped`, which callers report as `unknown`. Only
//! "name/path not found" is reported as missing.
//!
//! Other platforms: no equivalent is implemented, so every operation fails closed.

use std::path::{Path, PathBuf};

/// Raised instead of touching a path whose safe local access is not established.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Skipped;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Other,
    Missing,
}

/// A validated, lexically normalised local path: drive letter + components below its root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub drive: char,
    pub components: Vec<String>,
}

/// Pure lexical validation. `..` is resolved lexically, which is exact because no component
/// may be a reparse point (enforced at open time).
pub fn plan(p: &str) -> Result<Plan, Skipped> {
    let s = p.trim();
    let s = match s.strip_prefix(r"\\?\").or_else(|| s.strip_prefix("//?/")) {
        Some(r) => r,
        None if s.starts_with(r"\\") || s.starts_with("//") => return Err(Skipped),
        None => s,
    };
    let b = s.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || !matches!(b[2], b'\\' | b'/') {
        return Err(Skipped);
    }
    let mut components: Vec<String> = vec![];
    for c in s[3..].split(['\\', '/']).filter(|c| !c.is_empty()) {
        match c {
            "." => {}
            ".." => {
                components.pop().ok_or(Skipped)?;
            }
            _ => {
                let bad = c.ends_with(['.', ' '])
                    || c.chars().any(|ch| {
                        ch.is_control() || matches!(ch, ':' | '*' | '?' | '"' | '<' | '>' | '|')
                    });
                if bad {
                    return Err(Skipped);
                }
                components.push(c.to_string());
            }
        }
    }
    Ok(Plan {
        drive: (b[0] as char).to_ascii_uppercase(),
        components,
    })
}

/// A DOS device target names a plain local disk volume (not a redirector, `subst`, or other).
pub fn is_local_volume_target(target: &str) -> bool {
    target
        .strip_prefix(r"\Device\HarddiskVolume")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
}

/// The NT name to open for a drive's root, given the drive letter's DOS device target: the
/// volume device itself, never the drive-letter alias. `None` unless the target is a plain
/// local disk volume, in which case nothing may be opened.
pub fn volume_root(target: &str) -> Option<String> {
    is_local_volume_target(target).then(|| format!(r"{target}\"))
}

#[cfg(windows)]
mod imp {
    use super::{Kind, Plan, Skipped, is_local_volume_target, volume_root};
    use std::fs::File;
    use std::io::Read;
    use std::os::windows::fs::MetadataExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT,
        FileFsDeviceInformation, NtCreateFile, NtQueryVolumeInformationFile,
    };
    use windows_sys::Win32::Foundation::{
        HANDLE, NTSTATUS, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, STATUS_OBJECT_NAME_NOT_FOUND,
        STATUS_OBJECT_PATH_NOT_FOUND, UNICODE_STRING,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FULL_DIR_INFO, FILE_GENERIC_READ, FILE_LIST_DIRECTORY,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE,
        FileFullDirectoryInfo, FileFullDirectoryRestartInfo, GetFileInformationByHandleEx,
        GetFinalPathNameByHandleW, QueryDosDeviceW, SYNCHRONIZE, VOLUME_NAME_NT,
    };
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

    const FILE_DEVICE_DISK: u32 = 7;
    const FILE_REMOVABLE_MEDIA: u32 = 0x1;
    const FILE_REMOTE_DEVICE: u32 = 0x10;

    /// `FILE_FS_DEVICE_INFORMATION`.
    #[repr(C)]
    #[derive(Default)]
    struct FsDeviceInfo {
        device_type: u32,
        characteristics: u32,
    }

    /// What a drive letter names now, read from the object manager's DOS-device namespace.
    /// This resolves a symbolic link only: no file system or redirector is involved.
    pub(super) fn dos_target(drive: char) -> Option<String> {
        let name: Vec<u16> = format!("{drive}:\0").encode_utf16().collect();
        let mut buf = vec![0u16; 1024];
        // SAFETY: `name` is NUL-terminated; the buffer length is passed in u16 units.
        let n =
            unsafe { QueryDosDeviceW(name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if n == 0 || n > buf.len() {
            return None;
        }
        // A multi-string: the current target is the first entry.
        let first = buf[..n].split(|&c| c == 0).next()?;
        String::from_utf16(first).ok()
    }

    /// The handle refers to the root directory of `volume`, a local, fixed disk volume.
    pub(super) fn validate_root(root: &File, volume: &str) -> Result<(), Skipped> {
        let h = root.as_raw_handle() as HANDLE;
        let mut info = FsDeviceInfo::default();
        // SAFETY: zero-initialised plain-old-data out parameter.
        let mut iosb: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
        // SAFETY: valid handle; the output buffer and its size describe `info`.
        let st = unsafe {
            NtQueryVolumeInformationFile(
                h,
                &mut iosb,
                (&mut info as *mut FsDeviceInfo).cast(),
                std::mem::size_of::<FsDeviceInfo>() as u32,
                FileFsDeviceInformation,
            )
        };
        if st < 0
            || info.device_type != FILE_DEVICE_DISK
            || info.characteristics & (FILE_REMOTE_DEVICE | FILE_REMOVABLE_MEDIA) != 0
        {
            return Err(Skipped);
        }
        let mut buf = [0u16; 512];
        // SAFETY: valid handle; buffer length passed in u16 units.
        let n = unsafe {
            GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, VOLUME_NAME_NT)
        } as usize;
        if n == 0 || n >= buf.len() {
            return Err(Skipped);
        }
        match String::from_utf16_lossy(&buf[..n]).strip_suffix('\\') {
            Some(v) if is_local_volume_target(v) && v.eq_ignore_ascii_case(volume) => Ok(()),
            _ => Err(Skipped),
        }
    }

    pub(super) enum Open {
        Ok(File),
        Missing,
    }

    pub(super) fn nt_open(
        root: Option<&File>,
        name: &str,
        no_reparse: bool,
        access: u32,
        options: u32,
    ) -> Result<Open, Skipped> {
        let mut w: Vec<u16> = name.encode_utf16().collect();
        let bytes = u16::try_from(w.len() * 2).map_err(|_| Skipped)?;
        let us = UNICODE_STRING {
            Length: bytes,
            MaximumLength: bytes,
            Buffer: w.as_mut_ptr(),
        };
        let oa = OBJECT_ATTRIBUTES {
            Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: root.map_or(std::ptr::null_mut(), |f| f.as_raw_handle() as HANDLE),
            ObjectName: &us,
            Attributes: OBJ_CASE_INSENSITIVE | if no_reparse { OBJ_DONT_REPARSE } else { 0 },
            SecurityDescriptor: std::ptr::null(),
            SecurityQualityOfService: std::ptr::null(),
        };
        let mut h: HANDLE = std::ptr::null_mut();
        // SAFETY: zero-initialised plain-old-data out parameter.
        let mut iosb: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
        // SAFETY: every pointer refers to a live local; the call only opens (FILE_OPEN never
        // creates) and returns a handle we take ownership of below.
        let st: NTSTATUS = unsafe {
            NtCreateFile(
                &mut h,
                access | SYNCHRONIZE,
                &oa,
                &mut iosb,
                std::ptr::null(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                FILE_OPEN,
                options | FILE_SYNCHRONOUS_IO_NONALERT,
                std::ptr::null(),
                0,
            )
        };
        if st >= 0 {
            // SAFETY: NtCreateFile succeeded and returned an owned handle.
            return Ok(Open::Ok(unsafe { File::from_raw_handle(h as _) }));
        }
        if st == STATUS_OBJECT_NAME_NOT_FOUND || st == STATUS_OBJECT_PATH_NOT_FOUND {
            return Ok(Open::Missing);
        }
        // Includes STATUS_REPARSE_POINT_ENCOUNTERED, access denied and anything unexpected.
        Err(Skipped)
    }

    fn open(plan: &Plan, access: u32, options: u32) -> Result<Open, Skipped> {
        // Locality is established before any open; the open then names the volume device,
        // so no later change of the drive letter can redirect it.
        let volume = dos_target(plan.drive).ok_or(Skipped)?;
        let root_name = volume_root(&volume).ok_or(Skipped)?;
        let root_access = FILE_READ_ATTRIBUTES | FILE_TRAVERSE | FILE_LIST_DIRECTORY;
        let root = match nt_open(None, &root_name, true, root_access, FILE_DIRECTORY_FILE)? {
            Open::Ok(f) => f,
            Open::Missing => return Err(Skipped),
        };
        validate_root(&root, &volume)?;
        if plan.components.is_empty() && options & FILE_NON_DIRECTORY_FILE != 0 {
            return Ok(Open::Missing);
        }
        // An empty name re-opens the validated root itself.
        let opened = nt_open(
            Some(&root),
            &plan.components.join("\\"),
            true,
            access,
            options,
        )?;
        if let Open::Ok(f) = &opened {
            let m = f.metadata().map_err(|_| Skipped)?;
            if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(Skipped);
            }
        }
        Ok(opened)
    }

    pub fn kind(plan: &Plan) -> Result<Kind, Skipped> {
        match open(plan, FILE_READ_ATTRIBUTES, 0)? {
            Open::Missing => Ok(Kind::Missing),
            Open::Ok(f) => {
                let m = f.metadata().map_err(|_| Skipped)?;
                Ok(if m.is_dir() {
                    Kind::Dir
                } else if m.is_file() {
                    Kind::File
                } else {
                    Kind::Other
                })
            }
        }
    }

    pub fn read_to_string(plan: &Plan) -> Result<Option<std::io::Result<String>>, Skipped> {
        match open(plan, FILE_GENERIC_READ, 0)? {
            Open::Missing => Ok(None),
            Open::Ok(mut f) => {
                if !f.metadata().map_err(|_| Skipped)?.is_file() {
                    return Ok(Some(Err(std::io::Error::other("not a regular file"))));
                }
                let mut s = String::new();
                Ok(Some(f.read_to_string(&mut s).map(|_| s)))
            }
        }
    }

    pub fn read_dir(plan: &Plan) -> Result<Vec<String>, Skipped> {
        let f = match open(
            plan,
            FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
            FILE_DIRECTORY_FILE,
        )? {
            Open::Ok(f) => f,
            Open::Missing => return Ok(vec![]),
        };
        let mut buf = vec![0u64; 8192];
        let mut names = vec![];
        let mut class = FileFullDirectoryRestartInfo;
        loop {
            // SAFETY: `buf` is a writable, 8-byte aligned buffer of the stated size.
            let ok = unsafe {
                GetFileInformationByHandleEx(
                    f.as_raw_handle() as HANDLE,
                    class,
                    buf.as_mut_ptr().cast(),
                    (buf.len() * 8) as u32,
                )
            };
            if ok == 0 {
                break; // ERROR_NO_MORE_FILES or an error: either way, stop.
            }
            class = FileFullDirectoryInfo;
            let base = buf.as_ptr().cast::<u8>();
            let mut off = 0usize;
            loop {
                // SAFETY: the kernel filled `buf` with a chain of FILE_FULL_DIR_INFO records;
                // `off` always points at the start of one inside the buffer.
                let rec =
                    unsafe { std::ptr::read_unaligned(base.add(off).cast::<FILE_FULL_DIR_INFO>()) };
                let name_off = off + std::mem::offset_of!(FILE_FULL_DIR_INFO, FileName);
                let len = rec.FileNameLength as usize / 2;
                if name_off + len * 2 > buf.len() * 8 {
                    return Err(Skipped);
                }
                // SAFETY: bounds checked just above.
                let units: Vec<u16> = (0..len)
                    .map(|i| unsafe {
                        std::ptr::read_unaligned(base.add(name_off + i * 2).cast::<u16>())
                    })
                    .collect();
                let name = String::from_utf16_lossy(&units);
                if name != "." && name != ".." {
                    names.push(name);
                }
                if rec.NextEntryOffset == 0 {
                    break;
                }
                off += rec.NextEntryOffset as usize;
            }
        }
        Ok(names)
    }
}

#[cfg(not(windows))]
mod imp {
    use super::{Kind, Plan, Skipped};
    pub fn kind(_: &Plan) -> Result<Kind, Skipped> {
        Err(Skipped)
    }
    pub fn read_to_string(_: &Plan) -> Result<Option<std::io::Result<String>>, Skipped> {
        Err(Skipped)
    }
    pub fn read_dir(_: &Plan) -> Result<Vec<String>, Skipped> {
        Err(Skipped)
    }
}

fn plan_of(p: &Path) -> Result<Plan, Skipped> {
    plan(p.to_str().ok_or(Skipped)?)
}

pub fn kind(p: &Path) -> Result<Kind, Skipped> {
    imp::kind(&plan_of(p)?)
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

/// `Ok(None)` = missing; `Ok(Some(Err))` = opened but not readable as UTF-8 text.
pub fn read_to_string(p: &Path) -> Result<Option<std::io::Result<String>>, Skipped> {
    imp::read_to_string(&plan_of(p)?)
}

/// Child entry names with their paths. Listed through the directory's own handle.
pub fn read_dir(p: &Path) -> Result<Vec<(String, PathBuf)>, Skipped> {
    Ok(imp::read_dir(&plan_of(p)?)?
        .into_iter()
        .map(|n| {
            let child = p.join(&n);
            (n, child)
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unc_device_and_relative_paths_never_plan() {
        for p in [
            r"\\host\share\x.exe",
            "//host/share/x",
            r"\\?\UNC\host\share\x",
            r"\\.\pipe\x",
            r"\\?\GLOBALROOT\x",
            r"\\127.0.0.1\s\x",
            r".\bin\x",
            r"C:bin\x",
            "x.exe",
            r"C:\a\file.txt:stream",
            r"C:\a\trailingdot.\x",
            r"C:\a\..\..\x",
            r"C:\a\wild*",
        ] {
            assert_eq!(plan(p), Err(Skipped), "{p}");
        }
    }

    #[test]
    fn drive_paths_normalise_lexically() {
        assert_eq!(
            plan(r"\\?\c:\a\.\b\..\c/d").unwrap(),
            Plan {
                drive: 'C',
                components: vec!["a".into(), "c".into(), "d".into()]
            }
        );
        assert_eq!(plan(r"C:\").unwrap().components, Vec::<String>::new());
    }

    #[test]
    fn only_plain_disk_volumes_are_local_targets() {
        assert!(is_local_volume_target(r"\Device\HarddiskVolume3"));
        for t in [
            r"\??\C:\subst\target",
            r"\Device\LanmanRedirector\;Z:0000000000012345\server\share",
            r"\Device\Mup\;WebDavRedirector\server",
            r"\Device\CdRom0",
            r"\Device\HarddiskVolume",
            r"\Device\HarddiskVolumeShadowCopy1",
        ] {
            assert!(!is_local_volume_target(t), "{t}");
        }
    }

    /// Mapped, `subst`, WebDAV and pipe targets yield no name to open, so the root open (the
    /// first I/O) never happens for them; a local volume is opened by its device name.
    #[test]
    fn only_local_volumes_get_a_root_to_open() {
        assert_eq!(
            volume_root(r"\Device\HarddiskVolume3").as_deref(),
            Some(r"\Device\HarddiskVolume3\")
        );
        for t in [
            r"\Device\LanmanRedirector\;Z:0000000000012345\server\share",
            r"\Device\Mup\;LanmanRedirector\;Z:0000000000012345\server\share",
            r"\Device\Mup\;WebDavRedirector\;Y:0000000000012345\server\DavWWWRoot",
            r"\Device\WebDavRedirector\;Y:0000000000012345\server",
            r"\Device\NamedPipe\x",
            r"\??\C:\subst\target",
            r"\??\UNC\server\share",
            r"\Device\HarddiskVolume3\sub",
            "",
        ] {
            assert_eq!(volume_root(t), None, "{t}");
        }
    }

    /// The real resolution on this machine: the drive holding the temp directory resolves to
    /// a local volume, and an unassigned letter is refused before any open.
    #[cfg(windows)]
    #[test]
    fn drive_letters_resolve_through_the_object_manager() {
        let d = tempfile::TempDir::new().unwrap();
        let drive = d.path().display().to_string().chars().next().unwrap();
        let target = imp::dos_target(drive.to_ascii_uppercase()).expect("temp drive target");
        assert!(is_local_volume_target(&target), "{target}");
        let free = ('D'..='Z').rev().find(|c| imp::dos_target(*c).is_none());
        if let Some(c) = free {
            let root = format!(r"{c}:\");
            assert_eq!(kind(Path::new(&root)), Err(Skipped));
            assert_eq!(kind(Path::new(&format!(r"{root}x"))), Err(Skipped));
        }
    }

    #[test]
    fn guarded_operations_refuse_remote_paths() {
        assert_eq!(kind(Path::new(r"\\127.0.0.1\share\x")), Err(Skipped));
        assert_eq!(exists(Path::new(r"\\127.0.0.1\share\x")), Err(Skipped));
        assert!(read_dir(Path::new(r"\\127.0.0.1\share")).is_err());
        assert!(read_to_string(Path::new(r"\\127.0.0.1\share\f")).is_err());
        assert!(!is_file(Path::new(r"\\127.0.0.1\share\f")));
    }

    #[cfg(windows)]
    #[test]
    fn plain_local_files_and_dirs_are_readable() {
        let d = tempfile::TempDir::new().unwrap();
        let f = d.path().join("a.txt");
        std::fs::write(&f, "hello").unwrap();
        std::fs::create_dir(d.path().join("sub")).unwrap();
        assert_eq!(kind(&f), Ok(Kind::File));
        assert_eq!(kind(d.path()), Ok(Kind::Dir));
        assert_eq!(kind(&d.path().join("none")), Ok(Kind::Missing));
        assert_eq!(read_to_string(&f).unwrap().unwrap().unwrap(), "hello");
        let mut names: Vec<String> = read_dir(d.path())
            .unwrap()
            .into_iter()
            .map(|e| e.0)
            .collect();
        names.sort();
        assert_eq!(names, vec!["a.txt", "sub"]);
    }

    /// The validation binds to the opened object, not to the drive letter: a handle to the
    /// volume root passes; a handle to a directory inside the volume (what a `subst` drive's
    /// root resolves to) is refused. No drive mapping is changed.
    #[cfg(windows)]
    #[test]
    fn root_validation_binds_to_the_handle() {
        use windows_sys::Wdk::Storage::FileSystem::FILE_DIRECTORY_FILE;
        use windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;
        let d = tempfile::TempDir::new().unwrap();
        let open = |p: &str| match imp::nt_open(
            None,
            &format!(r"\??\{p}"),
            false,
            FILE_READ_ATTRIBUTES,
            FILE_DIRECTORY_FILE,
        ) {
            Ok(imp::Open::Ok(f)) => f,
            _ => panic!("open {p}"),
        };
        let drive = d.path().display().to_string()[..1].to_uppercase();
        let volume = imp::dos_target(drive.chars().next().unwrap()).unwrap();
        assert_eq!(
            imp::validate_root(&open(&format!(r"{drive}:\")), &volume),
            Ok(())
        );
        let sub = d.path().display().to_string();
        assert_eq!(imp::validate_root(&open(&sub), &volume), Err(Skipped));
        // The right kind of handle for a different volume is refused too.
        assert_eq!(
            imp::validate_root(&open(&format!(r"{drive}:\")), r"\Device\HarddiskVolume999"),
            Err(Skipped)
        );
        // Root-only operations go through the validated handle.
        assert_eq!(kind(Path::new(&format!(r"{drive}:\"))), Ok(Kind::Dir));
        assert!(
            !read_dir(Path::new(&format!(r"{drive}:\")))
                .unwrap()
                .is_empty()
        );
    }

    #[cfg(windows)]
    #[test]
    fn junction_anywhere_in_the_path_fails_closed() {
        let d = tempfile::TempDir::new().unwrap();
        let real = d.path().join("real");
        std::fs::create_dir_all(real.join("inner")).unwrap();
        std::fs::write(real.join("inner/f.txt"), "x").unwrap();
        let link = d.path().join("link");
        let ok = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(&real)
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "junction creation failed");
        assert_eq!(kind(&real.join("inner/f.txt")), Ok(Kind::File), "control");
        assert_eq!(kind(&link), Err(Skipped), "final component");
        assert_eq!(kind(&link.join("inner/f.txt")), Err(Skipped), "ancestor");
        assert_eq!(
            kind(&link.join("nothere")),
            Err(Skipped),
            "missing below a junction"
        );
        assert!(read_to_string(&link.join("inner/f.txt")).is_err());
        assert!(read_dir(&link).is_err());
    }
}
