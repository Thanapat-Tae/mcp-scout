//! Guards the "never execute, never modify, never touch non-local paths" contract at the
//! source level. This is a lint, not a proof: the runtime guarantee is `safefs`, whose
//! behaviour is covered by its own unit tests and by the F7 regression test.

use std::fs;
use std::path::Path;

fn sources(dir: &Path, out: &mut Vec<(String, String)>) {
    for e in fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            sources(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push((p.display().to_string(), fs::read_to_string(&p).unwrap()));
        }
    }
}

fn production_sources() -> Vec<(String, String)> {
    let mut files = vec![];
    sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    assert!(!files.is_empty());
    files
}

#[test]
fn production_code_cannot_spawn_processes_or_write_files() {
    let forbidden = [
        "Command::new",
        "process::Command",
        "fs::write",
        "File::create",
        "OpenOptions",
        "remove_file",
        "remove_dir",
        "fs::rename",
        "fs::copy",
        "create_dir",
        ".kill(",
        "TcpStream",
        "TcpListener",
        "UdpSocket",
        "ToSocketAddrs",
        "reqwest",
    ];
    for (name, src) in &production_sources() {
        // ignore the test modules at the bottom of each file
        let prod = src.split("#[cfg(test)]").next().unwrap();
        for f in forbidden {
            assert!(!prod.contains(f), "{name} uses `{f}`");
        }
    }
}

/// Every filesystem read must go through `safefs`, which refuses UNC paths and
/// mapped/remote drives. Only `safefs.rs` itself may call the standard library directly.
#[test]
fn only_safefs_touches_the_filesystem() {
    let direct = [
        "std::fs",
        "fs::read",
        "fs::metadata",
        "File::open",
        ".exists()",
        ".is_file()",
        ".is_dir()",
        ".try_exists()",
        "read_dir(",
        "canonicalize",
        "symlink_metadata",
        ".metadata(",
    ];
    for (name, src) in &production_sources() {
        if name.replace('\\', "/").ends_with("src/safefs.rs") {
            continue;
        }
        // Calls routed through `safefs` are fine; neutralise them before looking.
        let prod = src
            .split("#[cfg(test)]")
            .next()
            .unwrap()
            .replace("safefs::read_dir", "SAFEFS_ls")
            .replace("safefs::", "SAFEFS_");
        for pat in direct {
            assert!(
                !prod.contains(pat),
                "{name} calls `{pat}` directly; use crate::safefs"
            );
        }
    }
}
