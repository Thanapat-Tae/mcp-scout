//! Guards the "never execute, never modify" contract at the source level.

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

#[test]
fn production_code_cannot_spawn_processes_or_write_files() {
    let mut files = vec![];
    sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    assert!(!files.is_empty());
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
        "reqwest",
    ];
    for (name, src) in &files {
        // ignore the test modules at the bottom of each file
        let prod = src.split("#[cfg(test)]").next().unwrap();
        for f in forbidden {
            assert!(!prod.contains(f), "{name} uses `{f}`");
        }
    }
}
