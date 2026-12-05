//! Test-only view of a scan with raw names restored.
//!
//! Public output names servers by opaque ids, so tests that assert *which* definition won
//! build the same report through the library and put each row's raw name back. The CLI's
//! output boundary is tested separately by running the binary.

#![allow(dead_code)]

use mcp_scout::checks::Env;
use mcp_scout::model::Agent;
use mcp_scout::paths::Context;
use mcp_scout::report;
use serde_json::Value;
use std::path::Path;

/// `scan --json` for `home`/`cwd` (managed policy read from `pf`), with raw names.
pub fn view(home: &Path, cwd: &Path, pd: &Path, pf: Option<&Path>) -> Value {
    view_for(home, cwd, pd, pf, &[Agent::Claude, Agent::Codex])
}

/// `view` restricted to some agents (`scan --agent`).
pub fn view_for(home: &Path, cwd: &Path, pd: &Path, pf: Option<&Path>, which: &[Agent]) -> Value {
    let mut ctx = Context::detect(Some(home.to_path_buf()), Some(cwd.to_path_buf())).unwrap();
    ctx.program_data = Some(pd.to_path_buf());
    if let Some(pf) = pf {
        ctx.program_files = Some(pf.to_path_buf());
    }
    let s = report::scan(&ctx, &Env::from_process(), which);
    let mut v = serde_json::to_value(s.report()).unwrap();
    let all: Vec<_> = s.servers().collect();
    let eff: Vec<_> = all.iter().filter(|x| x.is_effective()).collect();
    for (row, raw) in rows(&mut v, "servers", eff.len()).zip(&eff) {
        restore(&mut row["name"], &raw.name, &["server"]);
    }
    for (row, raw) in rows(&mut v, "inventory", all.len()).zip(&all) {
        restore(&mut row["name"], &raw.name, &["server"]);
    }
    for (row, raw) in rows(&mut v, "findings", s.findings.len()).zip(&s.findings) {
        if let Some(n) = &raw.server {
            restore(&mut row["server"], n, &["server"]);
        }
        if let Some((_, n)) = &raw.related {
            restore(&mut row["related"]["name"], n, &["server"]);
        }
    }
    let excl: Vec<_> = s.scans.iter().flat_map(|x| x.excluded.iter()).collect();
    for (row, raw) in rows(&mut v, "excluded", excl.len()).zip(&excl) {
        restore(&mut row["item"], &raw.item, &["server", "plugin"]);
    }
    v
}

/// The rows of `key`, which must be exactly as many as the raw items they are zipped with.
fn rows<'a>(v: &'a mut Value, key: &str, n: usize) -> impl Iterator<Item = &'a mut Value> {
    let rows = v[key].as_array_mut().unwrap();
    assert_eq!(
        rows.len(),
        n,
        "{key}: public rows and raw items differ in number"
    );
    rows.iter_mut()
}

/// Replaces a public opaque id (`<prefix>-N`) with the raw name it stands for.
fn restore(slot: &mut Value, raw: &str, prefixes: &[&str]) {
    let id = slot
        .as_str()
        .unwrap_or_else(|| panic!("no public name: {slot}"));
    let opaque = id.split_once('-').is_some_and(|(p, n)| {
        prefixes.contains(&p) && !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
    });
    assert!(opaque, "public name {id:?} is not an opaque id");
    *slot = raw.into();
}
