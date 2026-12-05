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
    for (row, raw) in v["servers"].as_array_mut().unwrap().iter_mut().zip(&eff) {
        row["name"] = raw.name.clone().into();
    }
    for (row, raw) in v["inventory"].as_array_mut().unwrap().iter_mut().zip(&all) {
        row["name"] = raw.name.clone().into();
    }
    for (row, raw) in v["findings"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .zip(&s.findings)
    {
        if let Some(n) = &raw.server {
            row["server"] = n.clone().into();
        }
        if let Some((_, n)) = &raw.related {
            row["related"]["name"] = n.clone().into();
        }
    }
    let excl: Vec<_> = s.scans.iter().flat_map(|x| x.excluded.iter()).collect();
    for (row, raw) in v["excluded"].as_array_mut().unwrap().iter_mut().zip(&excl) {
        row["item"] = raw.item.clone().into();
    }
    v
}
