//! Turns one raw server definition (JSON, or TOML converted to JSON) into a [`Server`].
//!
//! All values stay raw and internal; env/header values are reduced to key names (internal)
//! plus an in-memory digest. Nothing here decides what is shown (`public.rs` does).

use crate::model::{Agent, CredentialSite, Role, Scope, Server, SourceKind, State, Transport};
use crate::public::{is_env_reference, is_secret_key};
use serde_json::Value;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

fn keys_of(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Object(m)) => m.keys().cloned().collect(),
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| match x {
                Value::String(s) => Some(s.clone()),
                Value::Object(o) => o.get("name").and_then(|n| n.as_str()).map(String::from),
                _ => None,
            })
            .collect(),
        _ => vec![],
    }
}

fn values_of(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Object(m)) => m.iter().map(|(k, v)| format!("{k}={v}")).collect(),
        _ => vec![],
    }
}

fn sorted(mut names: Vec<String>) -> Vec<String> {
    names.sort();
    names.dedup();
    names
}

pub fn parse_server(
    agent: Agent,
    name: &str,
    scope: Scope,
    source: SourceKind,
    v: &Value,
) -> Server {
    let command = v.get("command").and_then(|c| c.as_str()).map(String::from);
    let args: Vec<String> = v
        .get("args")
        .and_then(|a| a.as_array())
        .map(|a| {
            a.iter()
                .map(|x| {
                    x.as_str()
                        .map(String::from)
                        .unwrap_or_else(|| x.to_string())
                })
                .collect()
        })
        .unwrap_or_default();
    let url = v.get("url").and_then(|u| u.as_str()).map(String::from);
    let ty = v.get("type").and_then(|t| t.as_str()).unwrap_or("");
    let transport = if url.is_some() || matches!(ty, "http" | "sse" | "streamable-http") {
        Transport::Http
    } else {
        Transport::Stdio
    };

    let mut env_keys = keys_of(v.get("env"));
    env_keys.extend(keys_of(v.get("env_vars")));
    let mut header_keys = keys_of(v.get("headers"));
    header_keys.extend(keys_of(v.get("http_headers")));
    header_keys.extend(keys_of(v.get("env_http_headers")));
    if v.get("bearer_token_env_var").is_some() {
        header_keys.push("Authorization".into());
    }

    let mut inline_credentials: Vec<CredentialSite> = vec![];
    for (field, site) in [
        ("env", CredentialSite::Env),
        ("headers", CredentialSite::Header),
        ("http_headers", CredentialSite::Header),
    ] {
        if let Some(m) = v.get(field).and_then(|m| m.as_object()) {
            for (k, val) in m {
                if let Some(val) = val.as_str()
                    && is_secret_key(k)
                    && val.len() >= 8
                    && !is_env_reference(val)
                {
                    inline_credentials.push(site);
                }
            }
        }
    }
    inline_credentials.sort();

    let mut hidden: Vec<String> = values_of(v.get("env"));
    hidden.extend(values_of(v.get("headers")));
    hidden.extend(values_of(v.get("http_headers")));
    hidden.sort();
    let mut h = DefaultHasher::new();
    hidden.hash(&mut h);

    let disabled = v.get("enabled").and_then(|e| e.as_bool()) == Some(false);
    Server {
        agent,
        name: name.to_string(),
        scope,
        source,
        transport,
        state: if disabled {
            State::Excluded
        } else {
            State::Active
        },
        state_reason: disabled.then_some("disabled in config (enabled = false)"),
        applies_here: true,
        role: Role::Effective,
        command,
        args,
        url,
        env_keys: sorted(env_keys),
        header_keys: sorted(header_keys),
        inline_credentials,
        secret_digest: h.finish(),
        plugin_root: None,
    }
}

/// Reads `{"mcpServers": {...}}`, a bare `{name: {...}}` map, or a Codex `mcp_servers` table.
/// `Err` is a structural problem (reported as `unknown`, never silently ignored).
pub fn servers_in(v: &Value) -> Result<Vec<(String, &Value)>, &'static str> {
    let map = match (v.get("mcpServers"), v.get("mcp_servers")) {
        (Some(m), _) | (None, Some(m)) => m,
        (None, None) => v,
    };
    match map {
        Value::Null => Ok(vec![]),
        Value::Object(m) => Ok(m
            .iter()
            .filter(|(_, d)| d.is_object())
            .map(|(k, d)| (k.clone(), d))
            .collect()),
        _ => Err("the server table is not a table/object"),
    }
}

/// Structural problems inside one definition (fixed texts).
pub fn def_issues(def: &Value) -> Vec<&'static str> {
    let mut out = vec![];
    if let Some(a) = def.get("args")
        && !a
            .as_array()
            .is_some_and(|l| l.iter().all(|x| x.is_string()))
    {
        out.push("`args` is not a list of strings");
    }
    if def.get("command").is_some_and(|x| !x.is_string()) {
        out.push("`command` is not a string");
    }
    if def.get("url").is_some_and(|x| !x.is_string()) {
        out.push("`url` is not a string");
    }
    for k in ["env", "headers", "http_headers"] {
        if def.get(k).is_some_and(|x| !x.is_object()) {
            out.push(match k {
                "env" => "`env` is not a table/object",
                "headers" => "`headers` is not a table/object",
                _ => "`http_headers` is not a table/object",
            });
        }
    }
    if def.get("command").is_none() && def.get("url").is_none() && def.get("enabled").is_none() {
        out.push("defines neither `command` nor `url`");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ScopeKind;
    use serde_json::json;

    fn parse(v: Value) -> Server {
        parse_server(
            Agent::Claude,
            "x",
            Scope {
                kind: ScopeKind::User,
                path: None,
            },
            SourceKind::Unspecified,
            &v,
        )
    }

    #[test]
    fn credentials_are_reduced_to_sites() {
        let s = parse(
            json!({"command":"node","env":{"GITHUB_TOKEN":"ghp_abcdefghijklmnopqrstuvwxyz0123456789","LOG":"debug"},
            "headers":{"Authorization":"Bearer abcdefgh123"}}),
        );
        assert_eq!(
            s.inline_credentials,
            vec![CredentialSite::Env, CredentialSite::Header]
        );
        assert_eq!(s.env_keys, vec!["GITHUB_TOKEN", "LOG"]);
    }

    #[test]
    fn malformed_shapes_are_reported() {
        assert!(servers_in(&json!({"mcpServers":"nope"})).is_err());
        assert!(!def_issues(&json!({"command":"x","args":"not-a-list"})).is_empty());
        assert!(!def_issues(&json!({"args":[]})).is_empty());
        assert!(def_issues(&json!({"command":"x","args":["a"]})).is_empty());
    }
}
