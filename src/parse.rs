//! Turns one raw server definition (JSON, or TOML converted to JSON) into a
//! redacted [`Server`]. Env/header values are reduced to names + an in-memory digest.

use crate::model::{Agent, Scope, Server, State, Transport};
use crate::redact::{is_env_reference, is_secret_key, redact_args, redact_url};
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

pub fn parse_server(agent: Agent, name: &str, scope: Scope, source: &str, v: &Value) -> Server {
    let command = v.get("command").and_then(|c| c.as_str()).map(String::from);
    let raw_args: Vec<String> = v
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
    let (args, mut secrets) = redact_args(&raw_args);

    let url = v.get("url").and_then(|u| u.as_str()).map(redact_url);
    let ty = v.get("type").and_then(|t| t.as_str()).unwrap_or("");
    let transport = if url.is_some() || matches!(ty, "http" | "sse" | "streamable-http") {
        Transport::Http
    } else {
        Transport::Stdio
    };

    let mut env_keys = keys_of(v.get("env"));
    env_keys.extend(keys_of(v.get("env_vars")));
    env_keys.sort();
    env_keys.dedup();

    let mut header_keys = keys_of(v.get("headers"));
    header_keys.extend(keys_of(v.get("http_headers")));
    header_keys.extend(keys_of(v.get("env_http_headers")));
    if v.get("bearer_token_env_var").is_some() {
        header_keys.push("Authorization".into());
    }
    header_keys.sort();
    header_keys.dedup();

    let mut inline_credentials: Vec<String> = vec![];
    if !secrets.is_empty() {
        inline_credentials.push("args".into());
    }
    for (field, tag) in [
        ("env", "env"),
        ("headers", "header"),
        ("http_headers", "header"),
    ] {
        if let Some(m) = v.get(field).and_then(|m| m.as_object()) {
            for (k, val) in m {
                if let Some(val) = val.as_str()
                    && is_secret_key(k)
                    && val.len() >= 8
                    && !is_env_reference(val)
                {
                    inline_credentials.push(format!("{tag}:{k}"));
                }
            }
        }
    }
    inline_credentials.sort();
    secrets.extend(values_of(v.get("env")));
    secrets.extend(values_of(v.get("headers")));
    secrets.extend(values_of(v.get("http_headers")));
    secrets.sort();
    let mut h = DefaultHasher::new();
    secrets.hash(&mut h);

    let disabled = v.get("enabled").and_then(|e| e.as_bool()) == Some(false);
    Server {
        agent,
        name: name.to_string(),
        scope,
        source: source.to_string(),
        transport,
        state: if disabled {
            State::Excluded
        } else {
            State::Active
        },
        state_reason: disabled.then(|| "disabled in config (enabled = false)".to_string()),
        applies_here: true,
        command,
        args,
        url,
        env_keys,
        header_keys,
        inline_credentials,
        secret_digest: h.finish(),
        plugin_root: None,
    }
}

/// Reads `{"mcpServers": {...}}`, a bare `{name: {...}}` map, or a Codex `mcp_servers` table.
pub fn servers_in(v: &Value) -> Vec<(String, &Value)> {
    let map = v
        .get("mcpServers")
        .or_else(|| v.get("mcp_servers"))
        .unwrap_or(v);
    match map.as_object() {
        Some(m) => m
            .iter()
            .filter(|(_, d)| d.is_object())
            .map(|(k, d)| (k.clone(), d))
            .collect(),
        None => vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ScopeKind;
    use serde_json::json;

    #[test]
    fn env_values_never_stored() {
        let v = json!({"command":"node","args":["s.js","--api-key","K123"],
                       "env":{"GITHUB_TOKEN":"ghp_abcdefghijklmnopqrstuvwxyz0123456789"},
                       "headers":{"Authorization":"Bearer abc"}});
        let s = parse_server(
            Agent::Claude,
            "x",
            Scope {
                kind: ScopeKind::User,
                path: None,
            },
            "f",
            &v,
        );
        let out = serde_json::to_string(&s).unwrap();
        assert!(!out.contains("ghp_"));
        assert!(!out.contains("K123"));
        assert!(!out.contains("Bearer"));
        assert_eq!(s.env_keys, vec!["GITHUB_TOKEN"]);
        assert_eq!(s.header_keys, vec!["Authorization"]);
    }
}
