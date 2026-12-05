//! Turns one raw server definition (JSON, or TOML converted to JSON) into a [`Server`].
//!
//! Public fields are allowlist-rendered (`public.rs`); raw launch data goes to `Server::raw`
//! (never serialized). Env/header values are reduced to names + an in-memory digest.

use crate::model::{Agent, Raw, Scope, ScopeKind, Server, State, Transport};
use crate::public::{
    is_env_reference, is_secret_key, public_args, public_command, public_name, public_path,
    public_url,
};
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

fn sanitized(mut names: Vec<String>) -> Vec<String> {
    names.sort();
    names.dedup();
    names.iter().map(|n| public_name(n)).collect()
}

pub fn parse_server(agent: Agent, name: &str, scope: Scope, source: &str, v: &Value) -> Server {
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

    // Inline credentials: names only, never values.
    let mut inline_credentials: Vec<String> = vec![];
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
                    inline_credentials.push(format!("{tag}:{}", public_name(k)));
                }
            }
        }
    }
    inline_credentials.sort();

    // In-memory digest of every value that is not shown, so drift can say "values differ".
    let mut hidden: Vec<String> = values_of(v.get("env"));
    hidden.extend(values_of(v.get("headers")));
    hidden.extend(values_of(v.get("http_headers")));
    hidden.sort();
    let mut h = DefaultHasher::new();
    hidden.hash(&mut h);

    let disabled = v.get("enabled").and_then(|e| e.as_bool()) == Some(false);
    let program = command.clone().unwrap_or_default();
    let pub_scope = Scope {
        kind: scope.kind,
        path: scope.path.as_deref().map(|p| {
            if scope.kind == ScopeKind::Plugin {
                public_name(p)
            } else {
                public_path(p)
            }
        }),
    };
    Server {
        agent,
        name: public_name(name),
        scope: pub_scope,
        source: public_path(source),
        transport,
        state: if disabled {
            State::Excluded
        } else {
            State::Active
        },
        state_reason: disabled.then(|| "disabled in config (enabled = false)".to_string()),
        applies_here: true,
        effective: false,
        command: command.as_deref().map(public_command),
        args: public_args(&program, &args),
        url: url.as_deref().map(public_url),
        env_keys: sanitized(env_keys),
        header_keys: sanitized(header_keys),
        inline_credentials,
        secret_digest: h.finish(),
        raw: Raw {
            name: name.to_string(),
            command,
            args,
            url,
            scope_path: scope.path,
        },
        plugin_root: None,
    }
}

/// Reads `{"mcpServers": {...}}`, a bare `{name: {...}}` map, or a Codex `mcp_servers` table.
/// `Err` describes a structural problem (reported as `unknown`, never silently ignored).
pub fn servers_in(v: &Value) -> Result<Vec<(String, &Value)>, String> {
    let (key, map) = match (v.get("mcpServers"), v.get("mcp_servers")) {
        (Some(m), _) => ("mcpServers", m),
        (None, Some(m)) => ("mcp_servers", m),
        (None, None) => ("", v),
    };
    match map {
        Value::Null => Ok(vec![]),
        Value::Object(m) => Ok(m
            .iter()
            .filter(|(_, d)| d.is_object())
            .map(|(k, d)| (k.clone(), d))
            .collect()),
        _ => Err(format!("`{key}` is not a table/object")),
    }
}

/// Structural problems inside one definition.
pub fn def_issues(def: &Value) -> Vec<String> {
    let mut out = vec![];
    if let Some(a) = def.get("args")
        && !a
            .as_array()
            .is_some_and(|l| l.iter().all(|x| x.is_string()))
    {
        out.push("`args` is not a list of strings".to_string());
    }
    for k in ["command", "url"] {
        if def.get(k).is_some_and(|x| !x.is_string()) {
            out.push(format!("`{k}` is not a string"));
        }
    }
    for k in ["env", "headers", "http_headers"] {
        if def.get(k).is_some_and(|x| !x.is_object()) {
            out.push(format!("`{k}` is not a table/object"));
        }
    }
    if def.get("command").is_none() && def.get("url").is_none() && def.get("enabled").is_none() {
        out.push("defines neither `command` nor `url`".to_string());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parse(v: Value) -> Server {
        parse_server(
            Agent::Claude,
            "x",
            Scope {
                kind: ScopeKind::User,
                path: None,
            },
            "f",
            &v,
        )
    }

    #[test]
    fn serialized_server_contains_no_raw_values() {
        let s = parse(
            json!({"command":"node","args":["s.js","--api-key","K123","extra-secret-word"],
            "env":{"GITHUB_TOKEN":"ghp_abcdefghijklmnopqrstuvwxyz0123456789"},
            "headers":{"Authorization":"Bearer abc"},"url":"https://u:p@h.example.com/a?token=zzz#f"}),
        );
        let out = serde_json::to_string(&s).unwrap();
        for leak in ["ghp_", "K123", "extra-secret-word", "Bearer", "zzz", "u:p"] {
            assert!(!out.contains(leak), "{leak} in {out}");
        }
        assert_eq!(s.env_keys, vec!["GITHUB_TOKEN"]);
        assert_eq!(s.header_keys, vec!["Authorization"]);
        assert_eq!(
            s.raw.args.len(),
            4,
            "raw data kept internally for comparison"
        );
    }

    #[test]
    fn malformed_shapes_are_reported() {
        assert!(servers_in(&json!({"mcpServers":"nope"})).is_err());
        assert!(!def_issues(&json!({"command":"x","args":"not-a-list"})).is_empty());
        assert!(!def_issues(&json!({"args":[]})).is_empty());
        assert!(def_issues(&json!({"command":"x","args":["a"]})).is_empty());
    }
}
