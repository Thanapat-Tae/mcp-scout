//! Shared data model. Everything here is safe to serialize: secrets never enter these types.

use serde::Serialize;

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Agent {
    Claude,
    Codex,
}

impl Agent {
    pub fn label(self) -> &'static str {
        match self {
            Agent::Claude => "Claude Code",
            Agent::Codex => "OpenAI Codex",
        }
    }
}

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum ScopeKind {
    User,
    Local,
    Project,
    Plugin,
    Managed,
}

#[derive(Serialize, Clone, Debug)]
pub struct Scope {
    pub kind: ScopeKind,
    /// Project directory (local/project scopes) or plugin id (plugin scope).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Stdio,
    Http,
}

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Active,
    Excluded,
    Unknown,
}

/// Raw launch data. Internal only (never serialized, never printed): used for
/// comparison, path checks and process matching. Env/header values are not kept at all.
#[derive(Clone, Debug, Default)]
pub struct Raw {
    pub name: String,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub url: Option<String>,
    /// Unsanitised scope path (project directory); `scope.path` is the public rendering.
    pub scope_path: Option<String>,
}

/// One configured MCP server. Every serialized field is allowlist-rendered
/// (`public.rs`); raw values live in `raw`.
#[derive(Serialize, Clone, Debug)]
pub struct Server {
    pub agent: Agent,
    pub name: String,
    pub scope: Scope,
    pub source: String,
    pub transport: Transport,
    pub state: State,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_reason: Option<String>,
    /// Whether the scope applies to the working directory scanned from.
    pub applies_here: bool,
    /// Loaded for the scanned directory: active and in scope. Drift and summaries use this.
    pub effective: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    pub args: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    pub env_keys: Vec<String>,
    pub header_keys: Vec<String>,
    /// Where a credential is embedded inline (names only, e.g. `env:GITHUB_TOKEN`).
    pub inline_credentials: Vec<String>,
    /// In-memory digest of secret material, used only to detect that two configs
    /// carry different credentials. Never serialized.
    #[serde(skip)]
    pub secret_digest: u64,
    #[serde(skip)]
    pub raw: Raw,
    /// Install directory for plugin-provided servers (resolves `${..._PLUGIN_ROOT}`).
    #[serde(skip)]
    pub plugin_root: Option<String>,
}

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// Observed directly on disk or in a config file.
    Verified,
    /// Heuristic: likely a problem, not proven.
    Warning,
    /// Could not be determined passively.
    Unknown,
}

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Problem,
    Info,
}

#[derive(Serialize, Clone, Debug)]
pub struct Finding {
    pub status: Status,
    pub severity: Severity,
    pub code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<Agent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    pub message: String,
}

impl Finding {
    pub fn new(status: Status, severity: Severity, code: &str, message: impl Into<String>) -> Self {
        Finding {
            status,
            severity,
            code: code.to_string(),
            agent: None,
            server: None,
            message: message.into(),
        }
    }
    pub fn problem(status: Status, code: &str, message: impl Into<String>) -> Self {
        Self::new(status, Severity::Problem, code, message)
    }
    pub fn info(status: Status, code: &str, message: impl Into<String>) -> Self {
        Self::new(status, Severity::Info, code, message)
    }
    pub fn for_server(mut self, s: &Server) -> Self {
        self.agent = Some(s.agent);
        self.server = Some(s.name.clone());
        self
    }
    pub fn for_agent(mut self, a: Agent) -> Self {
        self.agent = Some(a);
        self
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct ExcludedItem {
    pub agent: Agent,
    pub item: String,
    pub reason: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct Source {
    pub path: String,
    pub found: bool,
}

/// Result of discovering one agent's effective configuration.
#[derive(Serialize, Debug)]
pub struct AgentScan {
    pub agent: Agent,
    pub present: bool,
    pub sources: Vec<Source>,
    pub servers: Vec<Server>,
    pub excluded: Vec<ExcludedItem>,
    pub findings: Vec<Finding>,
}

impl AgentScan {
    pub fn new(agent: Agent) -> Self {
        AgentScan {
            agent,
            present: false,
            sources: vec![],
            servers: vec![],
            excluded: vec![],
            findings: vec![],
        }
    }
}
