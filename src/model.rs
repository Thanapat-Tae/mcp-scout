//! Internal data model.
//!
//! Nothing here is serialized as-is except closed vocabularies (enums). Raw configuration
//! values (names, commands, arguments, URLs, paths, key names) live in [`Server`] and are
//! used only for in-memory resolution, comparison and matching. Everything that reaches
//! output is converted by `public.rs`.
//!
//! Finding text is a [`Msg`]: it can only be built from string literals and closed-vocabulary
//! arguments ([`SafeArg`]), so a configuration-derived string cannot be interpolated into a
//! message by construction.

use serde::Serialize;
use std::path::PathBuf;

#[derive(
    Serialize, schemars::JsonSchema, Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord,
)]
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

#[derive(Serialize, schemars::JsonSchema, Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum ScopeKind {
    Managed,
    Local,
    Project,
    User,
    Plugin,
}

/// Raw scope. `path` is the project directory (local/project) or plugin id (plugin). Internal.
#[derive(Clone, Debug)]
pub struct Scope {
    pub kind: ScopeKind,
    pub path: Option<String>,
}

#[derive(Serialize, schemars::JsonSchema, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Stdio,
    Http,
}

#[derive(Serialize, schemars::JsonSchema, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Active,
    Excluded,
    Unknown,
}

/// A definition's place in the resolved configuration for the scanned directory.
#[derive(Serialize, schemars::JsonSchema, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// The single authoritative definition of this name for the scanned directory.
    Effective,
    /// Applies here but is overridden by a higher-precedence definition of the same name.
    Shadowed,
    /// Belongs to another project; inventory only.
    Inapplicable,
}

/// Which configuration file a definition or source record came from (closed vocabulary).
#[derive(Serialize, schemars::JsonSchema, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "kebab-case")]
pub enum SourceKind {
    ClaudeState,
    ClaudeUserSettings,
    ClaudeProjectSettings,
    ClaudeLocalSettings,
    ClaudeManagedSettings,
    ClaudeManagedMcp,
    ProjectMcpJson,
    InstalledPlugins,
    PluginMcpJson,
    PluginManifest,
    CodexUserConfig,
    CodexProjectConfig,
    Unspecified,
}

#[derive(Serialize, schemars::JsonSchema, Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum CredentialSite {
    Env,
    Header,
}

/// One configured MCP server definition. Internal only: never serialized.
#[derive(Clone, Debug)]
pub struct Server {
    pub agent: Agent,
    pub name: String,
    pub scope: Scope,
    pub source: SourceKind,
    pub transport: Transport,
    pub state: State,
    pub state_reason: Option<&'static str>,
    /// Whether the definition's scope applies to the scanned directory.
    pub applies_here: bool,
    /// Set by `agents::resolve`.
    pub role: Role,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub url: Option<String>,
    pub env_keys: Vec<String>,
    pub header_keys: Vec<String>,
    pub inline_credentials: Vec<CredentialSite>,
    /// Digest of env/header values, used only to say "values differ".
    pub secret_digest: u64,
    /// Install directory for plugin-provided servers (resolves `${..._PLUGIN_ROOT}`).
    pub plugin_root: Option<String>,
}

impl Server {
    pub fn is_effective(&self) -> bool {
        self.role == Role::Effective
    }
    /// Effective and loaded.
    pub fn is_live(&self) -> bool {
        self.is_effective() && self.state == State::Active
    }
}

#[derive(Serialize, schemars::JsonSchema, Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// Observed directly on disk or in a config file.
    Verified,
    /// Heuristic: likely a problem, not proven.
    Warning,
    /// Could not be determined passively.
    Unknown,
}

#[derive(Serialize, schemars::JsonSchema, Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Problem,
    Info,
}

mod sealed {
    pub trait Sealed {}
}

/// Values that may appear inside a message: numbers and fixed vocabulary. Sealed, so no
/// configuration-derived string can implement it.
pub trait SafeArg: sealed::Sealed {
    fn render(&self) -> String;
}

macro_rules! safe_num {
    ($($t:ty),*) => {$(
        impl sealed::Sealed for $t {}
        impl SafeArg for $t {
            fn render(&self) -> String { self.to_string() }
        }
    )*};
}
safe_num!(u8, u16, u32, u64, usize);

impl sealed::Sealed for f64 {}
impl SafeArg for f64 {
    fn render(&self) -> String {
        format!("{self:.0}")
    }
}
impl sealed::Sealed for &'static str {}
impl SafeArg for &'static str {
    fn render(&self) -> String {
        self.to_string()
    }
}
impl sealed::Sealed for Agent {}
impl SafeArg for Agent {
    fn render(&self) -> String {
        self.label().to_string()
    }
}

/// Message text built only from a literal template and [`SafeArg`]s.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Msg(String);

impl Msg {
    pub fn new(template: &'static str) -> Msg {
        Msg(template.to_string())
    }
    /// Replaces the next `{}` in the template.
    pub fn arg(mut self, a: impl SafeArg) -> Msg {
        if let Some(i) = self.0.find("{}") {
            self.0.replace_range(i..i + 2, &a.render());
        }
        self
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&'static str> for Msg {
    fn from(s: &'static str) -> Msg {
        Msg::new(s)
    }
}

impl schemars::JsonSchema for Msg {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Msg".into()
    }
    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        <String as schemars::JsonSchema>::json_schema(generator)
    }
}

impl Serialize for Msg {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

/// Internal finding. `server`/`related` hold raw names; `public.rs` maps them to labels.
#[derive(Clone, Debug)]
pub struct Finding {
    pub status: Status,
    pub severity: Severity,
    pub code: &'static str,
    pub agent: Option<Agent>,
    pub server: Option<String>,
    /// Another server the finding refers to (e.g. an alias in the other agent).
    pub related: Option<(Agent, String)>,
    pub message: Msg,
}

impl Finding {
    pub fn new(
        status: Status,
        severity: Severity,
        code: &'static str,
        message: impl Into<Msg>,
    ) -> Self {
        Finding {
            status,
            severity,
            code,
            agent: None,
            server: None,
            related: None,
            message: message.into(),
        }
    }
    pub fn problem(status: Status, code: &'static str, message: impl Into<Msg>) -> Self {
        Self::new(status, Severity::Problem, code, message)
    }
    pub fn info(status: Status, code: &'static str, message: impl Into<Msg>) -> Self {
        Self::new(status, Severity::Info, code, message)
    }
    pub fn for_server(mut self, s: &Server) -> Self {
        self.agent = Some(s.agent);
        self.server = Some(s.name.clone());
        self
    }
    pub fn for_name(mut self, agent: Agent, name: &str) -> Self {
        self.agent = Some(agent);
        self.server = Some(name.to_string());
        self
    }
    pub fn for_agent(mut self, a: Agent) -> Self {
        self.agent = Some(a);
        self
    }
}

/// Something left out of the effective configuration that is not a server definition.
#[derive(Clone, Debug)]
pub struct ExcludedItem {
    pub agent: Agent,
    /// Raw plugin id.
    pub item: String,
    pub reason: Msg,
}

#[derive(Clone, Debug)]
pub struct Source {
    pub kind: SourceKind,
    /// Raw location; internal only.
    pub path: PathBuf,
    pub found: bool,
}

/// Result of discovering one agent's configuration. `servers` is the full inventory; after
/// `agents::resolve` every entry has a [`Role`] and exactly one per name is effective.
#[derive(Debug)]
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
    pub fn effective(&self) -> impl Iterator<Item = &Server> {
        self.servers.iter().filter(|s| s.is_effective())
    }
}
