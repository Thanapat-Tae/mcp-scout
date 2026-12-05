//! MCP server over stdio: the three diagnostics as read-only tools.
//!
//! This is an output channel like the CLI's, so it carries only the public report types
//! (`public.rs`/`report.rs`): opaque ids, counts and closed vocabularies. The server is
//! hand-written (no tool macros, no typed parameter extraction) so that every text it sends
//! is a fixed string: nothing from a request, a configuration or the system is ever echoed.
//!
//! * The scope (`Context`, `Env`) is fixed at startup; no tool argument can change it.
//! * `diagnose` accepts only an opaque id (`server-N`), never a configured name.
//! * Ids are snapshot-relative: they are numbered per scan, so they can change when the
//!   configuration changes between a `scan` and a later `diagnose`.
//! * Nothing is written or logged; stdout belongs to the transport.

use crate::checks::Env;
use crate::model::Agent;
use crate::paths::Context;
use crate::public::{NoMatch, PublicResources, Selector};
use crate::report::{self, Diagnosis, Report};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, CustomRequest,
    CustomResult, ErrorCode, ErrorData, Implementation, InitializeResult, JsonObject,
    ListToolsResult, PaginatedRequestParams, ServerCapabilities, Tool, ToolAnnotations,
};
use rmcp::service::RequestContext;
use rmcp::{RoleServer, ServerHandler, ServiceExt};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

/// Arguments above this size (serialized) are refused before they are inspected.
const MAX_ARGUMENT_BYTES: usize = 1024;
/// Results above this size (serialized) are replaced by a fixed error.
const MAX_RESULT_BYTES: usize = 1024 * 1024;

const INSTRUCTIONS: &str = "Passive, read-only diagnostics for the MCP servers configured in \
Claude Code and OpenAI Codex on this machine. Call `scan` first: it lists servers as opaque ids \
(`server-N`). Pass one of those ids to `diagnose`. Ids are valid only for the current \
configuration and may change when the configuration changes, so call `scan` again if \
`diagnose` reports an unknown id. `resources` lists running MCP server processes.";

/// The only failures a tool call can report. Each has one fixed code and one fixed text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fail {
    InvalidArguments,
    UnknownServer,
    ProcessTableUnavailable,
    ReportTooLarge,
    Internal,
}

impl Fail {
    fn code(self) -> &'static str {
        match self {
            Fail::InvalidArguments => "invalid_arguments",
            Fail::UnknownServer => "unknown_server",
            Fail::ProcessTableUnavailable => "process_table_unavailable",
            Fail::ReportTooLarge => "report_too_large",
            Fail::Internal => "internal",
        }
    }
    fn text(self) -> &'static str {
        match self {
            Fail::InvalidArguments => "invalid arguments; see the tool's input schema",
            Fail::UnknownServer => "no server with that id; call scan to list ids",
            Fail::ProcessTableUnavailable => "the process table is unavailable",
            Fail::ReportTooLarge => "the report exceeds the response size limit",
            Fail::Internal => "the diagnostic could not be completed",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    Scan,
    Diagnose,
    Resources,
}

impl Op {
    fn from_name(n: &str) -> Option<Op> {
        match n {
            "scan" => Some(Op::Scan),
            "diagnose" => Some(Op::Diagnose),
            "resources" => Some(Op::Resources),
            _ => None,
        }
    }
}

/// `server-N` with N in 1..=99999 and no leading zero: the shape `Labels` produces.
fn is_server_id(s: &str) -> bool {
    let Some(n) = s.strip_prefix("server-") else {
        return false;
    };
    (1..=5).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()) && !n.starts_with('0')
}

/// Strict, closed-grammar validation. Returns the id for `diagnose`, nothing otherwise.
fn validate(op: Op, args: Option<&JsonObject>) -> Result<Option<String>, Fail> {
    if let Some(a) = args {
        match serde_json::to_vec(a) {
            Ok(b) if b.len() <= MAX_ARGUMENT_BYTES => {}
            _ => return Err(Fail::InvalidArguments),
        }
    }
    let empty = args.is_none_or(|a| a.is_empty());
    match op {
        Op::Scan | Op::Resources if empty => Ok(None),
        Op::Diagnose => {
            let a = args.ok_or(Fail::InvalidArguments)?;
            match (a.len(), a.get("id")) {
                (1, Some(Value::String(id))) if is_server_id(id) => Ok(Some(id.clone())),
                _ => Err(Fail::InvalidArguments),
            }
        }
        _ => Err(Fail::InvalidArguments),
    }
}

fn to_value(v: &impl serde::Serialize) -> Result<Value, Fail> {
    serde_json::to_value(v).map_err(|_| Fail::Internal)
}

/// Runs one tool against a fresh snapshot. Blocking: filesystem and process-table work.
fn execute(ctx: &Context, env: &Env, op: Op, id: Option<&str>) -> Result<Value, Fail> {
    let s = report::scan(ctx, env, &[Agent::Claude, Agent::Codex]);
    match op {
        Op::Scan => to_value(&s.report()),
        Op::Diagnose => {
            let id = id.ok_or(Fail::Internal)?;
            let res = report::resources(&s).map_err(|_| Fail::ProcessTableUnavailable)?;
            match report::diagnose(&s, Selector::Id(id), &res) {
                Ok(d) => to_value(&d),
                Err(NoMatch::Unknown) => Err(Fail::UnknownServer),
                Err(NoMatch::Ambiguous) => Err(Fail::Internal),
            }
        }
        Op::Resources => {
            let res = report::resources(&s).map_err(|_| Fail::ProcessTableUnavailable)?;
            to_value(&report::public_resources(&s, &res))
        }
    }
}

fn success(v: Value) -> Result<CallToolResult, Fail> {
    let text = serde_json::to_string(&v).map_err(|_| Fail::Internal)?;
    if text.len() > MAX_RESULT_BYTES {
        return Err(Fail::ReportTooLarge);
    }
    let mut r = CallToolResult::success(vec![ContentBlock::text(text)]);
    r.structured_content = Some(v);
    Ok(r)
}

fn failure(f: Fail) -> CallToolResult {
    let mut r = CallToolResult::error(vec![ContentBlock::text(f.text())]);
    r.structured_content = Some(json!({ "error": f.code() }));
    r
}

fn schema_of<T: schemars::JsonSchema>() -> Arc<JsonObject> {
    match serde_json::to_value(schemars::schema_for!(T)) {
        Ok(Value::Object(m)) => Arc::new(m),
        _ => Arc::new(JsonObject::new()),
    }
}

fn object(v: Value) -> Arc<JsonObject> {
    match v {
        Value::Object(m) => Arc::new(m),
        _ => Arc::new(JsonObject::new()),
    }
}

fn tool(
    name: &'static str,
    title: &str,
    description: &'static str,
    input: Value,
    output: Arc<JsonObject>,
) -> Tool {
    let mut t = Tool::new(name, description, object(input));
    t.title = Some(title.to_string());
    t.output_schema = Some(output);
    t.annotations = Some(
        ToolAnnotations::with_title(title)
            .read_only(true)
            .destructive(false)
            .idempotent(true)
            .open_world(false),
    );
    t
}

fn tools() -> Vec<Tool> {
    let none = json!({ "type": "object", "properties": {}, "additionalProperties": false });
    vec![
        tool(
            "scan",
            "Scan MCP configuration",
            "Discover the effective Claude Code and Codex MCP server configuration for this \
machine and report evidence-graded findings. Servers are named by opaque ids (server-N) that \
are valid for the current configuration and may change when it changes. Read-only; never \
starts an MCP server.",
            none.clone(),
            schema_of::<Report>(),
        ),
        tool(
            "diagnose",
            "Diagnose one MCP server",
            "Explain one server, selected by an id returned by scan: its definitions, findings \
and running processes. Ids are valid only for the current configuration; if the id is \
unknown, call scan again. Read-only.",
            json!({
                "type": "object",
                "properties": {
                    "id": {
                        "type": "string",
                        "pattern": "^server-[1-9][0-9]{0,4}$",
                        "maxLength": 12,
                        "description": "An id from scan, for example server-3"
                    }
                },
                "required": ["id"],
                "additionalProperties": false
            }),
            schema_of::<Diagnosis>(),
        ),
        tool(
            "resources",
            "Show MCP server processes",
            "Show running MCP server process trees and their memory, CPU and uptime. Read-only.",
            none,
            schema_of::<PublicResources>(),
        ),
    ]
}

/// The MCP service. Cloning shares the scope, the tool list and the single-flight gate.
#[derive(Clone)]
pub struct Scout {
    ctx: Arc<Context>,
    env: Arc<Env>,
    tools: Arc<Vec<Tool>>,
    /// One diagnostic at a time: bounds CPU and memory under request floods.
    gate: Arc<tokio::sync::Mutex<()>>,
}

impl Scout {
    pub fn new(ctx: Context, env: Env) -> Self {
        Scout {
            ctx: Arc::new(ctx),
            env: Arc::new(env),
            tools: Arc::new(tools()),
            gate: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    /// Validates and runs one tool call. Every failure is one of the fixed [`Fail`]s.
    async fn run(&self, op: Op, args: Option<&JsonObject>) -> CallToolResult {
        let result = async {
            let id = validate(op, args)?;
            let _one_at_a_time = self.gate.lock().await;
            let (ctx, env) = (self.ctx.clone(), self.env.clone());
            let value = tokio::task::spawn_blocking(move || execute(&ctx, &env, op, id.as_deref()))
                .await
                .map_err(|_| Fail::Internal)??;
            success(value)
        }
        .await;
        result.unwrap_or_else(failure)
    }
}

impl ServerHandler for Scout {
    fn get_info(&self) -> InitializeResult {
        InitializeResult::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("mcp-scout", env!("CARGO_PKG_VERSION")))
            .with_instructions(INSTRUCTIONS)
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(self.tools.as_ref().clone()))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let Some(op) = Op::from_name(&request.name) else {
            return Err(ErrorData::invalid_params("tool not found", None));
        };
        Ok(self.run(op, request.arguments.as_ref()).await.into())
    }

    /// Anything that is not a supported request (unknown methods, and requests whose
    /// parameters do not parse) is answered by a fixed text: the SDK's default echoes the
    /// method name it was sent.
    async fn on_custom_request(
        &self,
        _request: CustomRequest,
        _context: RequestContext<RoleServer>,
    ) -> Result<CustomResult, ErrorData> {
        Err(ErrorData::new(
            ErrorCode::METHOD_NOT_FOUND,
            "method not found",
            None,
        ))
    }
}

/// Fixed text for any failure to start or keep serving; nothing from the transport is shown.
pub const SERVE_ERROR: &str = "the MCP server could not run";

/// Serves MCP over stdin/stdout until the client closes the connection.
pub fn serve_stdio(ctx: Context, env: Env) -> Result<(), &'static str> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| SERVE_ERROR)?;
    let outcome = rt.block_on(async {
        let running = Scout::new(ctx, env)
            .serve((tokio::io::stdin(), tokio::io::stdout()))
            .await
            .map_err(|_| SERVE_ERROR)?;
        running.waiting().await.map(|_| ()).map_err(|_| SERVE_ERROR)
    });
    // A pending stdin read cannot be cancelled; do not wait for it.
    rt.shutdown_timeout(Duration::from_millis(100));
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: Value) -> JsonObject {
        match v {
            Value::Object(m) => m,
            _ => panic!("not an object"),
        }
    }

    #[test]
    fn server_ids_match_the_label_shape() {
        for ok in ["server-1", "server-12", "server-99999"] {
            assert!(is_server_id(ok), "{ok}");
        }
        for bad in [
            "server-0",
            "server-01",
            "server-",
            "server-100000",
            "Server-1",
            "server-1 ",
            "../x",
            r"\\h\s\x",
            "server--1",
            "server-+1",
            "",
        ] {
            assert!(!is_server_id(bad), "{bad}");
        }
    }

    #[test]
    fn parameterless_tools_accept_only_empty_arguments() {
        for op in [Op::Scan, Op::Resources] {
            assert_eq!(validate(op, None), Ok(None));
            assert_eq!(validate(op, Some(&args(json!({})))), Ok(None));
            for bad in [
                json!({"home": "x"}),
                json!({"agent": "claude"}),
                json!({"id": "server-1"}),
            ] {
                assert_eq!(validate(op, Some(&args(bad))), Err(Fail::InvalidArguments));
            }
        }
    }

    #[test]
    fn diagnose_requires_exactly_one_well_formed_id() {
        let ok = args(json!({"id": "server-3"}));
        assert_eq!(
            validate(Op::Diagnose, Some(&ok)),
            Ok(Some("server-3".into()))
        );
        for bad in [
            json!({}),
            json!({"id": 3}),
            json!({"id": null}),
            json!({"id": "server-0"}),
            json!({"id": "server-3", "name": "x"}),
            json!({"name": "github"}),
            json!({"id": "server-3", "cwd": "C:\\"}),
        ] {
            assert_eq!(
                validate(Op::Diagnose, Some(&args(bad))),
                Err(Fail::InvalidArguments)
            );
        }
        assert_eq!(validate(Op::Diagnose, None), Err(Fail::InvalidArguments));
    }

    #[test]
    fn oversized_arguments_are_refused() {
        let big = args(json!({"id": "server-1", "pad": "x".repeat(2000)}));
        assert_eq!(
            validate(Op::Diagnose, Some(&big)),
            Err(Fail::InvalidArguments)
        );
        let big = args(json!({"pad": "x".repeat(2000)}));
        assert_eq!(validate(Op::Scan, Some(&big)), Err(Fail::InvalidArguments));
    }

    #[test]
    fn oversized_results_become_the_fixed_error() {
        let big = json!({"pad": "x".repeat(MAX_RESULT_BYTES)});
        assert_eq!(success(big).err(), Some(Fail::ReportTooLarge));
        assert!(success(json!({"ok": true})).is_ok());
    }

    #[test]
    fn failures_carry_only_fixed_text() {
        let r = failure(Fail::InvalidArguments);
        assert_eq!(r.is_error, Some(true));
        assert_eq!(
            r.structured_content,
            Some(json!({"error": "invalid_arguments"}))
        );
    }

    #[test]
    fn the_tool_set_is_fixed_and_read_only() {
        let t = tools();
        let names: Vec<_> = t.iter().map(|t| t.name.to_string()).collect();
        assert_eq!(names, ["scan", "diagnose", "resources"]);
        for t in &t {
            let a = t.annotations.as_ref().expect("annotations");
            assert_eq!(a.read_only_hint, Some(true));
            assert_eq!(a.destructive_hint, Some(false));
            assert_eq!(a.idempotent_hint, Some(true));
            assert_eq!(a.open_world_hint, Some(false));
            assert_eq!(t.input_schema["additionalProperties"], json!(false));
            assert!(t.output_schema.is_some());
        }
    }
}
