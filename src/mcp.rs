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
//!
//! Resource use is bounded at the transport boundary ([`Bounded`]), before the SDK spawns a
//! handler for a request:
//!
//! * an input line (one JSON-RPC message) is at most [`MAX_FRAME_BYTES`]; a longer one is
//!   dropped unparsed, without buffering it, and answered `Invalid request` when its id is
//!   recoverable;
//! * at most [`MAX_IN_FLIGHT`] requests are admitted at a time. A request holds its slot, and
//!   its id stays in use (a repeat is `Invalid request`), from the moment it is read until its
//!   response has been written to stdout in full, has failed to write, or, if the client
//!   cancelled it, has been discarded. Others get the fixed busy error at once;
//! * while that busy error cannot be written (stdout is not being read), no further input is
//!   read, so a client that stops reading meets backpressure instead of growing the queue;
//! * cancellation is handled at this boundary, not by the SDK, so that every response the
//!   SDK holds still counts against the limit. A cancelled request that is still waiting for
//!   the single diagnostic slot never starts. A diagnostic that has started runs to
//!   completion (the blocking work cannot be interrupted), keeping its slot until it ends;
//! * the cancellation cutoff is the start of the response's write. Responses are written one
//!   at a time, in order; a cancellation read before a response's turn to be written comes
//!   (including while it waits behind a blocked stdout) means it is discarded unwritten. Once
//!   its write has begun, the frame is written in full: a frame is never cut off part-way,
//!   and a later cancellation has no effect. A cancellation is acted on only once it is read,
//!   so not while input reading is paused for backpressure;
//! * a tool result, text and structured content together, is at most [`MAX_RESULT_BYTES`].
//!
//! Every JSON-RPC error that leaves the process, including the SDK's own, carries a fixed
//! text chosen by its code. Nothing else accompanies it except what the protocol requires:
//! the request id (for correlation) and, for an unsupported protocol version (2026-07-28),
//! the data its schema requires: `supported`, the server's own versions, and `requested`, the
//! version string the caller sent. That one caller-supplied value is returned only in that
//! field, is bounded by the frame limit, and carries nothing local.

use crate::checks::Env;
use crate::model::Agent;
use crate::paths::Context;
use crate::public::{NoMatch, PublicResources, Selector};
use crate::report::{self, Diagnosis, Report};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ClientJsonRpcMessage,
    ClientNotification, ContentBlock, CustomRequest, CustomResult, ErrorCode, ErrorData,
    GetExtensions, Implementation, InitializeResult, JsonObject, JsonRpcMessage, ListToolsResult,
    PaginatedRequestParams, RequestId, ServerCapabilities, ServerJsonRpcMessage, Tool,
    ToolAnnotations,
};
use rmcp::service::RequestContext;
use rmcp::transport::Transport;
use rmcp::transport::async_rw::AsyncRwTransport;
use rmcp::{RoleServer, ServerHandler, ServiceExt};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;

/// Arguments above this size (serialized) are refused before they are inspected.
const MAX_ARGUMENT_BYTES: usize = 1024;
/// A complete tool result above this size (serialized) is replaced by a fixed error.
const MAX_RESULT_BYTES: usize = 1024 * 1024;
/// The longest input line (one JSON-RPC message), including its newline.
const MAX_FRAME_BYTES: usize = 64 * 1024;
/// Requests admitted and not yet fully answered.
const MAX_IN_FLIGHT: usize = 8;
/// The JSON-RPC error a request gets when `MAX_IN_FLIGHT` requests are already admitted. An
/// application-defined code: MCP 2026-07-28 asks for new codes outside the JSON-RPC reserved
/// range (-32768 to -32000), whose -32000 to -32019 part new implementations should not use.
const BUSY_CODE: i32 = -31000;
const BUSY_TEXT: &str = "server busy; retry later";
const TOOL_NOT_FOUND: &str = "tool not found";
/// The requests this server answers; a malformed one is Invalid params, not unknown.
const SERVED_METHODS: [&str; 4] = ["initialize", "ping", "tools/list", "tools/call"];

const INSTRUCTIONS: &str = "Passive, read-only diagnostics for the MCP servers configured in \
Claude Code and OpenAI Codex on this machine. Call `scan` first: it lists servers as opaque ids \
(`server-N`). Pass one of those ids to `diagnose`. Ids are valid only for the current \
configuration and may change when the configuration changes, so call `scan` again if \
`diagnose` reports an unknown id. `resources` lists running MCP server processes.";

/// The only failures a tool call can report. Each is one fixed text, sent as a text-only
/// tool error: no structured content, which would have to match the tool's output schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fail {
    InvalidArguments,
    UnknownServer,
    ProcessTableUnavailable,
    ReportTooLarge,
    Internal,
}

impl Fail {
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

/// The result as sent: the report as structured content and, for clients that read only
/// text, the same JSON as one text block. The limit applies to the whole serialized result.
fn success(v: Value) -> Result<CallToolResult, Fail> {
    let text = serde_json::to_string(&v).map_err(|_| Fail::Internal)?;
    if text.len() > MAX_RESULT_BYTES {
        return Err(Fail::ReportTooLarge);
    }
    let mut r = CallToolResult::success(vec![ContentBlock::text(text)]);
    r.structured_content = Some(v);
    match serde_json::to_vec(&r) {
        Ok(b) if b.len() <= MAX_RESULT_BYTES => Ok(r),
        Ok(_) => Err(Fail::ReportTooLarge),
        Err(_) => Err(Fail::Internal),
    }
}

fn failure(f: Fail) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(f.text())])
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
    /// Diagnostics actually started (tests observe that cancelled ones never start).
    #[cfg(test)]
    started: Arc<std::sync::atomic::AtomicUsize>,
}

impl Scout {
    pub fn new(ctx: Context, env: Env) -> Self {
        Scout {
            ctx: Arc::new(ctx),
            env: Arc::new(env),
            tools: Arc::new(tools()),
            gate: Arc::new(tokio::sync::Mutex::new(())),
            #[cfg(test)]
            started: Arc::default(),
        }
    }

    /// Validates and runs one tool call. Every failure is one of the fixed [`Fail`]s.
    async fn run(
        &self,
        op: Op,
        args: Option<&JsonObject>,
        context: &RequestContext<RoleServer>,
    ) -> CallToolResult {
        let result = async {
            let id = validate(op, args)?;
            // One diagnostic at a time. A request cancelled while it waits never starts
            // (whatever a cancelled request returns is discarded, see `Bounded`).
            let cancel = context
                .extensions
                .get::<Cancel>()
                .map(|c| c.0.clone())
                .unwrap_or_default();
            let _one_at_a_time = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(Fail::Internal),
                _ = context.ct.cancelled() => return Err(Fail::Internal),
                g = self.gate.lock() => g,
            };
            if cancel.is_cancelled() || context.ct.is_cancelled() {
                return Err(Fail::Internal);
            }
            #[cfg(test)]
            self.started
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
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
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let Some(op) = Op::from_name(&request.name) else {
            return Err(ErrorData::invalid_params(TOOL_NOT_FOUND, None));
        };
        Ok(self
            .run(op, request.arguments.as_ref(), &context)
            .await
            .into())
    }

    /// Requests the SDK could not type: unknown methods, and served methods whose
    /// parameters do not parse (JSON-RPC Invalid params). Both get a fixed text.
    async fn on_custom_request(
        &self,
        request: CustomRequest,
        _context: RequestContext<RoleServer>,
    ) -> Result<CustomResult, ErrorData> {
        Err(if SERVED_METHODS.contains(&request.method.as_str()) {
            ErrorData::invalid_params("invalid params", None)
        } else {
            ErrorData::new(ErrorCode::METHOD_NOT_FOUND, "method not found", None)
        })
    }
}

/// Replaces an outgoing error's text by the fixed text for its code and drops its data: SDK
/// errors may interpolate request content (a requested version, a field list). The one
/// exception is the data the 2026-07-28 schema requires of an unsupported-version error,
/// `{supported, requested}`: the server's own versions and the version string the caller sent
/// (needed to negotiate), and nothing else.
fn fix_error(e: &mut ErrorData) {
    let message = match e.code.0 {
        -32700 => "Parse error",
        -32600 => "Invalid request",
        -32601 => "method not found",
        -32602 if e.message == TOOL_NOT_FOUND => TOOL_NOT_FOUND,
        -32602 => "invalid params",
        -32603 => "internal error",
        -32022 => "Unsupported protocol version",
        BUSY_CODE => BUSY_TEXT,
        _ => "server error",
    };
    let data = match e.code {
        ErrorCode::UNSUPPORTED_PROTOCOL_VERSION => e
            .data
            .as_ref()
            .map(|d| json!({ "supported": d["supported"], "requested": d["requested"] })),
        _ => None,
    };
    e.message = message.into();
    e.data = data;
}

type Refusal<E> = Pin<Box<dyn Future<Output = Result<(), E>> + Send>>;

/// Carried in an admitted request's extensions; cancelled when the client cancels it.
#[derive(Clone)]
struct Cancel(CancellationToken);

/// A request admitted and not yet answered: its slot, and its cancellation.
struct Admitted {
    _slot: OwnedSemaphorePermit,
    cancel: CancellationToken,
}

/// The transport boundary: admission, cancellation, backpressure and error texts (see the
/// module docs). Wraps the SDK's own stdio transport, which frames, parses and writes the
/// messages.
struct Bounded<T: Transport<RoleServer>> {
    inner: T,
    slots: Arc<Semaphore>,
    /// Each admitted request whose response has not yet been written in full or discarded.
    /// The SDK hands every response of an admitted request to [`Bounded::send`], as it never
    /// sees the client's cancellations (they are handled here). An entry, and with it the
    /// request's id and slot, is released only once that response's write has finished
    /// (successfully or not) or the response has been discarded.
    admitted: Arc<Mutex<HashMap<RequestId, Admitted>>>,
    /// The responses' turn to be written: one at a time, in order. Taking the turn is the
    /// cancellation cutoff (see [`Bounded::send`]).
    turn: Arc<tokio::sync::Mutex<()>>,
    /// A refusal still being written. No input is read until it is out.
    refusal: Option<Refusal<T::Error>>,
}

impl<T: Transport<RoleServer>> Bounded<T> {
    fn new(inner: T) -> Self {
        Bounded {
            inner,
            slots: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
            admitted: Arc::default(),
            turn: Arc::default(),
            refusal: None,
        }
    }

    /// The cancellation of an admitted request whose response is still pending.
    fn cancel_of(&self, id: &RequestId) -> Option<CancellationToken> {
        let admitted = self.admitted.lock().unwrap();
        admitted.get(id).map(|a| a.cancel.clone())
    }

    /// Admits a request, or returns the error it is refused with.
    fn admit(&mut self, msg: &mut ClientJsonRpcMessage) -> Option<(RequestId, ErrorData)> {
        let JsonRpcMessage::Request(r) = msg else {
            return None;
        };
        // A repeated id would let two requests share one slot and one cancellation. An id
        // stays in use until its response has been written or discarded.
        let mut admitted = self.admitted.lock().unwrap();
        if admitted.contains_key(&r.id) {
            return Some((
                r.id.clone(),
                ErrorData::invalid_request("Invalid request", None),
            ));
        }
        match self.slots.clone().try_acquire_owned() {
            Ok(slot) => {
                let cancel = CancellationToken::new();
                r.request.extensions_mut().insert(Cancel(cancel.clone()));
                admitted.insert(
                    r.id.clone(),
                    Admitted {
                        _slot: slot,
                        cancel,
                    },
                );
                None
            }
            Err(_) => Some((
                r.id.clone(),
                ErrorData::new(ErrorCode(BUSY_CODE), BUSY_TEXT, None),
            )),
        }
    }
}

impl<T: Transport<RoleServer>> Transport<RoleServer> for Bounded<T> {
    type Error = T::Error;

    fn send(
        &mut self,
        mut item: ServerJsonRpcMessage,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        if let JsonRpcMessage::Error(e) = &mut item {
            fix_error(&mut e.error);
        }
        let id = match &item {
            JsonRpcMessage::Response(r) => Some(&r.id),
            JsonRpcMessage::Error(e) => e.id.as_ref(),
            _ => None,
        };
        // The response of an admitted request, with that request's cancellation.
        let pending = id.and_then(|id| Some((id.clone(), self.cancel_of(id)?)));
        let (admitted, turn) = (self.admitted.clone(), self.turn.clone());
        // Nothing is written until this is polled (the SDK's writer takes its lock first).
        let write = self.inner.send(item);
        async move {
            let Some((id, cancel)) = pending else {
                return write.await;
            };
            let written = {
                let _turn = turn.lock().await;
                // The cancellation cutoff. A request cancelled before its response's turn
                // comes is never answered: the frame is dropped unwritten. From here on the
                // frame is written in full; it is never abandoned part-way.
                if cancel.is_cancelled() {
                    Ok(())
                } else {
                    write.await
                }
            };
            // Written, failed or discarded: the id and the slot are free again.
            admitted.lock().unwrap().remove(&id);
            written
        }
    }

    async fn receive(&mut self) -> Option<ClientJsonRpcMessage> {
        loop {
            // Kept across cancelled calls: the service loop polls `receive` in a `select!`.
            if let Some(refusal) = self.refusal.as_mut() {
                let written = refusal.await;
                self.refusal = None;
                written.ok()?;
            }
            let mut msg = self.inner.receive().await?;
            if let Some((id, error)) = self.admit(&mut msg) {
                let write = self.inner.send(JsonRpcMessage::error(error, Some(id)));
                self.refusal = Some(Box::pin(write));
                continue;
            }
            if let JsonRpcMessage::Notification(n) = &msg
                && let ClientNotification::CancelledNotification(c) = &n.notification
                && let Some(cancel) = c
                    .params
                    .request_id
                    .as_ref()
                    .and_then(|id| self.cancel_of(id))
            {
                // Not passed on: the SDK would discard the response itself, out of sight of
                // the slot accounting. The response is discarded in `send` instead, if its
                // write has not yet begun.
                cancel.cancel();
                continue;
            }
            return Some(msg);
        }
    }

    async fn close(&mut self) -> Result<(), Self::Error> {
        self.inner.close().await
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
    let outcome = rt.block_on(serve_io(
        Scout::new(ctx, env),
        tokio::io::stdin(),
        tokio::io::stdout(),
    ));
    // A pending stdin read cannot be cancelled; do not wait for it.
    rt.shutdown_timeout(Duration::from_millis(100));
    outcome
}

/// Serves MCP over a byte-stream pair until the peer closes its input.
async fn serve_io<R, W>(scout: Scout, read: R, write: W) -> Result<(), &'static str>
where
    R: tokio::io::AsyncRead + Send + Unpin + 'static,
    W: tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let framed = AsyncRwTransport::new_server(read, write).with_max_line_length(MAX_FRAME_BYTES);
    let running = scout
        .serve(Bounded::new(framed))
        .await
        .map_err(|_| SERVE_ERROR)?;
    running.waiting().await.map(|_| ()).map_err(|_| SERVE_ERROR)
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
        assert_eq!(r.structured_content, None);
        let mut v = serde_json::to_value(&r).unwrap();
        // `resultType` exists only in 2026-07-28 and is dropped for older peers.
        v.as_object_mut().unwrap().remove("resultType");
        assert_eq!(
            v,
            json!({"content":[{"type":"text","text":Fail::InvalidArguments.text()}],"isError":true})
        );
    }

    #[test]
    fn the_result_limit_counts_text_and_structured_content_together() {
        // A value whose JSON is just under the limit alone, so the whole result (it appears
        // twice, once escaped) is far over it.
        let half = json!({"pad": "x".repeat(MAX_RESULT_BYTES - 64)});
        assert_eq!(success(half).err(), Some(Fail::ReportTooLarge));
        let fits = json!({"pad": "x".repeat(MAX_RESULT_BYTES / 2 - 200)});
        let r = success(fits).unwrap();
        assert!(serde_json::to_vec(&r).unwrap().len() <= MAX_RESULT_BYTES);
    }

    #[test]
    fn outgoing_errors_carry_fixed_texts_and_no_caller_data() {
        let mut e = ErrorData::invalid_params(
            "request _meta is missing or has malformed required fields: CANARY",
            Some(json!({"echo": "CANARY"})),
        );
        fix_error(&mut e);
        assert_eq!((e.message.as_ref(), &e.data), ("invalid params", &None));
        let mut e = ErrorData::invalid_params(TOOL_NOT_FOUND, None);
        fix_error(&mut e);
        assert_eq!(e.message, TOOL_NOT_FOUND);
        // The schema-required data of an unsupported version, and nothing more: the caller's
        // version string is returned in `requested` only.
        let mut e = ErrorData::new(
            ErrorCode::UNSUPPORTED_PROTOCOL_VERSION,
            "CANARY",
            Some(json!({"requested": "CANARY", "supported": ["2025-11-25"], "extra": "CANARY"})),
        );
        fix_error(&mut e);
        assert_eq!(e.message, "Unsupported protocol version");
        assert_eq!(
            e.data,
            Some(json!({"requested": "CANARY", "supported": ["2025-11-25"]}))
        );
        // The busy code is application-defined: outside the JSON-RPC reserved range.
        assert!(!(-32768..=-32000).contains(&BUSY_CODE));
        let mut e = ErrorData::new(ErrorCode(BUSY_CODE), "CANARY", Some(json!("CANARY")));
        fix_error(&mut e);
        assert_eq!((e.message.as_ref(), &e.data), (BUSY_TEXT, &None));
        let mut e = ErrorData::new(ErrorCode(-32099), "CANARY", Some(json!("CANARY")));
        fix_error(&mut e);
        assert_eq!((e.message.as_ref(), &e.data), ("server error", &None));
    }

    // ---------- the transport boundary, driven in-process over an in-memory pipe ----------

    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf};

    struct Client {
        write: WriteHalf<DuplexStream>,
        lines: Lines,
        scout: Scout,
        _dir: tempfile::TempDir,
    }

    /// A server on an in-memory pipe whose buffers hold `buffer` bytes in each direction.
    fn start(buffer: usize) -> Client {
        let dir = tempfile::TempDir::new().unwrap();
        let (home, proj) = (dir.path().join("home"), dir.path().join("proj"));
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&proj).unwrap();
        let mut ctx = Context::detect(Some(home), Some(proj)).unwrap();
        ctx.program_data = None;
        ctx.program_files = None;
        let scout = Scout::new(ctx, Env::default());
        let (client, server) = tokio::io::duplex(buffer);
        let (sr, sw) = tokio::io::split(server);
        tokio::spawn(serve_io(scout.clone(), sr, sw));
        let (cr, cw) = tokio::io::split(client);
        Client {
            write: cw,
            lines: BufReader::new(cr).lines(),
            scout,
            _dir: dir,
        }
    }

    fn tool_call(id: u64, name: &str) -> Value {
        json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":{}}})
    }

    type Lines = tokio::io::Lines<BufReader<ReadHalf<DuplexStream>>>;

    async fn read(lines: &mut Lines) -> Value {
        let line = tokio::time::timeout(Duration::from_secs(60), lines.next_line())
            .await
            .expect("a reply in time")
            .unwrap()
            .expect("an open stream");
        serde_json::from_str(&line).unwrap()
    }

    impl Client {
        async fn send(&mut self, v: Value) {
            self.write
                .write_all(format!("{v}\n").as_bytes())
                .await
                .unwrap();
        }
        async fn next(&mut self) -> Value {
            read(&mut self.lines).await
        }
        async fn handshake(&mut self) {
            self.send(
                json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{
                "protocolVersion":"2025-11-25","capabilities":{},
                "clientInfo":{"name":"t","version":"1"}}}),
            )
            .await;
            assert_eq!(self.next().await["id"], 0);
            self.send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
                .await;
        }
        /// The replies to `n` requests, keyed by id.
        async fn replies(&mut self, n: usize) -> std::collections::BTreeMap<u64, Value> {
            let mut m = std::collections::BTreeMap::new();
            while m.len() < n {
                let v = self.next().await;
                m.insert(v["id"].as_u64().unwrap(), v);
            }
            m
        }
        fn started(&self) -> usize {
            self.scout.started.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    fn is_busy(v: &Value) -> bool {
        v["error"] == json!({"code": BUSY_CODE, "message": BUSY_TEXT})
    }

    #[tokio::test]
    async fn a_cancelled_queued_diagnostic_never_starts() {
        let mut c = start(1 << 20);
        c.handshake().await;
        // `resources` samples CPU for a fixed interval, so 2 and 3 queue behind 1.
        for id in 1..=3 {
            c.send(tool_call(id, "resources")).await;
        }
        c.send(json!({"jsonrpc":"2.0","method":"notifications/cancelled",
            "params":{"requestId":3,"reason":"no longer needed"}}))
            .await;
        let r = c.replies(2).await;
        assert_eq!(r.keys().copied().collect::<Vec<_>>(), [1, 2]);
        // The cancelled request is never answered, and the next reply is to a new request.
        c.send(json!({"jsonrpc":"2.0","id":4,"method":"ping"}))
            .await;
        assert_eq!(c.next().await["id"], 4);
        assert_eq!(c.started(), 2, "the cancelled diagnostic must not run");
    }

    #[tokio::test]
    async fn requests_beyond_the_in_flight_limit_are_refused_and_capacity_returns() {
        let mut c = start(1 << 20);
        c.handshake().await;
        let burst = MAX_IN_FLIGHT as u64 + 4;
        for id in 1..=burst {
            c.send(tool_call(id, "resources")).await;
        }
        let r = c.replies(burst as usize).await;
        for (id, v) in &r {
            if *id <= MAX_IN_FLIGHT as u64 {
                assert!(v.get("result").is_some(), "{v}");
            } else {
                assert!(is_busy(v), "{v}");
                assert!(v["error"].get("data").is_none());
            }
        }
        assert_eq!(c.started(), MAX_IN_FLIGHT);
        // Cancelling a queued request releases its slot too.
        c.send(tool_call(100, "resources")).await;
        c.send(tool_call(101, "resources")).await;
        c.send(
            json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":101}}),
        )
        .await;
        assert_eq!(c.next().await["id"], 100);
        // Every slot is free again: a full batch is accepted.
        for id in 200..200 + MAX_IN_FLIGHT as u64 {
            c.send(tool_call(id, "scan")).await;
        }
        let r = c.replies(MAX_IN_FLIGHT).await;
        assert!(r.values().all(|v| v.get("result").is_some()), "{r:?}");
    }

    #[tokio::test]
    async fn a_reader_that_stops_reading_stops_the_server_reading() {
        // 8 KiB pipes: one `tools/list` reply (the output schemas) already fills one.
        let mut c = start(8 * 1024);
        c.handshake().await;
        let total = 400u64;
        let mut write = c.write;
        let writer = tokio::spawn(async move {
            for id in 1..=total {
                let line = json!({"jsonrpc":"2.0","id":id,"method":"tools/list"});
                write
                    .write_all(format!("{line}\n").as_bytes())
                    .await
                    .unwrap();
            }
            write
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(
            !writer.is_finished(),
            "with nobody reading its output, the server must stop consuming input"
        );
        // Once the client reads again, everything completes: each request is answered once,
        // either with the tool list or with the fixed busy error.
        let mut seen = std::collections::BTreeSet::new();
        while seen.len() < total as usize {
            let line = tokio::time::timeout(Duration::from_secs(60), c.lines.next_line())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let v: Value = serde_json::from_str(&line).unwrap();
            assert!(v["result"]["tools"].is_array() || is_busy(&v), "{v}");
            assert!(
                seen.insert(v["id"].as_u64().unwrap()),
                "answered twice: {v}"
            );
        }
        c.write = writer.await.unwrap();
    }

    /// A scripted inner transport: input is queued by the test, and writes behave like the
    /// SDK's stdio writer (one at a time, under a lock, nothing written before the returned
    /// future is polled). A result frame, once its transmission has begun, waits for
    /// `stdout` permits (a blocked stdout); a frame with the id `"fail"` fails to write.
    struct Wire {
        input: std::sync::Mutex<std::collections::VecDeque<ClientJsonRpcMessage>>,
        begun: std::sync::Mutex<Vec<Value>>,
        written: std::sync::Mutex<Vec<Value>>,
        writer: tokio::sync::Mutex<()>,
        stdout: Semaphore,
    }

    impl Wire {
        fn new(stdout_permits: usize) -> Arc<Wire> {
            Arc::new(Wire {
                input: Default::default(),
                begun: Default::default(),
                written: Default::default(),
                writer: Default::default(),
                stdout: Semaphore::new(stdout_permits),
            })
        }
        fn push(&self, v: Value) {
            let m = serde_json::from_value::<ClientJsonRpcMessage>(v).unwrap();
            self.input.lock().unwrap().push_back(m);
        }
        fn written(&self) -> Vec<Value> {
            self.written.lock().unwrap().clone()
        }
        async fn until_begun(&self, n: usize) {
            for _ in 0..1000 {
                if self.begun.lock().unwrap().len() >= n {
                    return;
                }
                tokio::task::yield_now().await;
            }
            panic!("transmission did not begin");
        }
    }

    struct Scripted(Arc<Wire>);

    impl Transport<RoleServer> for Scripted {
        type Error = std::io::Error;
        fn send(
            &mut self,
            item: ServerJsonRpcMessage,
        ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
            let v = serde_json::to_value(&item).unwrap();
            let wire = self.0.clone();
            async move {
                let _writer = wire.writer.lock().await;
                if v.get("result").is_some() {
                    wire.begun.lock().unwrap().push(v.clone());
                    wire.stdout.acquire().await.unwrap().forget();
                }
                if v["id"] == "fail" {
                    return Err(std::io::Error::other("broken pipe"));
                }
                wire.written.lock().unwrap().push(v);
                Ok(())
            }
        }
        async fn receive(&mut self) -> Option<ClientJsonRpcMessage> {
            self.0.input.lock().unwrap().pop_front()
        }
        async fn close(&mut self) -> Result<(), Self::Error> {
            Ok(())
        }
    }

    fn ping(id: Value) -> Value {
        json!({"jsonrpc":"2.0","id":id,"method":"ping"})
    }
    fn cancel(id: Value) -> Value {
        json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":id}})
    }
    fn result(id: Value) -> ServerJsonRpcMessage {
        serde_json::from_value(json!({"jsonrpc":"2.0","id":id,"result":{}})).unwrap()
    }
    fn invalid_request(id: Value) -> Value {
        json!({"jsonrpc":"2.0","id":id,"error":{"code":-32600,"message":"Invalid request"}})
    }

    #[tokio::test]
    async fn a_cancelled_request_holds_its_slot_until_its_response_is_disposed() {
        let wire = Wire::new(Semaphore::MAX_PERMITS);
        let mut b = Bounded::new(Scripted(wire.clone()));
        wire.push(ping(json!(1)));
        wire.push(cancel(json!(1)));
        // The handler runs and returns: its response now exists, but is not yet disposed of.
        drop(b.receive().await.unwrap());
        while b.receive().await.is_some() {}
        assert_eq!(
            b.slots.available_permits(),
            MAX_IN_FLIGHT - 1,
            "the cancelled request's response still counts against the budget"
        );
        // The same id again, while that response is undisposed.
        wire.push(ping(json!(1)));
        while b.receive().await.is_some() {}
        assert_eq!(
            wire.written(),
            [invalid_request(json!(1))],
            "an id stays in use until its response is disposed of"
        );
        // The response arrives: it is discarded unwritten, and only then is the slot free.
        b.send(result(json!(1))).await.unwrap();
        assert_eq!(
            wire.written().len(),
            1,
            "a cancelled request is never answered"
        );
        assert_eq!(b.slots.available_permits(), MAX_IN_FLIGHT);
    }

    #[tokio::test]
    async fn an_id_stays_in_use_and_cancellable_until_its_response_is_transmitted() {
        // stdout is blocked: no result frame completes until permits are added.
        let wire = Wire::new(0);
        let mut b = Bounded::new(Scripted(wire.clone()));
        wire.push(ping(json!(1)));
        wire.push(ping(json!(2)));
        drop(b.receive().await.unwrap());
        drop(b.receive().await.unwrap());
        // Response 1 begins transmitting and blocks; response 2 waits behind it.
        let first = tokio::spawn(b.send(result(json!(1))));
        let second = tokio::spawn(b.send(result(json!(2))));
        wire.until_begun(1).await;
        // Read while 1 is still being written: a cancel of 2 (not yet transmitting) is
        // honoured; a cancel of 1 comes too late to stop a frame already begun; a request
        // reusing id 1 is refused, and that refusal itself waits for stdout.
        wire.push(cancel(json!(2)));
        wire.push(cancel(json!(1)));
        wire.push(ping(json!(1)));
        assert!(
            tokio::time::timeout(Duration::from_millis(200), b.receive())
                .await
                .is_err(),
            "a request reusing a pending id must not be admitted"
        );
        assert_eq!(b.slots.available_permits(), MAX_IN_FLIGHT - 2);
        wire.stdout.add_permits(Semaphore::MAX_PERMITS);
        assert!(b.receive().await.is_none());
        first.await.unwrap().unwrap();
        second.await.unwrap().unwrap();
        assert_eq!(
            wire.written(),
            [
                json!({"jsonrpc":"2.0","id":1,"result":{}}),
                invalid_request(json!(1))
            ],
            "1 is written in full; 2, cancelled before transmission began, never is"
        );
        assert_eq!(wire.begun.lock().unwrap().len(), 1);
        // Both responses are disposed of: their slots and ids are free for reuse.
        assert_eq!(b.slots.available_permits(), MAX_IN_FLIGHT);
        wire.push(ping(json!(1)));
        wire.push(ping(json!(2)));
        assert!(b.receive().await.is_some());
        assert!(b.receive().await.is_some());
        assert_eq!(b.slots.available_permits(), MAX_IN_FLIGHT - 2);
        assert_eq!(wire.written().len(), 2, "neither reuse is refused");
    }

    #[tokio::test]
    async fn a_failed_write_frees_the_slot_and_the_id() {
        let wire = Wire::new(Semaphore::MAX_PERMITS);
        let mut b = Bounded::new(Scripted(wire.clone()));
        wire.push(ping(json!("fail")));
        drop(b.receive().await.unwrap());
        assert!(b.send(result(json!("fail"))).await.is_err());
        assert_eq!(b.slots.available_permits(), MAX_IN_FLIGHT);
        wire.push(ping(json!("fail")));
        assert!(b.receive().await.is_some(), "the id is free again");
        assert!(wire.written().is_empty());
    }

    #[tokio::test]
    async fn repeated_cancellation_against_a_stalled_reader_leaks_no_slot() {
        // 8 KiB pipes: a few `tools/list` replies fill one.
        let mut c = start(8 * 1024);
        c.handshake().await;
        let total = 400u64;
        let mut write = c.write;
        let writer = tokio::spawn(async move {
            for id in 1..=total {
                let mut lines = json!({"jsonrpc":"2.0","id":id,"method":"tools/list"}).to_string();
                if id % 2 == 1 {
                    let cancel = json!({"jsonrpc":"2.0","method":"notifications/cancelled",
                        "params":{"requestId":id}});
                    lines = format!("{lines}\n{cancel}");
                }
                write
                    .write_all(format!("{lines}\n").as_bytes())
                    .await
                    .unwrap();
            }
            write
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(
            !writer.is_finished(),
            "with nobody reading its output, the server must stop consuming input"
        );
        // Reading again, every uncancelled request is answered exactly once and a cancelled
        // one at most once; nothing deadlocks.
        let mut seen = std::collections::BTreeSet::new();
        let uncancelled = (2..=total)
            .step_by(2)
            .collect::<std::collections::BTreeSet<_>>();
        while !uncancelled.is_subset(&seen) {
            let v = read(&mut c.lines).await;
            assert!(v["result"]["tools"].is_array() || is_busy(&v), "{v}");
            assert!(
                seen.insert(v["id"].as_u64().unwrap()),
                "answered twice: {v}"
            );
        }
        c.write = writer.await.unwrap();
        c.send(json!({"jsonrpc":"2.0","id":10_000,"method":"ping"}))
            .await;
        while c.next().await["id"] != 10_000 {}
        // Every slot is free again, and no more than that: exactly MAX_IN_FLIGHT of a burst
        // are admitted.
        let burst = MAX_IN_FLIGHT as u64 + 4;
        for id in 20_001..=20_000 + burst {
            c.send(tool_call(id, "resources")).await;
        }
        let r = c.replies(burst as usize).await;
        let admitted = r.values().filter(|v| v.get("result").is_some()).count();
        assert_eq!(admitted, MAX_IN_FLIGHT, "{r:?}");
        assert_eq!(r.values().filter(|v| is_busy(v)).count(), 4, "{r:?}");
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
