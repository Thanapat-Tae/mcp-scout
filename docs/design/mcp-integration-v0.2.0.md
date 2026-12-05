# MCP Scout v0.2.0: MCP integration design

Status: proposal for review. Planning only; no application code, dependency or
configuration changes accompany this document.
Baseline: v0.1.0 (`f923541`). Research date: 2026-12-05.

## 1. Decisions at a glance

| Question | Decision |
|---|---|
| Server shape | One new subcommand, `mcp-scout mcp`, in the existing binary. One new module, `src/mcp.rs`. The diagnostic engine is called as is. |
| Transport | stdio only. MCP Scout opens no network socket in v0.2.0. |
| Claude Code, Codex | Launch `mcp-scout mcp` directly as a local stdio server. |
| ChatGPT | OpenAI Secure MCP Tunnel: `tunnel-client` launches the same stdio command. This is the pattern SkillBridge already uses. No inbound port, no cloud host. |
| SDK | `rmcp` 3.12.1, the official Rust SDK, with default features off and `server` + `transport-io` on. Tools are implemented by hand, without the `#[tool]` macros or `Parameters<T>` (see §4.3). |
| Tools | `scan {}`, `diagnose {id}`, `resources {}`. All read-only. No paths, home, cwd, agent filter or name selector over MCP. |
| Output | The existing public types (`Report`, `Diagnosis`, `PublicResources`) as `structuredContent`, plus the same JSON as text. No new fields. |
| Authentication | stdio: the OS process boundary. Tunnel: OpenAI tunnel authentication (restricted runtime key, workspace association). MCP Scout implements no auth because it exposes nothing remotely by itself. |

## 2. What v0.1.0 already provides (reused, not rebuilt)

| Need | Existing code |
|---|---|
| Discovery and checks | `report::scan(&Context, &Env, &[Agent]) -> Scan`, then `Scan::report() -> Report` |
| One server | `report::diagnose(&Scan, Selector, &ResourceReport) -> Result<Diagnosis, NoMatch>` |
| Processes | `report::resources(&Scan)`, then `report::public_resources(...) -> PublicResources` |
| Public-output boundary | `src/public.rs`: closed vocabularies, counts, opaque `server-N`/`plugin-N` labels, `Msg` templates |
| Filesystem scope | `paths::Context` (home, cwd, agent dirs, managed dirs) plus `safefs` (local volume only, no reparse points) |
| Fixed errors | `NoMatch::{Unknown, Ambiguous}`, `PROC_ERROR`, `USAGE_ERROR` in `main.rs` |
| Silence | The library never prints. Only `main.rs` writes to stdout/stderr, which keeps stdout free for JSON-RPC. |
| Self-exclusion | `procs::classify` ignores its own pid and any `mcp-scout` image |

The MCP layer is therefore an adapter: it parses MCP requests, calls the three functions above with a fixed `Context`, and serializes the public types it gets back. It does not see, and must not touch, `Server`, `Finding`, `Scan` internals or raw paths.

## 3. Recommended architecture

```text
Claude Code ──────────────── stdio ──┐
Codex ────────────────────── stdio ──┤
ChatGPT → OpenAI tunnel → tunnel-client ── stdio ──┤   (tunnel-client: outbound HTTPS only)
                                     ▼
            mcp-scout mcp  (one local process, no socket)
              rmcp stdio transport
              └─ ScoutServer  (src/mcp.rs, hand-written handler)
                   ├─ validate arguments → fixed errors
                   ├─ single-flight lock
                   └─ spawn_blocking: report::scan / diagnose / resources
                                      → public::* types only
              Context + Env fixed once at startup (--cwd / --home: operator only)
```

### 3.1 Components

1. **`mcp` subcommand** (`main.rs`, about 20 lines). It accepts the existing operator-only `--home` and `--cwd` flags and rejects `--json`. It builds `Context::detect(home, cwd)` and `Env::from_process()` once. If startup fails, it prints the existing fixed message to stderr and exits with code 1. Otherwise it starts a current-thread tokio runtime and serves `ScoutServer` on `rmcp::transport::stdio()`.
2. **`src/mcp.rs`** (estimated at 200–300 lines). This is a manual `rmcp::ServerHandler` with:
   - `get_info`: name `mcp-scout`, the crate version, capability `tools` only (no resources, prompts, logging, completion or `listChanged`), and a fixed instructions string.
   - `list_tools`: three static `Tool` definitions with input schemas, output schemas and annotations.
   - `call_tool`: matches the name, validates the arguments, takes the single-flight lock, runs the engine with `spawn_blocking`, then serializes the result.
3. **Schema derivation.** Add `#[derive(schemars::JsonSchema)]` next to `Serialize` on the public types and the enums they contain. `Msg` gets a hand-written `JsonSchema` impl as a string. `schemars` 1.x is already a transitive dependency through `rmcp/server`. Output schemas then come from the same types that produce the output, so they cannot drift.

### 3.2 Fixed scope

- The diagnostic scope is the `Context` built at startup: home, cwd and the agent directories derived from them. The engine's existing environment overrides also apply: `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `ProgramData` and `ProgramFiles`.
- No tool argument can change it. Remote callers have no `home`, `cwd`, `path` or `agent` parameter, and unknown argument keys are rejected.
- The project directory whose `.mcp.json` and project config are read comes from the process cwd, or from `--cwd` set by the operator in the client or tunnel configuration. For ChatGPT through the tunnel, the profile should pass `--cwd` explicitly. Otherwise the scope would be `tunnel-client`'s working directory.

### 3.3 Execution model

- The engine is synchronous: file reads, plus `procs::snapshot`, which sleeps for `sysinfo::MINIMUM_CPU_UPDATE_INTERVAL`. Each call runs it in `tokio::task::spawn_blocking`.
- A `tokio::sync::Mutex<()>` makes calls single-flight. Concurrent requests queue, so a client or a tunnel burst cannot start parallel process snapshots.
- No state is kept between calls. Each tool call performs a fresh scan, the same as each CLI invocation. Ids are therefore stable only while the configuration is unchanged (see T13).
- No `tracing` subscriber is installed, so rmcp's internal `tracing` events go nowhere. stderr stays silent after startup.

### 3.4 Not built in v0.2.0

- No Streamable HTTP or SSE server, no listener and no OAuth resource server.
- No MCP resources or prompts, no `listChanged`, no sampling or elicitation, and no write tools.
- No new diagnostics, findings or output fields.
- No name-based selection, agent filter, or path, home or cwd over MCP.
- No cloud hosting, public proxy or tunnel automation. The tunnel stays an operator step outside the repository, as in SkillBridge.

## 4. SDK selection

### 4.1 Candidates

| Option | Assessment |
|---|---|
| **`rmcp`** (modelcontextprotocol/rust-sdk) | **Selected.** It is the official SDK under the MCP organization, actively released (3.12.1 on 2026-12-02, roughly weekly since 3.1), and declares MSRV 1.88, below the project's 1.95. It covers protocol versions from 2024-11-05 through 2026-07-28 and keeps `initialize` for legacy peers. It has a first-class stdio server transport, and both `ServerHandler` and `Tool`/`CallToolResult` model types are public, so tools can be written without macros. |
| `rust-mcp-sdk` (community) | Not official. Picking it would buy nothing over rmcp and add governance risk. |
| Hand-rolled JSON-RPC over stdio | Smallest dependency set, but MCP Scout would own version negotiation for five protocol revisions, including the stateless 2026-07-28 revision. Rejected: rebuilding the protocol is the very risk the requirement asks to avoid. |

### 4.2 Dependency footprint (proposed)

```toml
rmcp     = { version = "=3.12.1", default-features = false, features = ["server", "transport-io"] }
tokio    = { version = "1", features = ["rt", "sync"] }
schemars = "1"
```

- `server` brings in `schemars`, `uuid`, `pastey` and the async read/write transport. `transport-io` brings in tokio's `io-std`.
- Default features (`chrono`, `base64`, `macros`) are off. The M0 spike confirms whether `base64` is needed to compile; rmcp's own minimal example enables it.
- Pinning the exact version (`=`) plus the committed `Cargo.lock` keeps the existing reproducible-release process intact. Upgrades become explicit, reviewed changes.
- Excluded on purpose: `transport-streamable-http-server*`, `auth*`, `reqwest*`, `client`, `transport-child-process`, `skills-fs`. Each would add network, crypto or filesystem code the design does not use.

### 4.3 Why the tool macros and `Parameters<T>` are avoided

At tag `rmcp-v3.12.1`, `handler/server/tool.rs` turns argument deserialization failures into `"failed to deserialize parameters: {e}"`. Serde messages quote input, for example in an unknown-variant error. That conflicts with the fixed-error rule. The hand-written `call_tool` receives the raw `arguments` map, validates it against a tiny closed grammar, and returns only the fixed texts in §5.5. Unknown tool names already get rmcp's fixed `"tool not found"`.

### 4.4 Protocol revision

MCP 2026-07-28 made the protocol stateless: no `initialize` handshake and no sessions. Clients still in the field negotiate 2025-06-18 or 2025-11-25. rmcp negotiates either way. The acceptance tests (§8) exercise both a legacy `initialize` flow and a 2026-07-28 request on stdio.

## 5. Tool contracts

### 5.1 Common rules

- `inputSchema`: `type: object` and `additionalProperties: false`. Schemas are hand-written constants, so they read exactly as specified here.
- Arguments: absent, `null` and `{}` are equivalent for parameterless tools. An arguments object larger than 1 KiB (re-serialized) is rejected before it is inspected. This check runs after the request has been parsed; what bounds parsing is the 64 KiB input-frame limit, applied while the line is read.
- Annotations on all three tools: `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`.
  - With these, Codex's `default_tools_approval_mode = "writes"` and ChatGPT's write-action confirmation do not prompt for these tools.
- Result:
  - `structuredContent` holds the public type, serialized by the same serde derive as `--json`.
  - `content` holds one text item with the same JSON, which the spec recommends for backward compatibility.
  - `outputSchema` is generated from that type by schemars.
- Size: a complete serialized tool result (text and structured content together) above 1 MiB is replaced by the fixed `report_too_large` error. The cap sits well under the tunnel's 10 MiB envelope and Codex's per-tool output budgets.
- Titles and descriptions are static strings compiled into the binary.

### 5.2 `scan`

Discovers the effective Claude Code and Codex MCP configuration for the fixed scope and reports findings. It always covers both agents: per-agent filtering would renumber the `server-N` ids (Labels are built over the scanned set), and `diagnose` needs one numbering.

```json
{ "type": "object", "properties": {}, "additionalProperties": false }
```

The output is `Report` (`schema_version: 2`), unchanged from `scan --json`:

```text
Report { schema_version: 2,
         agents:    [AgentInfo { agent: "claude"|"codex", present: bool, sources: [PublicSource { kind: SourceKind, found: bool }] }],
         servers:   [PublicServer],   // effective for the scope
         inventory: [PublicServer],   // every definition, with role
         excluded:  [PublicExcluded { agent, item: "plugin-N", reason: Msg }],
         findings:  [PublicFinding],
         summary:   Summary { servers_active, servers_excluded, servers_unknown, definitions, verified, warnings, unknown } }
PublicServer  { agent, name: "server-N", scope: managed|local|project|user|plugin, plugin?: "plugin-N",
                source: SourceKind, role: effective|shadowed|inapplicable, transport: stdio|http,
                state: active|excluded|unknown, state_reason?: <fixed text>,
                launch?: { program?: <known runtime>, program_kind: bare|absolute|relative|template|network, arguments: n },
                endpoint?: { scheme: http|https|other, loopback: bool },
                env_vars: n, headers: n, inline_credentials: [env|header] }
PublicFinding { status: verified|warning|unknown, severity: problem|info, code: <fixed>, agent?, server?: "server-N",
                related?: { agent, name: "server-N" }, message: Msg }
```

### 5.3 `diagnose`

Explains one server by the opaque id that `scan` returned.

```json
{
  "type": "object",
  "properties": {
    "id": { "type": "string", "pattern": "^server-[1-9][0-9]{0,4}$", "maxLength": 12,
            "description": "An id from scan, e.g. server-3" }
  },
  "required": ["id"],
  "additionalProperties": false
}
```

The handler calls `report::diagnose(&scan, Selector::Id(id), &resources)`. The output is `Diagnosis { name: "server-N", effective: [PublicServer], definitions: [PublicServer], findings: [PublicFinding], processes: [PublicTree] }`.

Configured names are not accepted. Over a remote channel a name selector would be an existence oracle: a caller could test whether a server called `acme-prod-db` is configured. A local human who knows a name can still use `mcp-scout diagnose --name`. With `Selector::Id` alone, `NoMatch::Ambiguous` cannot occur.

### 5.4 `resources`

Shows running MCP server process trees and their resource use.

```json
{ "type": "object", "properties": {}, "additionalProperties": false }
```

The output is `PublicResources { trees: [PublicTree], total_rss_mb, findings: [PublicFinding] }`, where `PublicTree { pid, program?, processes, rss_mb, cpu_percent, uptime_secs, confidence, servers: [{agent, name}], owner? }`.

### 5.5 Errors

Validation and engine failures are tool execution errors (`isError: true`), so the model can correct itself. Each is text-only: one fixed text and no `structuredContent`, since structured content would have to conform to the tool's output schema. The codes below name the cases; they are not sent. Nothing from arguments, configuration or the system is included.

*Revised after the review of `b068a01`:* error results were text-only from then on. Malformed `tools/call` parameters (for example `arguments` that is not an object) are JSON-RPC `-32602`, not `-32601`. Every outgoing JSON-RPC error, including the SDK's own, gets a fixed text by code, and only the request id travels back. The complete serialized result (text and structured content together) is what the 1 MiB limit measures. Transport limits (64 KiB input frames checked before parsing, 8 requests in flight with a fixed busy error, backpressure on a blocked stdout, cancellation of queued work) are documented in the README and in `src/mcp.rs`.

*Revised after the review of `cac3d8f`:* an unsupported-protocol-version error (`-32022`) carries the data the 2026-07-28 schema requires, `{supported, requested}`. `requested` is the version string the caller sent. It is the single, narrowly scoped exception to never reflecting caller input: it is required by the protocol, returned only in that field, bounded by the frame limit, and carries nothing local; the message stays fixed and any other data is dropped. The busy error is `-31000`, an application-defined code outside the JSON-RPC reserved range (MCP 2026-07-28: new implementations should not use `-32000` to `-32019`, and `-32020` to `-32099` belong to the specification). Cancellation is handled at the transport boundary rather than by the SDK, so a cancelled request keeps its in-flight slot until its response has been discarded unwritten.

*Revised after the review of `b80af9a`:* a request's id and slot are now held until its response has been written in full, has failed to write, or has been discarded, not merely until the response is handed to the writer, so a duplicate id is refused (`-32600`) while the response waits behind a blocked stdout. The cancellation cutoff is the start of the response's write: responses are written one at a time, and one whose request was cancelled before its turn comes is dropped unwritten; a frame whose write has begun is always completed.

| Code | Text | When |
|---|---|---|
| `invalid_arguments` | `invalid arguments; see the tool's input schema` | Wrong type, unknown key, oversize, or pattern mismatch |
| `unknown_server` | `no server with that id; call scan to list ids` | `NoMatch::Unknown` |
| `process_table_unavailable` | `the process table is unavailable` | `procs::snapshot` failed (same text as the CLI's `PROC_ERROR`) |
| `report_too_large` | `the report exceeds the response size limit` | Complete serialized result above 1 MiB |
| `internal` | `the diagnostic could not be completed` | Serialization failure, or a panic in the blocking task |

Protocol-level failures (malformed JSON-RPC, unknown method) are answered by rmcp, and their text is replaced at the transport boundary by a fixed text per code. Neither local data nor the caller's own values are reflected; §8 tests this boundary.

## 6. Transport compatibility analysis

### 6.1 Client matrix

| Client | What it supports (checked 2026-12-05) | Connection to MCP Scout | Authentication | Verdict |
|---|---|---|---|---|
| Claude Code | Local stdio servers; remote HTTP servers | `claude mcp add --transport stdio --scope user mcp-scout -- <path>\mcp-scout.exe mcp` | OS process boundary | **Primary** |
| OpenAI Codex (CLI, IDE, app) | stdio (`command`, `args`, `env`, `cwd`); Streamable HTTP with bearer or OAuth; `enabled_tools`; `default_tools_approval_mode` | `config.toml`: `[mcp_servers.mcp-scout] command = '<path>\mcp-scout.exe'`, `args = ["mcp"]`, `default_tools_approval_mode = "writes"`, `enabled_tools = ["scan","diagnose","resources"]` | OS process boundary | **Primary** |
| ChatGPT (web) | Custom MCP server over SSE or streaming HTTP by server URL, **or** Connection: **Tunnel**. Auth options are OAuth, none, or OAuth-or-none. Custom MCP is unavailable in the mobile apps and depends on workspace plan and admin permission. | Secure MCP Tunnel: `tunnel-client init --profile mcp-scout --tunnel-id tunnel_<id> --mcp-command "C:/<path>/mcp-scout.exe mcp --cwd C:/<project>"`, then `tunnel-client run`. Plugin: Connection Tunnel, authentication "No authentication". | Tunnel layer (§7, T6) | **Supported through the tunnel, same binary** |
| Responses API, or Codex through the tunnel | `tunnel_id` on the MCP tool | Same tunnel | Same | Possible; not a v0.2.0 goal |

### 6.2 How the SkillBridge architecture maps over

SkillBridge's chain is ChatGPT, then the OpenAI Secure MCP Tunnel, then `tunnel-client` on the user's PC, then a local MCP server over stdio, then authorized folders. MCP Scout slots into the same chain unchanged:

- `tunnel-client` opens only outbound HTTPS to `api.openai.com:443`. It long-polls for queued JSON-RPC and forwards each request to the stdio child, so MCP Scout needs no listener, TLS or auth code.
- Tunnel limits fit comfortably: 600 requests a minute, a 10 MiB envelope and a 120 s deadline. A scan takes well under a second, and the single-flight lock serializes bursts.
- Operators reuse SkillBridge's runbook: a restricted runtime key with Tunnels Read and Use, entered through a secure prompt and kept out of files and command lines. They also reuse its plugin registration and its rule to stop the client when not in use.
- A deliberate difference: SkillBridge authorizes folders with `SKILLBRIDGE_ROOTS`, while MCP Scout's scope is `Context`, set with `--cwd` and optionally `--home`. Neither is reachable from tool arguments.

### 6.3 Options rejected

| Option | Why not |
|---|---|
| Built-in Streamable HTTP server on loopback | Only ChatGPT would need it, and ChatGPT cannot reach loopback without a tunnel anyway. It would add a listener, Origin validation against DNS rebinding, session handling and an auth surface. |
| Public HTTPS endpoint or cloud relay | Puts local diagnostics on the public internet and needs a hosted OAuth authorization server. The requirements say to avoid this. |
| Third-party tunnels (ngrok, Cloudflare quick tunnels) | They expose an inbound public URL. MCP Scout would then need OAuth, and the URL is a guessable attack surface. |
| Separate `mcp-scout-mcp` binary or cargo feature | Two artifacts, two checksums and a feature matrix in CI, all to avoid about 1–2 MB of tokio and rmcp. One binary with one subcommand is simpler to release and verify. |

If a later version needs HTTP, it must bind to loopback only, validate `Origin`, require a bearer token taken from the environment, and implement the MCP authorization spec (OAuth 2.1 resource server with protected-resource metadata) for any non-loopback use. That is a separate design.

## 7. Security threat model

**Assets**
- Raw configuration: commands, arguments, env and header keys and values, URLs, paths, server and plugin names.
- Credentials.
- Process command lines.
- Usernames and home paths.
- Files outside the diagnostic scope.
- Host integrity (read-only), and availability.

**Actors**
- A1, the local MCP client (Claude Code or Codex). Same OS user, but driven by a model that can be prompt-injected.
- A2, a ChatGPT session through the tunnel. Remote; OpenAI processes and retains every output.
- A3, other members of a ChatGPT workspace associated with the tunnel.
- A4, an attacker who planted a hostile MCP config, plugin or process (names and arguments with injected text or canary secrets).
- A5, other local users and processes.

**Trust boundaries**
- B1: client and MCP Scout, over stdio.
- B2: OpenAI and `tunnel-client`.
- B3: engine and public types (the existing boundary).
- B4: `Context` and the filesystem (safefs).

| # | Threat (STRIDE) | Actor | Mitigation | Verified by |
|---|---|---|---|---|
| T1 | Information disclosure: secrets or raw config in tool output | A1–A4 | Output limited to `public::*` types: closed vocabularies, counts, opaque labels. The adapter cannot reach raw data. | A4 canary test |
| T2 | Information disclosure through errors (SDK messages echoing input or config) | A1, A2 | No `Parameters<T>`. Manual validation. Five fixed error texts. No tracing subscriber. | A5, A11 |
| T3 | Elevation: scope escape through arguments (home, cwd, path, `..`, UNC) | A1, A2 | No such parameters. `additionalProperties: false`. `Context` fixed at startup. safefs unchanged. | A5, A6 |
| T4 | Disclosure: probing whether a named server exists | A2, A3 | `diagnose` accepts ids only | A5 |
| T5 | Tampering with the model's reasoning: indirect prompt injection carried in config or process data | A4 → A1/A2 | No configured text reaches output; names become `server-N`. Static instructions and descriptions. | A10 |
| T6 | Spoofing or unauthorized remote access | A2, A3, internet | No listener. The tunnel is reachable only through OpenAI with tunnel association and Tunnels Use. The runtime key is restricted and held in the environment. Associate the tunnel only with the user's own workspace, and grant Use only to the operator. Run the tunnel only while in use. | M-C checklist; documented |
| T7 | Tampering: writes or side effects | All | Engine is passive (existing `scanning_never_modifies_config`). No write tools. `readOnlyHint`. No subprocess execution. | A7 |
| T8 | Denial of service: flooding, huge arguments, huge output | A1, A2 | 64 KiB input-frame cap (before parsing), 1 KiB argument cap, 8 requests in flight with backpressure, single-flight lock, 1 MiB result cap, tunnel rate limits. Engine cost is bounded by the config files and process count. | A9 |
| T9 | Protocol corruption: stray stdout bytes | — | Library never prints. stdout is owned by the transport. | A8 |
| T10 | Repudiation and logging leakage | — | MCP Scout writes no logs. tunnel-client raw HTTP logging is off by default. ChatGPT app logs contain only public output. | Documented |
| T11 | Tool poisoning or a "rug pull" | — | Static tool list compiled in. No `listChanged`. The tool set changes only with a new release. | A2 |
| T12 | Supply chain: dependency compromise | — | Exact `rmcp` pin and committed lockfile. Minimal features (no HTTP, auth or reqwest). Dependency diff reviewed in the PR. Existing reproducible, path-remapped release build. | Review + M-D |
| T13 | Stale ids: configuration changes between `scan` and `diagnose`, so the id resolves to a different server | A1, A2 | Accepted: output is still public-only. Documented in the tool description ("ids are valid for the current configuration"). | Documented |
| T14 | Disclosure of pids and resource figures to OpenAI | A2 | Accepted: already public in v0.1.0 and needed for the `resources` purpose | — |
| T15 | Network side effects: UNC or remote-volume paths in config | A4 | Unchanged: safefs opens through the local volume device and never contacts shares | Existing suite |

**Residual risks to document in the README:**
- Everything returned through ChatGPT is sent to and retained by OpenAI.
- Anyone with Tunnels Use on an associated workspace can attach the plugin.
- ChatGPT plugin "No authentication" relies on the tunnel association; it is not end-user identity.

## 8. Implementation plan

Each milestone ends with `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and the complete native Windows suite.

| Milestone | Work | Done when |
|---|---|---|
| M0 Spike (throwaway branch) | Minimal rmcp 3.12.1 stdio server with one tool; confirm the feature set (`base64`?) and Windows build at MSRV 1.95 | It builds, and the initialize, tools/list and tools/call round-trip works over pipes |
| M1 Schemas | `JsonSchema` derives on public types and enums, plus a manual impl for `Msg`; snapshot test of the generated output schemas | Schemas committed and reviewed; existing JSON output byte-identical |
| M2 Adapter | `src/mcp.rs`: `get_info`, `list_tools`, `call_tool`, validation, fixed errors, lock, `spawn_blocking`, size cap | Unit tests for the validator and error mapping |
| M3 Entry point | `mcp` subcommand in `main.rs` (rejects `--json`) and `pub mod mcp;` in `lib.rs` | `mcp-scout mcp --help` is static; startup failure gives a fixed message |
| M4 Integration tests | `tests/mcp.rs` (§9.1), driving the real binary over stdio with raw newline-delimited JSON-RPC. No client dependency, so the wire format itself is tested. | All of A1–A13 pass |
| M5 Docs | README "Use as an MCP server": Claude Code, Codex and ChatGPT tunnel snippets, scope and `--cwd`, security notes and residual risks | Reviewed |
| M6 Client acceptance | Manual runs §9.2 on real clients | Evidence recorded |

Files touched: `Cargo.toml`, `Cargo.lock`, `src/main.rs`, `src/lib.rs`, the new `src/mcp.rs`, derive lines in `src/public.rs` / `src/model.rs` / `src/report.rs`, the new `tests/mcp.rs`, and `README.md`. No engine logic changes.

## 9. Tests and acceptance criteria

### 9.1 Automated (`tests/mcp.rs`, synthetic fixtures only, no network)

| ID | Criterion |
|---|---|
| A1 | Handshake. Legacy `initialize` (2025-11-25) succeeds with `serverInfo.name == "mcp-scout"` and the crate version. Capabilities list `tools` only. A 2026-07-28 request without `initialize` also succeeds. |
| A2 | `tools/list` returns exactly `scan`, `diagnose` and `resources`, with the §5 input schemas (`additionalProperties: false`), output schemas and annotations (`readOnlyHint: true`, `destructiveHint: false`). |
| A3 | Parity. Each tool's `structuredContent` equals the CLI's `--json` output for the same fixture: `scan`; `diagnose --id`; `resources` with volatile numbers masked. This proves engine reuse. |
| A4 | No leaks. With `regression.rs`'s `LEAKS` fixture and env canaries, no MCP stdout or stderr byte contains a canary, the fixture home path, the fixture username or any configured name, across all tools and all error paths. |
| A5 | Validation. Each of these returns `invalid_arguments`, `isError: true` and the exact fixed text, and never echoes a canary placed in the arguments: unknown keys (`home`, `cwd`, `path`, `agent`, `name`); wrong types; `id` values such as `server-0`, `server-01`, `../x`, a UNC path, or 13 or more characters; arguments over 1 KiB. An unknown but well-formed id returns `unknown_server`. |
| A6 | Scope. With `--home` and `--cwd` pointed at a fixture, outputs match that fixture only. A sibling canary directory is never read. Arguments cannot change the result. |
| A7 | Read-only. Hashes and mtimes of every fixture file are unchanged after every tool, extending `scanning_never_modifies_config`. |
| A8 | Stdout purity. Every stdout line parses as a JSON-RPC message, and stderr is empty during normal operation. |
| A9 | Concurrency. Eight parallel `tools/call` requests all succeed with consistent results, and the process stays within the time budget. |
| A10 | Prompt injection. Server names and arguments such as `ignore previous instructions…` never appear in any output. |
| A11 | Protocol errors. Unknown tool, unknown method and malformed JSON contain no fixture path, name or canary. |
| A12 | Schema conformance. Every successful result validates against its declared `outputSchema` (dev-only validator). |
| A13 | Regression. The existing 145 tests, fmt and strict Clippy all pass unchanged. The CLI `--json` output is byte-identical to v0.1.0 for the fixtures. |

### 9.2 Manual client acceptance (M6)

| ID | Criterion |
|---|---|
| M-A | Claude Code: added through `claude mcp add`, `/mcp` shows it connected with three tools. `scan`, `diagnose` with a scanned id, and `resources` all succeed, and the scope matches the session's project. |
| M-B | Codex: `config.toml` as in §6.1 with `default_tools_approval_mode = "writes"` gives no approval prompt for the three tools. Each tool succeeds, and the scope is confirmed (set `cwd` if Codex's default differs). |
| M-C | ChatGPT through the tunnel: the profile uses `--mcp-command "…mcp-scout.exe mcp --cwd …"`. `doctor` passes, `/readyz` returns 200, and the plugin is created with Connection Tunnel. `@mcp-scout scan` succeeds. The tool-call JSON viewer shows only public fields. The tunnel is associated only with the operator's workspace, and the runtime key carries only Tunnels Read and Use. |
| M-D | Release: the existing reproducible, path-remapped release build plus the artifact scan for personal paths and credentials pass. SHA256SUMS are regenerated. |

### 9.3 Exit criteria for v0.2.0

- A1–A13 pass on native Windows in CI.
- M-A, M-B and M-C are recorded with evidence.
- An independent security review of `src/mcp.rs` and the dependency diff finds no open issue.
- The README documents scope, setup and residual risks.

## 10. Decisions requested before implementation

1. **Id-only `diagnose` over MCP.** Configured names remain CLI-only (T4). *Recommended.*
2. **No agent filter over MCP.** This keeps the `server-N` numbering single (§5.2). *Recommended.*
3. **Tunnel auth posture.** Accept "No authentication" on the ChatGPT plugin, relying on tunnel association and Tunnels Use, the same as SkillBridge. *Recommended for personal workspaces.* Team workspaces need a separate review.
4. **No HTTP transport in v0.2.0** (§6.3). *Recommended.*

## Sources (checked 2026-12-05)

- rmcp on crates.io: 3.12.1, MSRV 1.88, feature list. The source at tag `rmcp-v3.12.1` was used for `ProtocolVersion` and for the `tool.rs` argument-error text.
- MCP specification 2026-07-28: release post and changelog (stateless requests, no `initialize`).
- OpenAI, Secure MCP Tunnel guide: outbound-only, stdio `--mcp-command`, permissions, limits, OAuth notes.
- OpenAI, custom MCP server in ChatGPT: SSE and streaming HTTP or Tunnel; OAuth, none, or OAuth-or-none.
- OpenAI Codex MCP documentation: stdio and Streamable HTTP, `config.toml` keys, approval modes, `enabled_tools`.
- SkillBridge `README.md`, `docs/installation.md` and `docs/security.md`: the existing tunnel-plus-stdio architecture.
