# mcp-scout

Passive, read-only diagnostics for the MCP servers configured in **Claude Code** and **OpenAI Codex** (Windows first).

`mcp-scout` reads agent configuration files and the OS process table. It **never starts an MCP server, never probes one over the network, and never writes to any agent configuration.** Output separates what it *verified* from what it only *suspects* or *cannot know*.

> Status: `0.2.0`, release candidate (not published). Adds a read-only MCP server interface (`mcp-scout mcp`, stdio only). 184 automated tests pass on native Windows in the release configuration (`cargo test --release --locked`), with `cargo fmt`, strict Clippy and `--locked` builds clean. Acceptance: a targeted source review of the request-lifecycle correction, an independent native stdio runtime check (62/62, both supported MCP protocol revisions), Claude Code and Codex compatibility, and ChatGPT through a Secure MCP Tunnel (conditional; see `Limitations`). A full independent security review of the MCP module and its dependencies is not yet done. Not published to crates.io (`publish = false`).

## Install

Windows x64 only.

**From the release archive** (`mcp-scout-v0.2.0-windows-x64.zip`): verify it against `SHA256SUMS.txt`, extract `mcp-scout.exe` to a directory on your `PATH`.

```powershell
(Get-FileHash .\mcp-scout-v0.2.0-windows-x64.zip -Algorithm SHA256).Hash   # compare with SHA256SUMS.txt
Expand-Archive .\mcp-scout-v0.2.0-windows-x64.zip -DestinationPath .
Copy-Item .\mcp-scout-v0.2.0-windows-x64\mcp-scout.exe "$env:USERPROFILE\.cargo\bin\"   # or any directory on PATH
mcp-scout --version
```

**From source** (Rust 1.95 or newer: the declared minimum is the highest `rust-version` in the locked Windows dependency graph, set by `sysinfo`; releases are built and tested with 1.100.1 only, so 1.95 itself is not verified):

```powershell
cargo install --path . --locked
```

The binary is not code-signed, so Windows SmartScreen may warn on first run of a downloaded copy.

## Commands

```text
mcp-scout scan [--agent claude|codex] [--json]   effective config + findings
mcp-scout diagnose <id|name> [--json]            one server: definitions, findings, processes
mcp-scout diagnose --id <ID> | --name <NAME>     the same, selecting by id or by configured name only
mcp-scout resources [--json]                     running MCP processes and resource use
```

Global options: `--json`, `--home <dir>` (read config from another home directory), `--cwd <dir>` (resolve project scopes as if run from there).
Servers are shown by opaque ids (`server-1`, `server-2`, ... numbered per scan in sorted name order, the same for every `--agent` filter), never by their configured names. `diagnose` accepts an id or the exact configured name (case-sensitive) and exits with code 2 if neither matches, or if the selector is one server's id and another server's configured name (a server may be configured as `server-1`); `--id` and `--name` select by one form only and are never ambiguous. Every error message is fixed text: invalid command lines, unknown servers and internal failures never echo input, configuration or system data.

Example (synthetic):

```text
Claude Code: 3 active, 0 excluded/unknown
   server-1               user               npx + 2 arg(s)
   server-2               user               node + 1 arg(s)
   server-3               user               npx + 2 arg(s)
...
Findings: 2 verified, 2 warnings, 0 unknown
  VERIFIED [Claude Code/server-1] credential stored inline in config (an environment value); value hidden. Prefer an environment-variable reference (inline-credential)
  VERIFIED [Claude Code/server-1] same server in both agents, but the arguments differ (values not shown) (arg-drift)
  WARNING  [Claude Code/server-2] argument #1 names a path that does not exist (path-missing)
  WARNING  [Claude Code/server-2] hashed npx cache directory; npm may delete or rotate it (ephemeral-npx-cache)
Notes
  VERIFIED identical in both agents (expected duplication): server-3
```

## Use as an MCP server

`mcp-scout mcp` serves the same three diagnostics as read-only MCP tools over **stdio** (no listener, no network). It is the CLI's output boundary on another channel: only opaque ids, counts and fixed vocabulary leave the process; no names, paths, arguments, URLs or environment or header values. It has no `--json` mode and writes nothing but protocol messages to stdout.

| Tool | Arguments | Returns |
|---|---|---|
| `scan` | none | the `scan --json` report |
| `diagnose` | `id`: an id from `scan` (`server-N`) | the `diagnose --json` report |
| `resources` | none | the `resources --json` report |

```text
claude mcp add mcp-scout -- mcp-scout mcp
```

```toml
# ~/.codex/config.toml
[mcp_servers.mcp-scout]
command = "mcp-scout"
args = ["mcp"]
```

- **Fixed scope.** The home and working directories are chosen once, at startup, from the process (or the operator's `--home` / `--cwd` flags). No tool argument can change them, and unknown arguments are rejected.
- **Ids are snapshot-relative.** `server-N` is numbered afresh by every scan, so an id is valid only for the configuration it came from and **may change when the configuration changes**. If `diagnose` answers `no server with that id`, call `scan` again.
- **Ids only.** `diagnose` does not accept configured names, so a remote caller cannot test whether a particular server exists.
- **Errors are fixed texts.** A tool that fails returns a text-only error result (`isError: true`, one fixed text, no `structuredContent`): invalid arguments, unknown id, process table unavailable, report too large, or internal. Protocol errors are JSON-RPC errors whose text is fixed by code, including the MCP SDK's own: `-32700` parse error, `-32600` invalid request, `-32601` method not found, `-32602` invalid params or tool not found (malformed `tools/call` parameters, such as `arguments` that is not an object), `-32022` unsupported protocol version, `-31000` server busy (an application-defined code, outside the JSON-RPC reserved range as MCP 2026-07-28 asks of new codes). Only the request id is carried back, plus, for an unsupported protocol version, the data the 2026-07-28 schema requires: `supported` (this server's versions) and `requested` (the version string the caller sent). That field is the one exception to never reflecting what the caller sent: it is returned only there, bounded by the 64 KiB frame limit, and adds nothing local. The message text stays fixed.
- **Limits and overload.**

  | Limit | Value | Checked | When it is exceeded |
  |---|---|---|---|
  | Input frame (one JSON-RPC line, including its newline) | 64 KiB | While reading, before the line is parsed | Dropped without being parsed or buffered; answered `-32600` when the request id is recoverable from its first 8 KiB. The connection stays open. |
  | Tool arguments (`arguments`, re-serialized) | 1 KiB | After the request has been parsed, before the arguments are inspected | Tool error (invalid arguments) |
  | Tool result (the complete serialized result: text and structured content together) | 1 MiB | After the diagnostic has run, before the result is sent | Tool error (report too large) |
  | Requests in flight (read and not yet fully answered) | 8 | When a request is read, before any handler starts | Answered at once with `-31000 server busy; retry later`. A request keeps its slot, and its id stays in use (a repeat is `-32600`), until its response has been written to stdout in full, has failed to write, or has been discarded because the request was cancelled. This holds while stdout is blocked too. |
  | Busy errors waiting to be written | 1 | Before the next line is read | No more input is read until it is written. A client that stops reading stdout therefore stops the server reading stdin (backpressure) instead of growing a queue. |
  | Diagnostics running at once | 1 | When a diagnostic is about to start | Others wait in order. A request cancelled (`notifications/cancelled`) while it waits never starts. A started diagnostic runs to completion: its blocking file and process-table reads cannot be interrupted. |
  | Cancellation cutoff | Start of the response's write | When a response's turn to be written comes | Responses are written one at a time, in order. A cancellation read before that point means the response is discarded and never sent, even if it was waiting behind a blocked stdout. Once the write has begun, the frame is written in full, never cut off part-way. Cancellations are read only while input is being read, so not while reading is paused for backpressure. |
- **Transport.** stdio only, for local clients. ChatGPT can reach the same command through OpenAI's Secure MCP Tunnel (`--mcp-command "mcp-scout mcp"`); setting that up, and restricting which workspace members may use the tunnel, is the operator's job and is not part of this program. Anything returned that way is sent to and retained by OpenAI, and "no authentication" on the plugin relies on the tunnel association, not on end-user identity.

## What it does

### Evidence levels

| Level | Meaning |
| --- | --- |
| `verified` | Established from configuration and local disk alone (an inline credential, a configured executable path that does not exist, a project directory that is gone, a definition that differs between agents). |
| `warning` | Heuristic: probably a problem, not proven. All path-shape findings (npx caches, temp directories, version-specific install directories, argument paths that do not exist, suspicious scopes) are warnings, because an agent or launcher may recreate or tolerate them. |
| `unknown` | Could not be determined passively (unparseable config, untrusted or unapproved project servers, ambiguous plugin version, a path that could not be opened safely, a process that matches more than one server, an unreadable process command line). |

Each finding also has a `severity`: `problem` or `info` (notes such as expected duplication).

### Effective configuration (what is actually loaded)

Paths are normalised once, lexically (`.` and `..` resolved, separators and the `\\?\` prefix removed), by the same rules the filesystem layer opens by, so trust decisions, project-entry lookup, precedence and file access all see the same directory. One resolver (`agents::resolve`) produces a single result for the scanned directory (`--cwd`): every definition found is kept in an **inventory** and given exactly one role, `effective`, `shadowed` (a higher-precedence definition of the same name wins) or `other project` (its scope does not apply here). `scan`, `diagnose`, drift analysis and process matching all read that one result: only effective definitions are reported as the configuration, compared across agents or matched to processes. `scan --json` lists the effective set under `servers` and every definition under `inventory`.

**Claude Code**
- Settings layers, lowest to highest: `<claude dir>/settings.json`, `<project root>/.claude/settings.json`, `<project root>/.claude/settings.local.json`, then the managed `managed-settings.json`. The Claude dir is `~/.claude`, or `CLAUDE_CONFIG_DIR` (which also relocates `.claude.json`). The project root is the nearest ancestor of the working directory containing `.git`, else the working directory.
- The project entry in `.claude.json` is the one whose key is exactly the working directory, else exactly the project root. Only that entry's local servers apply; entries for other directories (including ancestors) are inventory only.
- Precedence for one name: managed > local > project (`.mcp.json`, nearest directory first) > user; plugin servers are keyed by plugin and never shadow others. A definition excluded by configuration (disabled, rejected, denied) does not shadow an available one; use `disabledMcpServers` to turn a name off in every scope.
- Project `.mcp.json` servers need an approval (`enabledMcpjsonServers` / `enableAllProjectMcpServers`). In a trusted workspace (`hasTrustDialogAccepted` in the project entry) approvals from any settings layer or the project entry count. In an untrusted workspace only approvals from user `settings.json` and managed settings count, so a repository cannot approve its own servers. `disabledMcpjsonServers` in any settings file rejects. Unapproved servers are `unknown`.
- `disabledMcpServers` in the project entry disables that name in every non-plugin scope.
- Policy: `deniedMcpServers` wins for every server, managed ones included; when `allowedMcpServers` exists an unmanaged server must match it. Rules may be `serverName`, `serverCommand` (exact command + args) or `serverUrl` (wildcards).
- Managed files are read from `%ProgramW6432%\ClaudeCode` (`%ProgramFiles%` as fallback), with `%ProgramData%\ClaudeCode` as a legacy fallback for `managed-mcp.json`. When `managed-mcp.json` exists it has exclusive control: unmanaged servers are excluded.
- Plugins: only plugins enabled by the narrowest applicable settings entry, loaded from the install path in `installed_plugins.json`. Other cached versions are counted as obsolete.

**OpenAI Codex**
- Layers, lowest to highest: `$CODEX_HOME/config.toml` (default `~/.codex`), then, only if the working directory is trusted, `.codex/config.toml` for every directory from the project root down to the working directory. Trust is decided by the most specific `[projects.'<path>']` entry containing the working directory, so an explicitly untrusted subproject is not loaded even inside a trusted parent.
- `[mcp_servers]` and `[plugins]` tables are deep-merged key by key, so a project layer that only says `enabled = false` disables a user definition.
- Trusted projects that do not contain the working directory are inventory only.
- Plugins default to enabled unless `enabled = false`. The active cached version is `local` if present, otherwise the highest by SemVer 2.0.0 precedence, parsed and compared by the `semver` crate. Names that are not valid SemVer (including invalid build metadata such as `1.0.0+!`) are never preferred over valid ones, and their presence, or a precedence tie, makes the choice `unknown` (`plugin-version-ambiguous`). Timestamps are never used.

An explicit `--home` ignores `CLAUDE_CONFIG_DIR` / `CODEX_HOME` so a synthetic home is fully isolated.

### Checks

Hygiene checks run over every non-excluded definition in the inventory; drift and process matching use only the effective set.

- **Fragile paths** (command and arguments), all *warnings*: hashed npx cache (`_npx\<16 hex digits>\`), temp directories, uv archives, pnpm/bun one-shot caches, per-shell fnm paths, MSIX `WindowsApps\Pkg_1.2.3.0_...`, Squirrel `app-1.2.3`, nvm/versioned node directories, versioned Python installs, scoop version dirs, hard-coded versioned plugin-cache paths, and argument paths that do not exist. Agent-substituted templates such as `${CLAUDE_PLUGIN_ROOT}` are not flagged.
- **Command**: *verified missing* when an absolute executable path does not exist; *verified not-a-file* when it is a directory. URL arguments are never treated as paths.
- **Suspicious scopes** (*warning*): project/local scope on a drive root, a system directory, the whole user profile or a temp directory. A local scope whose directory no longer exists is *verified* orphaned.
- **Inline credentials**: secret-named env or header values stored in the config instead of an environment reference. Reported by site (env or header) only.
- **Plain-http remote servers** (non-loopback hosts).
- **Drift and duplication** (effective definitions only):
  - Identical in both agents (or differing only in spelling such as `cmd /c npx -y pkg@latest` vs `npx pkg`) is reported as expected duplication (info).
  - Differences that only substitute the agent name (`--context=claude-code` vs `--context=codex`) are expected variants (info).
  - Same name with a different version pin, arguments, URL, env var names, transport, or an entirely different package is a conflict (problem). What differs is named; the values are not shown.
  - Same server under different names, one-sided servers, and shadowed definitions of one agent are also reported.
- **Processes** (`resources`): groups launcher wrappers (`cmd` → `npx` → `node`) into one tree and attributes it to a Claude/Codex ancestor. A parent link counts only if the parent started no later than the child, so a reused process id cannot make an unrelated process an owner. Only the owning agent's effective servers are candidates. `verified` needs the exact configured launch: the same program (by name, or by full path when the configuration gives one; the extension is part of the name and is never added or swapped, because which file Windows resolves an extension-less name to is not visible to a passive scan) with the same arguments in the same order, flag names and values compared case-sensitively and absolute paths as paths (`--flag=value` equals `--flag value`), started directly under that server's agent. If any part of the launch is an unresolved environment template (`${VAR}`, `${VAR:-default}`, `%VAR%`), the process cannot be shown to run it exactly, so the match is at most a `warning`. The same holds for every **shell-mediated launch**: a configured `cmd /c ...`, PowerShell, `pwsh`, `bash` or `sh` command, a configured `.bat`/`.cmd` file (run by `cmd.exe`), or a process whose image or argv[0] is such a shell. A shell rewrites its command line before anything runs (`%VAR%`, including names with spaces, delayed `!VAR!`, quoting, `call`), and mcp-scout interprets no shell, so the literal command line is not evidence of what ran. `cmd /c` wrappers are still unwrapped on both sides to group and attribute the tree, as a `warning`. This is an intentional reduction: `cmd /c npx ...` servers, the usual Windows form, are no longer `verified`. If the server's package, script or program merely appears in the command line, or there is no agent ancestor, the match is a `warning`. A tree that matches more than one server is `unknown` (`ambiguous-process-match`) and attributed to none. Flags: orphaned trees (no agent ancestor), MCP-looking processes with no configured server, servers running although disabled, repeated instances, trees over 1 GiB, unreadable command lines.

### Output boundary

Configuration and process data are internal types that cannot be serialised. Everything that reaches stdout, stderr or JSON is built in `src/public.rs` from:

- closed vocabularies (enums and fixed texts); finding messages are compile-time templates whose arguments can only be numbers or other fixed texts;
- counts (arguments, env variables, headers, obsolete cache versions, processes) and numbers (pids, memory, CPU);
- opaque ids for servers (`server-N`) and plugins (`plugin-N`). No configured name is shown: any name can carry sensitive text.

No command, argument, URL, host, path, environment or header name or value, version or directory name, process name or command line is ever serialised. Commands are summarised as a well-known runtime (`node`, `npx`, `uvx`, ... from a fixed list) or a path kind plus an argument count; URLs as scheme plus loopback/remote. CLI error messages, including argument-parser errors, are fixed texts that never quote input.

`tests/review2.rs` plants `zqxcanary` markers in every configuration field (names, args, flag values, URL parts, headers, env keys and values, paths, plugin ids, versions, policy rules, project keys, malformed files) and in the process table, then asserts none appears in any command's stdout or stderr, text or JSON, including `diagnose` for every discovered server.

### Filesystem safety (no network via paths)

All filesystem access goes through `src/safefs.rs`, which refuses rather than follows anything it cannot establish as local:

- Paths are normalised lexically. UNC, device (`\\?\`, `\\.\`), relative, alternate-stream and wildcard paths are refused.
- Before anything is opened, the drive letter's target is read from the object manager (`QueryDosDeviceW`, a symbolic-link lookup with no file-system or network I/O) and must be a local disk volume (`\Device\HarddiskVolumeN`). Mapped, `subst`, network and unassigned drives are refused at this point, so no redirector is ever contacted.
- The root is then opened through that volume device, not through the re-pointable drive letter, and the **handle** is validated: its device must be a local, non-removable disk (`NtQueryVolumeInformationFile`), and the object it refers to must be exactly the root of the same volume (`GetFinalPathNameByHandleW`). Re-pointing the drive letter at any time cannot change what is opened or read.
- Every operation, root-only ones included, opens relative to that validated handle with `NtCreateFile` and `OBJ_DONT_REPARSE`, so **no reparse point anywhere in the path** (symlink, junction, mount point, cloud placeholder, app-exec link) is followed, including in ancestors of the home or project directory. The final object's type and contents are read from its own handle; directory listings come from the same handle.
- When safe local access cannot be established the result is a `remote-path-skipped` finding with status `unknown`, never a read.
- On platforms other than Windows every filesystem access fails closed (nothing is read).

A lint test (`tests/passive.rs`) fails if any other module uses the standard filesystem APIs. The lint is a guard, not proof; the guarantee is the single choke point.

## Performance

The figures below were measured on the v0.1.0 CLI and were not re-measured for v0.2.0 (the diagnostic engine is unchanged; the MCP server adds startup cost only to `mcp-scout mcp`). Measured on one Windows 11 development machine with a Claude Code and a Codex installation (about a dozen configured servers, a few dozen running MCP processes), release build, 10-40 runs after warm-up. Your numbers will vary with configuration size, plugin caches and antivirus.

| | |
| --- | --- |
| Executable size | 3.0 MiB (3,181,056 bytes) at v0.1.0; the v0.2.0 build is 5.8 MiB (6,116,864 bytes) because it adds the MCP SDK |
| Startup (`--version`) | median 39 ms, p95 41 ms |
| `scan` | median 0.40 s, p95 0.46 s |
| `diagnose` | median 1.2 s |
| `resources` | median 1.2 s |
| Peak working set | `--version` 7 MB, `scan` 12 MB, `resources` 23 MB |

`diagnose` and `resources` take about a second because they read the process table twice, about 200 ms apart, to sample CPU. Peak memory is read by polling the process, so it is approximate and slightly low.

## Build and test

```powershell
cargo build --release --locked
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
```

`tests/passive.rs` fails the build if production code references process-spawning, network, or file-writing APIs, or touches the filesystem outside `safefs`. `tests/regression.rs` holds one test per finding of the first review (F1-F8); `tests/review2.rs` covers the second review (output channels, filesystem isolation, effective configuration, process matching, SemVer, heuristic severities) `tests/review3.rs` the third (CLI errors, opaque names, path normalisation, approvals, process evidence, SemVer validity) `tests/review4.rs` the fourth (case-, extension- and path-exact launch matching, unambiguous selectors) `tests/review5.rs` the fifth (no inferred or appended extensions, templates never verified) and `tests/review6.rs` the sixth (shell-mediated launches at most `warning`); the drive-root resolution is tested in `safefs`'s unit tests. Name-based assertions use `tests/common`, which runs the same scan through the library, checks that every public row is an opaque id and that rows and raw items line up one-to-one, and restores raw names; output channels are always tested through the binary. Integration tests use synthetic homes (`--home`/`--cwd`) and assert the fixture tree is byte-identical after every command.

## Limitations

- **Windows only.** On other platforms nothing is read (fail closed).
- **Passive means unverified startup.** A server that exists on disk can still fail to start or handshake. `command-not-on-path` uses *this shell's* PATH, which can differ from the agent's, hence only a warning.
- **Relative executables** are resolved against `--cwd`. If not found there, the result is `unknown` (`command-relative-unresolved`): the agent's real launch directory is not known.
- **Reparse points are never followed.** Configuration reached through any symlink, junction, mount point, OneDrive placeholder, scoop `current` junction or WindowsApps app-exec link is reported `unknown` instead of read, even when the target is local. A home or project directory below such a link is not read at all.
- **What is not shown.** Because only ids, counts and kinds leave the program, reports cannot say *which* argument, URL or variable differs, only that it does, and servers appear as `server-N`. Ids are numbered per scan and change when servers are added or removed; to find one, run `diagnose --name <configured name>`.
- **Claude.ai cloud connectors and anything not in the files above are invisible.** The effective set is reconstructed from files, not read from a running agent.
- **Process matching** cannot see `docker run` images, wrapper scripts that rewrite arguments, or elevated/other-user command lines (reported as `unknown`). Servers that npm or another launcher re-executes under a different command line (`node ...\npx-cli.js ...`) match only as `warning`. Only effective definitions are matched, so a server started from another project shows as unconfigured. Process start times have one-second resolution: a reused pid started in the same second as its predecessor's child is not detected. Memory is working set; CPU is one ~200 ms sample.
- **Identity heuristics** cover `npx`/`uvx`/`bunx`/`pnpm dlx`/`node`/`python` style launches and non-generic executables; other launchers compare by full arguments. A bare executable name versus a full path with the same file name is only a *warning*-level equivalence.
- **MCP server limits.** `mcp-scout mcp` is stdio only and has no authentication of its own: it relies on the operating-system process boundary, or, when exposed through a Secure MCP Tunnel, on the tunnel's association and permissions. One call runs at a time and at most eight are admitted. `resources` reads the host's live process table whatever `--home` and `--cwd` are, so a remote client receives host-wide process counts, runtime names and memory use. ChatGPT access was accepted on configuration-level evidence for a single-owner personal organization only; rejection of an unauthorized caller was not tested and a team workspace needs a separate review. Windows x64, built unsigned.
- **Not implemented, by design for now:** process sharing, automatic repair, active probing, an HTTP listener.

## Unsupported or uncertain semantics

Documented rather than guessed. Each is reported as `unknown` (or noted here) instead of being asserted:

- Claude's exact project-root rule is not documented; the nearest `.git` ancestor (else the working directory) is assumed. The project entry in `.claude.json` is matched exactly to the working directory, else to that root.
- Claude's workspace-trust rules follow its documentation: in an untrusted folder only user and managed settings approve project servers. Approvals recorded in `.claude.json` or `.claude/settings.local.json` are counted only in a trusted folder (Claude also applies an *untracked* `settings.local.json` in your own configuration home; mcp-scout runs no git command, so that exception is not modelled). `--settings` files are not visible to a passive scan.
- Whether a managed `deniedMcpServers` rule applies to servers from `managed-mcp.json` is not documented; the denylist is applied to them.
- Behaviour of plugin servers under an exclusive `managed-mcp.json` is not documented: they are reported `unknown`.
- If both `allowedMcpServers` and `deniedMcpServers` come from different layers they are combined (deny wins, allow must match); how Claude merges array settings across layers is assumed to be a union.
- Codex does not publish how it picks an active cached plugin version. `local`, then the highest valid SemVer version is used; when cached names are not all valid SemVer (for example `latest` or `1.0.0+!`) or tie, an `unknown` note is emitted (`plugin-version-ambiguous`).
- Codex project trust is read only from `[projects.'<path>'] trust_level` in the user config; the most specific entry containing the working directory decides. Project layers are read from the `.git` project root down to the working directory.
- Structural problems (`mcp_servers` that is not a table, `args` that is not a list of strings, a directory where a config file should be, invalid JSON/TOML) are reported as `unknown` (`malformed-config`, `unreadable-config`) and never silently dropped.

## Naming

`mcp-scout` is unclaimed on crates.io (not published; `publish = false`). Several unrelated GitHub projects use similar names (for example a skill for discovering/vetting MCP servers and a supply-chain scanner); none is a diagnostic CLI for local agent configuration, but expect search overlap.

## License

MIT
