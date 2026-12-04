# mcp-scout

Passive, read-only diagnostics for the MCP servers configured in **Claude Code** and **OpenAI Codex** (Windows first).

`mcp-scout` reads agent configuration files and the OS process table. It **never starts an MCP server, never probes one over the network, and never writes to any agent configuration.** Output separates what it *verified* from what it only *suspects* or *cannot know*.

> Status: pre-release MVP (`0.1.0`, `publish = false`). Not yet independently reviewed.

## Commands

```text
mcp-scout scan [--agent claude|codex] [--json]   effective config + findings
mcp-scout diagnose <server> [--json]             one server: definitions, findings, processes
mcp-scout resources [--json]                     running MCP processes and resource use
```

Global options: `--json`, `--home <dir>` (read config from another home directory), `--cwd <dir>` (resolve project scopes as if run from there).
`diagnose` exits with code 2 if the server name is not in the effective configuration (and lists similar names).

Example (synthetic):

```text
Claude Code: 3 active, 1 excluded/unknown
   alpha      user                       npx -y @scope/alpha-mcp@1.0.0
   sysroot    local:C:/WINDOWS/System32 (other project)   npx -y sysroot
...
Findings: 2 verified, 1 warnings, 0 unknown
  VERIFIED [Claude Code/ephemeral] hashed npx cache directory; npm may delete or rotate it (ephemeral-npx-cache)
  VERIFIED [Claude Code/sysroot] scoped to a system directory (C:/WINDOWS/System32); ... (suspicious-scope)
  WARNING  [OpenAI Codex/node_repl] version-specific MSIX app directory; changes on every app update (version-windowsapps)
Notes
  VERIFIED identical in both agents (expected duplication): shared
```

## What it does

### Evidence levels

| Level | Meaning |
| --- | --- |
| `verified` | Observed directly in a config file or on disk (a missing file, a hashed cache path, an identical duplicate). |
| `warning` | Heuristic: probably a problem, not proven (version-specific install dir, command not on *this shell's* PATH, process that merely looks like MCP). |
| `unknown` | Could not be determined passively (unparseable config, ambiguous plugin version, unreadable process command line, unapproved project `.mcp.json`). |

Each finding also has a `severity`: `problem` or `info` (notes such as expected duplication).

### Effective configuration (what is actually loaded)

**Claude Code**: user servers and per-project (local) servers from `~/.claude.json`; `.mcp.json` in the working directory and its ancestors (with the recorded approval state); the managed policy file; and plugin servers.
Plugin servers are loaded only from the install path recorded in `installed_plugins.json`, and only when the plugin is enabled in settings (user, project, project-local). Other cached versions are reported as *obsolete* and disabled plugins as *excluded*, never as servers. `deniedMcpServers` is honoured.

**OpenAI Codex**: `[mcp_servers.*]` in `~/.codex/config.toml`, `.codex/config.toml` of *trusted* projects, and enabled plugins' `.mcp.json` / manifest from the plugin cache. `enabled = false` servers are excluded.

### Checks

- **Fragile paths** (command and arguments):
  - *Verified ephemeral*: hashed npx cache (`_npx\<hash>`), temp directories, uv archives, pnpm/bun one-shot caches, per-shell fnm paths.
  - *Warning, version-specific*: MSIX `WindowsApps\Pkg_1.2.3.0_...`, Squirrel `app-1.2.3`, nvm/versioned node directories, versioned Python installs, scoop version dirs, hard-coded versioned plugin-cache paths.
  - *Verified missing*: absolute executable or script path that does not exist.
  - Agent-substituted templates such as `${CLAUDE_PLUGIN_ROOT}` are not flagged.
- **Suspicious scopes**: project/local scope on a drive root, a system directory (e.g. `C:\Windows\System32`), the whole user profile, a temp directory, or a project directory that no longer exists.
- **Inline credentials**: secret-named env/header values (or secret-looking arguments) stored in the config instead of an environment reference. Reported by *key name only*.
- **Plain-http remote servers.**
- **Drift and duplication**:
  - Identical in both agents (or differing only in spelling such as `cmd /c npx -y pkg@latest` vs `npx pkg`) is reported as expected duplication (info).
  - Differences that only substitute the agent name (`--context=claude-code` vs `--context=codex`) are expected variants (info).
  - Same name with a different version pin, arguments, URL, env var names, transport, or an entirely different package is a conflict (problem).
  - Differing credential *values* are reported as a note without values.
  - Same server under different names, one-sided servers, and same name defined in several scopes of one agent (precedence conflict) are also reported.
- **Processes** (`resources`): matches processes to configured servers by package/script/program and arguments (plugin root templates are resolved), groups launcher wrappers (`cmd` → `npx` → `node`) into one tree, sums working-set memory and CPU, attributes the tree to a Claude/Codex ancestor, and flags: orphaned trees (no agent ancestor), MCP-looking processes with no configured server, servers running although marked disabled, repeated instances, trees over 1 GiB, and processes whose command line could not be read.

### Credential safety

- Env and header **values are never stored**; only names. An unsalted in-memory digest is used only to say "values differ" and is never serialised.
- Arguments, URLs and process command lines are redacted: secret-named flags/pairs (`--api-key x`, `--token=x`, `Authorization: Bearer x`), well-known token shapes (GitHub, OpenAI-style `sk-`, Slack, AWS, Google, JWT, npm, GitLab), long opaque strings, URL userinfo, secret query values and token-like path segments.
- `~/.claude.json` is parsed in memory, but only MCP-related keys are copied out; account/OAuth metadata never reaches any output type.
- Tests plant secrets and account metadata in synthetic configs and assert they appear in no text/JSON output.

## Build and test

```powershell
cargo build --release
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

`tests/passive.rs` fails the build if production code references process-spawning, network, or file-writing APIs. Integration tests use synthetic homes (`--home`/`--cwd`) and assert the fixture tree is byte-identical after every command.

## Limitations

- **Windows only in practice.** Path heuristics and test fixtures assume Windows paths; macOS/Linux are not supported.
- **Passive means unverified startup.** A server that exists on disk can still fail to start or handshake. `command-not-on-path` uses *this shell's* PATH, which can differ from the agent's, hence only a warning.
- **Claude.ai cloud connectors, enterprise managed settings and anything not in the files above are invisible.** The effective set is reconstructed from files, not read from a running agent, so it can differ from reality (for example, a process may be started by a mechanism that is not in any scanned file; `resources` then reports it as unconfigured).
- **Codex plugin versions**: Codex does not record which cached plugin version is active; the newest by modification time is assumed and an `unknown` note is emitted.
- **Project `.mcp.json`** is searched only in the working directory and its ancestors; approval is read from `~/.claude.json`.
- **Redaction is best-effort** pattern matching. Unusual secrets embedded in free-form arguments (for example inside an inline `node -e` script) may not match any pattern. Do not treat output as safe to publish without reading it.
- **Process matching is token-based.** `docker run` images, wrapper scripts that rewrite arguments, and servers launched through unusual shells may be missed or reported as heuristic (`W`). Elevated/other-user processes have unreadable command lines (reported as `unknown`). Memory is working set (shared pages are counted per process); CPU is a single ~200 ms sample.
- **Identity heuristics** (what "the same server" means) cover `npx`/`uvx`/`bunx`/`pnpm dlx`/`node`/`python` style launches and non-generic executables; other launchers compare by full arguments.
- **Not implemented, by design for now:** process sharing, automatic repair, active probing, an MCP server interface.

## Naming

`mcp-scout` is unclaimed on crates.io (not published; `publish = false`). Several unrelated GitHub projects use similar names (for example a skill for discovering/vetting MCP servers and a supply-chain scanner); none is a diagnostic CLI for local agent configuration, but expect search overlap.

## License

MIT
