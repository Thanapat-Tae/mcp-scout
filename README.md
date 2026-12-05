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

One resolver builds the effective set for the scanned directory (`--cwd`); `scan`, `diagnose`, drift analysis and process matching all use it. Servers whose scope does not apply to that directory are listed as "other project" but never drive drift or conflicts.

**Claude Code**
- Settings layers, lowest to highest: `<claude dir>/settings.json`, `<project root>/.claude/settings.json`, `<project root>/.claude/settings.local.json`, then the managed `managed-settings.json`. The Claude dir is `~/.claude`, or `CLAUDE_CONFIG_DIR` (which also relocates `.claude.json`). The project root is the nearest ancestor of the working directory containing `.git`, else the working directory.
- Servers: user and per-project (local) servers from `.claude.json`; `.mcp.json` from the working directory up to the project root; the managed MCP file; plugin servers.
- Project `.mcp.json` servers need approval (`enabledMcpjsonServers` / `enableAllProjectMcpServers`, from any settings layer or the project entry in `.claude.json`); `disabledMcpjsonServers` rejects. Without a recorded approval the server is `unknown`.
- Policy: `deniedMcpServers` wins; when `allowedMcpServers` exists a server must match it. Rules may be `serverName`, `serverCommand` (exact command + args) or `serverUrl` (wildcards). Managed servers are exempt.
- Managed files are read from `%ProgramW6432%\ClaudeCode` (`%ProgramFiles%` as fallback), with `%ProgramData%\ClaudeCode` as a legacy fallback for `managed-mcp.json`. When `managed-mcp.json` exists it has exclusive control: unmanaged servers are excluded.
- Plugins: only plugins enabled by the narrowest applicable settings entry, loaded from the install path in `installed_plugins.json`. Other cached versions are reported as obsolete.

**OpenAI Codex**
- Layers, lowest to highest: `$CODEX_HOME/config.toml` (default `~/.codex`), then `.codex/config.toml` for every directory from the nearest *trusted* project root down to the working directory. `[mcp_servers]` and `[plugins]` tables are deep-merged key by key, so a project layer that only says `enabled = false` disables a user definition.
- Trusted projects that are not an ancestor of the working directory are listed for inventory only.
- Plugins default to enabled unless `enabled = false`. The active cached version is `local` if present, otherwise the highest version (numeric ordering). Timestamps are never used.

An explicit `--home` ignores `CLAUDE_CONFIG_DIR` / `CODEX_HOME` so a synthetic home is fully isolated.

### Checks

- **Fragile paths** (command and arguments):
  - *Verified ephemeral*: hashed npx cache (`_npx\<hash>`), temp directories, uv archives, pnpm/bun one-shot caches, per-shell fnm paths.
  - *Warning, version-specific*: MSIX `WindowsApps\Pkg_1.2.3.0_...`, Squirrel `app-1.2.3`, nvm/versioned node directories, versioned Python installs, scoop version dirs, hard-coded versioned plugin-cache paths.
  - *Verified missing*: absolute executable or script path that does not exist; *verified not-a-file*: the command is a directory. URL arguments are never treated as paths.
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

Output is built from an **allowlist**, not by scrubbing: raw values never reach a renderer.

- Env and header **values are never stored**; only names. An in-memory digest is used only to say "values differ" and is never serialised.
- Launch data is kept internally (for comparison and path checks) and is never serialised. What is shown is an allowlisted rendering: the program (bare name, local absolute path or agent template), known subcommands, the launcher package slot (`npx -y <pkg>`), script paths with a known extension, and local absolute paths. The token after **any** flag that is not a known boolean is hidden as `<value>`, including values that start with `-`. Other positionals are `<arg>`. `--flag=value` shows the value only for a few non-sensitive flags (`--context`, `--transport`, `--port`, ...).
- `cmd /c "..."` payloads are tokenised and rendered by the same rules. Inline scripts (`node -e`) are never shown.
- URLs show scheme, host, port, safe path segments and query **keys** (`?api_key=<value>`); userinfo and fragments are dropped.
- Env-var values that were expanded to test paths are never printed.
- Process command lines use the same allowlist.
- `.claude.json` is parsed in memory; only MCP-related keys are read, and account/OAuth metadata never reaches any output.
- Regression tests plant synthetic secrets in every leak shape reported in review and assert they appear in no text/JSON output.

### Filesystem safety (no network via paths)

All filesystem access goes through `src/safefs.rs`. Paths taken from configuration are checked before use: UNC paths (including `\\?\UNC\` and `\\.\`), mapped network drives and anything that is not a fixed local drive (via `GetDriveTypeW`, which reads the local drive table) are **never opened**. Such findings are reported as `remote-path-skipped` with status `unknown`. A lint test (`tests/passive.rs`) fails if any other module uses the standard filesystem APIs. The lint is a guard, not proof; the guarantee is the single choke point.

## Build and test

```powershell
cargo build --release
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

`tests/passive.rs` fails the build if production code references process-spawning, network, or file-writing APIs, or touches the filesystem outside `safefs`. `tests/regression.rs` holds one test per review finding (F1-F8). Integration tests use synthetic homes (`--home`/`--cwd`) and assert the fixture tree is byte-identical after every command.

## Limitations

- **Windows only in practice.** Path heuristics and test fixtures assume Windows paths; macOS/Linux are not supported.
- **Passive means unverified startup.** A server that exists on disk can still fail to start or handshake. `command-not-on-path` uses *this shell's* PATH, which can differ from the agent's, hence only a warning.
- **Relative executables** are resolved against `--cwd`. If not found there, the result is `unknown` (`command-relative-unresolved`): the agent's real launch directory is not known.
- **Symlinks and junctions** are followed by the OS. A local link whose target is a network share is not detected.
- **Claude.ai cloud connectors and anything not in the files above are invisible.** The effective set is reconstructed from files, not read from a running agent.
- **Process matching** uses exact tokens or whole path segments, never substrings, but still cannot see `docker run` images, wrapper scripts that rewrite arguments, or elevated/other-user command lines (reported as `unknown`). Matching considers every non-disabled definition regardless of scope, because a process may have been started from another project. Memory is working set; CPU is one ~200 ms sample.
- **Identity heuristics** cover `npx`/`uvx`/`bunx`/`pnpm dlx`/`node`/`python` style launches and non-generic executables; other launchers compare by full arguments. A bare executable name versus a full path with the same file name is only a *warning*-level equivalence.
- **Not implemented, by design for now:** process sharing, automatic repair, active probing, an MCP server interface.

## Unsupported or uncertain semantics

Documented rather than guessed. Each is reported as `unknown` (or noted here) instead of being asserted:

- Claude's exact project-root rule is not documented; the nearest `.git` ancestor (else the working directory) is assumed.
- Behaviour of plugin servers under an exclusive `managed-mcp.json` is not documented: they are reported `unknown`.
- If both `allowedMcpServers` and `deniedMcpServers` come from different layers they are combined (deny wins, allow must match); how Claude merges array settings across layers is assumed to be a union.
- Codex does not publish how it picks an active cached plugin version. `local`, then the highest numeric version is used; when cached names include non-numeric ones (for example `latest`) an `unknown` note is emitted (`plugin-version-ambiguous`).
- Codex project trust is read only from `[projects.'<path>'] trust_level = "trusted"` in the user config.
- Structural problems (`mcp_servers` that is not a table, `args` that is not a list of strings, a directory where a config file should be, invalid JSON/TOML) are reported as `unknown` (`malformed-config`, `unreadable-config`) and never silently dropped.

## Naming

`mcp-scout` is unclaimed on crates.io (not published; `publish = false`). Several unrelated GitHub projects use similar names (for example a skill for discovering/vetting MCP servers and a supply-chain scanner); none is a diagnostic CLI for local agent configuration, but expect search overlap.

## License

MIT
