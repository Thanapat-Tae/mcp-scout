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
`diagnose` accepts a server name or the opaque id shown by `scan` (`server-N`), and exits with code 2 if no definition has that name (similar shown names are listed; the requested name is echoed only if it is a plain identifier).

Example (synthetic):

```text
Claude Code: 3 active, 0 excluded/unknown
   alpha                  user               npx + 2 arg(s)
   ephemeral              user               node + 1 arg(s)
   shared                 user               npx + 2 arg(s)
...
Findings: 2 verified, 2 warnings, 0 unknown
  VERIFIED [Claude Code/alpha] credential stored inline in config (an environment value); value hidden. Prefer an environment-variable reference (inline-credential)
  VERIFIED [Claude Code/alpha] same server in both agents, but the arguments differ (values not shown) (arg-drift)
  WARNING  [Claude Code/ephemeral] argument #1 names a path that does not exist (path-missing)
  WARNING  [Claude Code/ephemeral] hashed npx cache directory; npm may delete or rotate it (ephemeral-npx-cache)
Notes
  VERIFIED identical in both agents (expected duplication): shared
```

## What it does

### Evidence levels

| Level | Meaning |
| --- | --- |
| `verified` | Established from configuration and local disk alone (an inline credential, a configured executable path that does not exist, a project directory that is gone, a definition that differs between agents). |
| `warning` | Heuristic: probably a problem, not proven. All path-shape findings (npx caches, temp directories, version-specific install directories, argument paths that do not exist, suspicious scopes) are warnings, because an agent or launcher may recreate or tolerate them. |
| `unknown` | Could not be determined passively (unparseable config, untrusted or unapproved project servers, ambiguous plugin version, a path that could not be opened safely, a process that matches more than one server, an unreadable process command line). |

Each finding also has a `severity`: `problem` or `info` (notes such as expected duplication).

### Effective configuration (what is actually loaded)

One resolver (`agents::resolve`) produces a single result for the scanned directory (`--cwd`): every definition found is kept in an **inventory** and given exactly one role, `effective`, `shadowed` (a higher-precedence definition of the same name wins) or `other project` (its scope does not apply here). `scan`, `diagnose`, drift analysis and process matching all read that one result: only effective definitions are reported as the configuration, compared across agents or matched to processes. `scan --json` lists the effective set under `servers` and every definition under `inventory`.

**Claude Code**
- Settings layers, lowest to highest: `<claude dir>/settings.json`, `<project root>/.claude/settings.json`, `<project root>/.claude/settings.local.json`, then the managed `managed-settings.json`. The Claude dir is `~/.claude`, or `CLAUDE_CONFIG_DIR` (which also relocates `.claude.json`). The project root is the nearest ancestor of the working directory containing `.git`, else the working directory.
- The project entry in `.claude.json` is the one whose key is exactly the working directory, else exactly the project root. Only that entry's local servers apply; entries for other directories (including ancestors) are inventory only.
- Precedence for one name: managed > local > project (`.mcp.json`, nearest directory first) > user; plugin servers are keyed by plugin and never shadow others. A definition excluded by configuration (disabled, rejected, denied) does not shadow an available one; use `disabledMcpServers` to turn a name off in every scope.
- Project `.mcp.json` servers need a trusted workspace (`hasTrustDialogAccepted` in the project entry) and an approval (`enabledMcpjsonServers` / `enableAllProjectMcpServers`, from any settings layer or the project entry); `disabledMcpjsonServers` rejects. Untrusted or unapproved servers are `unknown`.
- `disabledMcpServers` in the project entry disables that name in every non-plugin scope.
- Policy: `deniedMcpServers` wins for every server, managed ones included; when `allowedMcpServers` exists an unmanaged server must match it. Rules may be `serverName`, `serverCommand` (exact command + args) or `serverUrl` (wildcards).
- Managed files are read from `%ProgramW6432%\ClaudeCode` (`%ProgramFiles%` as fallback), with `%ProgramData%\ClaudeCode` as a legacy fallback for `managed-mcp.json`. When `managed-mcp.json` exists it has exclusive control: unmanaged servers are excluded.
- Plugins: only plugins enabled by the narrowest applicable settings entry, loaded from the install path in `installed_plugins.json`. Other cached versions are counted as obsolete.

**OpenAI Codex**
- Layers, lowest to highest: `$CODEX_HOME/config.toml` (default `~/.codex`), then, only if the working directory is trusted, `.codex/config.toml` for every directory from the project root down to the working directory. Trust is decided by the most specific `[projects.'<path>']` entry containing the working directory, so an explicitly untrusted subproject is not loaded even inside a trusted parent.
- `[mcp_servers]` and `[plugins]` tables are deep-merged key by key, so a project layer that only says `enabled = false` disables a user definition.
- Trusted projects that do not contain the working directory are inventory only.
- Plugins default to enabled unless `enabled = false`. The active cached version is `local` if present, otherwise the highest by SemVer 2.0.0 precedence (a release outranks its pre-releases; numeric identifiers compare numerically). Timestamps are never used.

An explicit `--home` ignores `CLAUDE_CONFIG_DIR` / `CODEX_HOME` so a synthetic home is fully isolated.

### Checks

Hygiene checks run over every non-excluded definition in the inventory; drift and process matching use only the effective set.

- **Fragile paths** (command and arguments), all *warnings*: hashed npx cache (`_npx\<hash>`), temp directories, uv archives, pnpm/bun one-shot caches, per-shell fnm paths, MSIX `WindowsApps\Pkg_1.2.3.0_...`, Squirrel `app-1.2.3`, nvm/versioned node directories, versioned Python installs, scoop version dirs, hard-coded versioned plugin-cache paths, and argument paths that do not exist. Agent-substituted templates such as `${CLAUDE_PLUGIN_ROOT}` are not flagged.
- **Command**: *verified missing* when an absolute executable path does not exist; *verified not-a-file* when it is a directory. URL arguments are never treated as paths.
- **Suspicious scopes** (*warning*): project/local scope on a drive root, a system directory, the whole user profile or a temp directory. A local scope whose directory no longer exists is *verified* orphaned.
- **Inline credentials**: secret-named env or header values stored in the config instead of an environment reference. Reported by site (env or header) only.
- **Plain-http remote servers** (non-loopback hosts).
- **Drift and duplication** (effective definitions only):
  - Identical in both agents (or differing only in spelling such as `cmd /c npx -y pkg@latest` vs `npx pkg`) is reported as expected duplication (info).
  - Differences that only substitute the agent name (`--context=claude-code` vs `--context=codex`) are expected variants (info).
  - Same name with a different version pin, arguments, URL, env var names, transport, or an entirely different package is a conflict (problem). What differs is named; the values are not shown.
  - Same server under different names, one-sided servers, and shadowed definitions of one agent are also reported.
- **Processes** (`resources`): groups launcher wrappers (`cmd` → `npx` → `node`) into one tree, attributes the tree to a Claude/Codex ancestor, and matches it only against that agent's effective servers. A match needs the server's identity (package, script or program) plus its remaining arguments in order, with flag/value pairs kept together (`--flag=value` and `--flag value` are equivalent). A tree that matches more than one server is reported as `unknown` (`ambiguous-process-match`) and attributed to none. Flags: orphaned trees (no agent ancestor), MCP-looking processes with no configured server, servers running although disabled, repeated instances, trees over 1 GiB, unreadable command lines.

### Output boundary

Configuration and process data are internal types that cannot be serialised. Everything that reaches stdout, stderr or JSON is built in `src/public.rs` from:

- closed vocabularies (enums and fixed texts); finding messages are compile-time templates whose arguments can only be numbers or other fixed texts;
- counts (arguments, env variables, headers, obsolete cache versions, processes) and numbers (pids, memory, CPU);
- **server names**, the one configuration-derived string shown by design, since users refer to servers by name. A name is shown only if it is a short plain identifier (`[A-Za-z0-9][A-Za-z0-9_.@:+-]{0,63}`) that does not look like a credential; any other name becomes an opaque id (`server-N`) that `diagnose` accepts;
- plugin ids, always as opaque ids (`plugin-N`).

No command, argument, URL, host, path, environment or header name or value, version or directory name, process name or command line is ever serialised. Commands are summarised as a well-known runtime (`node`, `npx`, `uvx`, ... from a fixed list) or a path kind plus an argument count; URLs as scheme plus loopback/remote. Error messages from the CLI contain no configuration data.

`tests/review2.rs` plants `zqxcanary` markers in every configuration field (names, args, flag values, URL parts, headers, env keys and values, paths, plugin ids, versions, policy rules, project keys, malformed files) and in the process table, then asserts none appears in any command's stdout or stderr, text or JSON, including `diagnose` for every discovered server.

### Filesystem safety (no network via paths)

All filesystem access goes through `src/safefs.rs`, which refuses rather than follows anything it cannot establish as local:

- Paths are normalised lexically. UNC, device (`\\?\`, `\\.\`), relative, alternate-stream and wildcard paths are refused.
- The drive must be a fixed drive (`GetDriveTypeW`) whose DOS device maps to a local `\Device\HarddiskVolumeN` (`QueryDosDeviceW`); mapped, SUBST-ed and network drives are refused.
- Every path is opened from the volume root, one component at a time, with `NtCreateFile` and `OBJ_DONT_REPARSE`, so **no reparse point anywhere in the path** (symlink, junction, mount point, cloud placeholder, app-exec link) is followed, including in ancestors of the home or project directory. The final object is opened by handle and its type and contents are read from that handle; directory listings come from the same handle. There is no check-then-open gap.
- When safe local access cannot be established the result is a `remote-path-skipped` finding with status `unknown`, never a read.
- On platforms other than Windows every filesystem access fails closed (nothing is read).

A lint test (`tests/passive.rs`) fails if any other module uses the standard filesystem APIs. The lint is a guard, not proof; the guarantee is the single choke point.

## Build and test

```powershell
cargo build --release
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

`tests/passive.rs` fails the build if production code references process-spawning, network, or file-writing APIs, or touches the filesystem outside `safefs`. `tests/regression.rs` holds one test per finding of the first review (F1-F8); `tests/review2.rs` covers the second review (output channels, filesystem isolation, effective configuration, process matching, SemVer, heuristic severities). Integration tests use synthetic homes (`--home`/`--cwd`) and assert the fixture tree is byte-identical after every command.

## Limitations

- **Windows only.** On other platforms nothing is read (fail closed).
- **Passive means unverified startup.** A server that exists on disk can still fail to start or handshake. `command-not-on-path` uses *this shell's* PATH, which can differ from the agent's, hence only a warning.
- **Relative executables** are resolved against `--cwd`. If not found there, the result is `unknown` (`command-relative-unresolved`): the agent's real launch directory is not known.
- **Reparse points are never followed.** Configuration reached through any symlink, junction, mount point, OneDrive placeholder, scoop `current` junction or WindowsApps app-exec link is reported `unknown` instead of read, even when the target is local. A home or project directory below such a link is not read at all.
- **What is not shown.** Because only names, counts and kinds leave the program, reports cannot say *which* argument, URL or variable differs, only that it does. Server names are shown when they are plain identifiers; a name that is itself sensitive but looks like an ordinary identifier would be shown.
- **Claude.ai cloud connectors and anything not in the files above are invisible.** The effective set is reconstructed from files, not read from a running agent.
- **Process matching** cannot see `docker run` images, wrapper scripts that rewrite arguments, or elevated/other-user command lines (reported as `unknown`). Only effective definitions are matched, so a server started from another project shows as unconfigured. Memory is working set; CPU is one ~200 ms sample.
- **Identity heuristics** cover `npx`/`uvx`/`bunx`/`pnpm dlx`/`node`/`python` style launches and non-generic executables; other launchers compare by full arguments. A bare executable name versus a full path with the same file name is only a *warning*-level equivalence.
- **Not implemented, by design for now:** process sharing, automatic repair, active probing, an MCP server interface.

## Unsupported or uncertain semantics

Documented rather than guessed. Each is reported as `unknown` (or noted here) instead of being asserted:

- Claude's exact project-root rule is not documented; the nearest `.git` ancestor (else the working directory) is assumed. The project entry in `.claude.json` is matched exactly to the working directory, else to that root.
- Claude's requirement of workspace trust for project `.mcp.json` servers is assumed from its trust dialog; untrusted project servers are `unknown`, not excluded.
- Whether a managed `deniedMcpServers` rule applies to servers from `managed-mcp.json` is not documented; the denylist is applied to them.
- Behaviour of plugin servers under an exclusive `managed-mcp.json` is not documented: they are reported `unknown`.
- If both `allowedMcpServers` and `deniedMcpServers` come from different layers they are combined (deny wins, allow must match); how Claude merges array settings across layers is assumed to be a union.
- Codex does not publish how it picks an active cached plugin version. `local`, then the highest SemVer version is used; when cached names are not all SemVer (for example `latest`) or tie, an `unknown` note is emitted (`plugin-version-ambiguous`).
- Codex project trust is read only from `[projects.'<path>'] trust_level` in the user config; the most specific entry containing the working directory decides. Project layers are read from the `.git` project root down to the working directory.
- Structural problems (`mcp_servers` that is not a table, `args` that is not a list of strings, a directory where a config file should be, invalid JSON/TOML) are reported as `unknown` (`malformed-config`, `unreadable-config`) and never silently dropped.

## Naming

`mcp-scout` is unclaimed on crates.io (not published; `publish = false`). Several unrelated GitHub projects use similar names (for example a skill for discovering/vetting MCP servers and a supply-chain scanner); none is a diagnostic CLI for local agent configuration, but expect search overlap.

## License

MIT
