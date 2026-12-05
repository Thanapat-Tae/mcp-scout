use clap::error::ErrorKind;
use clap::{Parser, Subcommand, ValueEnum};
use mcp_scout::checks::Env;
use mcp_scout::model::Agent;
use mcp_scout::paths::Context;
use mcp_scout::public::{NoMatch, Selector};
use mcp_scout::report;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    version,
    about = "Passive, read-only MCP diagnostics for Claude Code and OpenAI Codex"
)]
struct Cli {
    /// Emit structured JSON instead of text.
    #[arg(long, global = true)]
    json: bool,
    /// Home directory to read agent config from (default: the current user's).
    #[arg(long, global = true, value_name = "DIR")]
    home: Option<PathBuf>,
    /// Working directory used to resolve project scopes (default: current directory).
    #[arg(long, global = true, value_name = "DIR")]
    cwd: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum AgentArg {
    Claude,
    Codex,
}

#[derive(Subcommand)]
enum Cmd {
    /// Discover the effective MCP configuration and report findings.
    Scan {
        #[arg(long)]
        agent: Option<AgentArg>,
    },
    /// Explain one server (by the id shown by `scan`, or its exact configured name).
    Diagnose {
        /// An id or exact configured name; refused if it is one server's id and another's name.
        #[arg(
            value_name = "ID|NAME",
            required_unless_present_any = ["id", "name"],
            conflicts_with_all = ["id", "name"]
        )]
        server: Option<String>,
        /// Select by the id shown by `scan` (`server-N`).
        #[arg(long, value_name = "ID", conflicts_with = "name")]
        id: Option<String>,
        /// Select by the exact, case-sensitive configured name.
        #[arg(long, value_name = "NAME")]
        name: Option<String>,
        #[arg(long)]
        agent: Option<AgentArg>,
    },
    /// Show running MCP server processes and their resource use.
    Resources,
    /// Serve the three diagnostics as read-only MCP tools over stdio.
    Mcp,
}

fn agents(a: Option<AgentArg>) -> Vec<Agent> {
    match a {
        Some(AgentArg::Claude) => vec![Agent::Claude],
        Some(AgentArg::Codex) => vec![Agent::Codex],
        None => vec![Agent::Claude, Agent::Codex],
    }
}

/// Every error text is fixed: nothing from the command line, configuration or system is echoed.
type Fail = &'static str;

const PROC_ERROR: Fail = "the process table is unavailable";
const USAGE_ERROR: Fail = "invalid command line; run `mcp-scout --help` for usage";

fn print_json(v: &impl serde::Serialize) -> Result<(), Fail> {
    let s = serde_json::to_string_pretty(v).map_err(|_| "could not render the report")?;
    println!("{s}");
    Ok(())
}

fn run() -> Result<ExitCode, Fail> {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            // Help and version texts are static; parser errors quote the input, so they are
            // replaced by a fixed message.
            if matches!(
                e.kind(),
                ErrorKind::DisplayHelp
                    | ErrorKind::DisplayVersion
                    | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
            ) {
                let _ = e.print();
                return Ok(ExitCode::from(if e.use_stderr() { 2 } else { 0 }));
            }
            eprintln!("error: {USAGE_ERROR}");
            return Ok(ExitCode::from(2));
        }
    };
    let ctx = Context::detect(cli.home, cli.cwd)
        .map_err(|_| "cannot determine the home or working directory; pass --home and --cwd")?;
    let env = Env::from_process();
    match cli.cmd {
        Cmd::Mcp => {
            // stdout belongs to the protocol; there is no text or JSON mode.
            if cli.json {
                return Err(USAGE_ERROR);
            }
            mcp_scout::mcp::serve_stdio(ctx, env)?;
        }
        Cmd::Scan { agent } => {
            let r = report::scan(&ctx, &env, &agents(agent)).report();
            if cli.json {
                print_json(&r)?
            } else {
                print!("{}", report::render_scan(&r))
            }
        }
        Cmd::Diagnose {
            server,
            id,
            name,
            agent,
        } => {
            let selector = match (&server, &id, &name) {
                (None, Some(i), None) => Selector::Id(i),
                (None, None, Some(n)) => Selector::Name(n),
                (Some(s), None, None) => Selector::Either(s),
                _ => return Err(USAGE_ERROR),
            };
            let s = report::scan(&ctx, &env, &agents(agent));
            let res = report::resources(&s).map_err(|_| PROC_ERROR)?;
            match report::diagnose(&s, selector, &res) {
                Ok(d) => {
                    if cli.json {
                        print_json(&d)?
                    } else {
                        print!("{}", report::render_diagnosis(&d))
                    }
                }
                Err(NoMatch::Unknown) => {
                    eprintln!(
                        "error: no server with that id or name; run `mcp-scout scan` to list ids"
                    );
                    return Ok(ExitCode::from(2));
                }
                Err(NoMatch::Ambiguous) => {
                    eprintln!(
                        "error: that selector is one server's id and another server's name; use --id or --name"
                    );
                    return Ok(ExitCode::from(2));
                }
            }
        }
        Cmd::Resources => {
            let s = report::scan(&ctx, &env, &agents(None));
            let res = report::public_resources(&s, &report::resources(&s).map_err(|_| PROC_ERROR)?);
            if cli.json {
                print_json(&res)?
            } else {
                print!("{}", report::render_resources(&res))
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    match run() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
