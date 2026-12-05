use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use mcp_scout::checks::Env;
use mcp_scout::model::Agent;
use mcp_scout::paths::Context;
use mcp_scout::public::is_safe_label;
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
    /// Explain one server (by the name or id shown by `scan`): definitions, findings, processes.
    Diagnose {
        server: String,
        #[arg(long)]
        agent: Option<AgentArg>,
    },
    /// Show running MCP server processes and their resource use.
    Resources,
}

fn agents(a: Option<AgentArg>) -> Vec<Agent> {
    match a {
        Some(AgentArg::Claude) => vec![Agent::Claude],
        Some(AgentArg::Codex) => vec![Agent::Codex],
        None => vec![Agent::Claude, Agent::Codex],
    }
}

fn print_json(v: &impl serde::Serialize) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(v)?);
    Ok(())
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    let ctx = Context::detect(cli.home, cli.cwd)?;
    let env = Env::from_process();
    match cli.cmd {
        Cmd::Scan { agent } => {
            let r = report::scan(&ctx, &env, &agents(agent)).report();
            if cli.json {
                print_json(&r)?
            } else {
                print!("{}", report::render_scan(&r))
            }
        }
        Cmd::Diagnose { server, agent } => {
            let s = report::scan(&ctx, &env, &agents(agent));
            let res = report::resources(&s)?;
            match report::diagnose(&s, &server, &res) {
                Some(d) => {
                    if cli.json {
                        print_json(&d)?
                    } else {
                        print!("{}", report::render_diagnosis(&d))
                    }
                }
                None => {
                    // Echo the requested name only if it is a plain identifier.
                    let shown = if is_safe_label(&server) {
                        format!("`{server}`")
                    } else {
                        "with that name".to_string()
                    };
                    let sim = report::similar_names(&s, &server);
                    eprintln!(
                        "no server {shown} in the configuration{}",
                        if sim.is_empty() {
                            String::new()
                        } else {
                            format!("; similar: {}", sim.join(", "))
                        }
                    );
                    return Ok(ExitCode::from(2));
                }
            }
        }
        Cmd::Resources => {
            let s = report::scan(&ctx, &env, &agents(None));
            let res = report::public_resources(&s, &report::resources(&s)?);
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
        // Error texts come from this program (no configuration data reaches `anyhow` errors).
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(1)
        }
    }
}
