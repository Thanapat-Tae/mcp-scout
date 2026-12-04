use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use mcp_scout::checks::Env;
use mcp_scout::model::Agent;
use mcp_scout::paths::Context;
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
    /// Explain one server: definitions, findings, running processes.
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

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    let ctx = Context::detect(cli.home, cli.cwd)?;
    let env = Env::from_process();
    let json = |v: &dyn erased::Ser| -> Result<()> {
        println!("{}", v.to_pretty()?);
        Ok(())
    };
    match cli.cmd {
        Cmd::Scan { agent } => {
            let r = report::scan(&ctx, &env, &agents(agent));
            if cli.json {
                json(&r)?
            } else {
                print!("{}", report::render_scan(&r, &ctx.home))
            }
        }
        Cmd::Diagnose { server, agent } => {
            let r = report::scan(&ctx, &env, &agents(agent));
            let res = report::resources(&r.servers)?;
            match report::diagnose(&r, &server, &res) {
                Some(d) => {
                    if cli.json {
                        json(&d)?
                    } else {
                        print!("{}", report::render_diagnosis(&d, &ctx.home))
                    }
                }
                None => {
                    let sim = report::similar_names(&r, &server);
                    eprintln!(
                        "no server named `{server}` in the effective configuration{}",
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
            let r = report::scan(&ctx, &env, &agents(None));
            let res = report::resources(&r.servers)?;
            if cli.json {
                json(&res)?
            } else {
                print!("{}", report::render_resources(&res))
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

mod erased {
    pub trait Ser {
        fn to_pretty(&self) -> serde_json::Result<String>;
    }
    impl<T: serde::Serialize> Ser for T {
        fn to_pretty(&self) -> serde_json::Result<String> {
            serde_json::to_string_pretty(self)
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(1)
        }
    }
}
