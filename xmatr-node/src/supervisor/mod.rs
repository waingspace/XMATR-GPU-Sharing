//! Supervisor: per-task isolation for the Windows Runtime (Windows node isolation design).
//!
//! This crate compiles on every platform, but the actual Win32 enforcement
//! (restricted token, Job Object, ACL, WFP) lives behind `#[cfg(windows)]`. On
//! macOS/Linux the portable policy/descriptor builders are unit-tested and the
//! `supervisor` CLI reports that enforcement requires Windows.

pub mod acl;
pub mod job;
pub mod policy;
pub mod runtime;
pub mod token;
pub mod watchdog;
pub mod wfp;

pub use policy::{validate_task_id, Endpoint, EnvPolicy, NetworkPolicy, TaskLimits};
pub use runtime::{launch, TaskLaunch, TaskProcess};

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

#[cfg(not(windows))]
use crate::error::Error;
use crate::error::Result;

/// `xmatr-node supervisor ...` — drive the per-task isolation controls.
#[derive(Parser, Debug)]
#[command(
    name = "supervisor",
    about = "XMATR per-task isolation controls (Windows)"
)]
pub struct SupervisorCli {
    #[command(subcommand)]
    pub command: SupervisorCommand,
}

#[derive(Subcommand, Debug)]
pub enum SupervisorCommand {
    /// Launch a probe command under full isolation and wait for it to exit.
    /// Used to assert W-01..W-10 on the Windows A2000 node.
    Run(RunArgs),
    /// Register the XMATR WFP sublayer. Must run elevated (install-time); the
    /// runtime service account only adds/removes filters inside it.
    InstallSublayer(InstallSublayerArgs),
}

#[derive(Args, Debug)]
pub struct InstallSublayerArgs {
    /// SID of the node worker service account delegated add/remove rights on
    /// the XMATR sublayer (so the non-admin runtime can manage per-task filters).
    #[arg(long)]
    pub worker_sid: String,
}

#[derive(Args, Debug)]
pub struct RunArgs {
    /// Task identifier; derives the per-task SID, temp dir name, and pipe name.
    #[arg(long)]
    pub task_id: String,

    /// Optional JSON file of TaskLimits overrides (missing keys use defaults).
    #[arg(long)]
    pub limits_json: Option<PathBuf>,

    /// Outbound permit endpoint `IP:port` (repeatable, IPv4 only). Empty
    /// allowlist = fully offline (default-deny).
    #[arg(long = "allow-endpoint", value_name = "IP:PORT")]
    pub allow_endpoint: Vec<String>,

    /// Base working directory; the task temp dir is `<working_dir>/<task_id>`.
    #[arg(long, default_value = ".")]
    pub working_dir: PathBuf,

    /// The command to run, after `--`.
    #[arg(last = true, required = true)]
    pub command: Vec<String>,
}

/// Entry point invoked from `main.rs` when the first CLI argument is
/// `supervisor`. Returns the process exit code (the task's exit code for
/// `run`, 0 for `install-sublayer`) so the verify harness can assert on it.
pub fn run(cli: SupervisorCli) -> Result<i32> {
    match cli.command {
        SupervisorCommand::Run(args) => run_probe(args),
        SupervisorCommand::InstallSublayer(args) => install_sublayer(&args.worker_sid),
    }
}

fn run_probe(args: RunArgs) -> Result<i32> {
    validate_task_id(&args.task_id)?;
    let limits = match &args.limits_json {
        Some(path) => {
            let text = std::fs::read_to_string(path)?;
            let value: serde_json::Value = serde_json::from_str(&text)?;
            TaskLimits::from_json(&value)?
        }
        None => TaskLimits::default(),
    };
    limits.validate()?;
    let network = NetworkPolicy::from_endpoint_strs(&args.allow_endpoint)?;
    let env: Vec<(String, String)> = std::env::vars().collect();
    let task_sid = token::task_sid_string(&args.task_id);

    let launch_cfg = TaskLaunch {
        task_id: args.task_id.clone(),
        command: args.command.clone(),
        working_dir: args.working_dir.clone(),
        limits,
        network,
        env,
    };
    launch_cfg.validate()?;

    println!("task_sid={task_sid}");
    let mut proc = launch(&launch_cfg)?;
    let pid = proc.pid();
    tracing::info!(task_id = %args.task_id, ?pid, %task_sid, "probe launched");
    let code = proc.wait()?;
    tracing::info!(task_id = %args.task_id, exit_code = code, "probe exited");
    println!("task {} exited with code {}", args.task_id, code);
    Ok(code as i32)
}

#[cfg(windows)]
fn install_sublayer(worker_sid: &str) -> Result<i32> {
    let engine = wfp::WfpEngine::open_persistent()?;
    engine.ensure_sublayer(worker_sid)?;
    let g = wfp::XMATR_SUBLAYER_GUID;
    let guid_str = format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7],
    );
    println!("XMATR WFP sublayer registered (GUID {guid_str}); worker {worker_sid}",);
    Ok(0)
}

#[cfg(not(windows))]
fn install_sublayer(_worker_sid: &str) -> Result<i32> {
    Err(Error::Policy(
        "WFP sublayer installation is a Windows-only elevated install-time step".into(),
    ))
}
