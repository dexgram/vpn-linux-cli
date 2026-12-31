//! DexGram VPN for macOS.
use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::{Arc, atomic::AtomicBool};

use anyhow::{Context, Result};
use clap::Parser;
use dexgram_cli_support::foreground::{self, Action, Platform};

#[derive(Parser)]
#[command(
    name = "dexgram-vpn",
    bin_name = "dexgram-vpn",
    version,
    about = "DexGram VPN for macOS · local SOCKS5 proxy",
    arg_required_else_help = true
)]
struct Cli {
    #[command(subcommand)]
    action: Action,
    /// Read the account number from a pipe for list, check or connect.
    #[arg(long, global = true)]
    account_stdin: bool,
}

const HOST: Platform = Platform {
    state_dir,
    engine_name: "trusttunnel_client",
    command,
    on_interrupt,
};

fn on_interrupt(stop: Arc<AtomicBool>) -> Result<()> {
    use signal_hook::consts::{SIGINT, SIGTERM};
    for signal in [SIGINT, SIGTERM] {
        signal_hook::flag::register(signal, Arc::clone(&stop))?;
    }
    Ok(())
}

fn state_dir() -> Result<PathBuf> {
    env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .map(|path| path.join("Library/Application Support/DexGram VPN"))
        .context("Cannot locate the current user's Application Support directory.")
}

fn command(path: &Path) -> Command {
    Command::new(path)
}

fn run(cli: Cli) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        use rustix::process::{Resource, Rlimit, setrlimit};
        setrlimit(
            Resource::Core,
            Rlimit {
                current: Some(0),
                maximum: Some(0),
            },
        )
        .context("Cannot disable core dumps.")?;
    }
    cli.action.run(&HOST, cli.account_stdin)
}

fn main() -> ExitCode {
    foreground::finish(run(Cli::parse()))
}
