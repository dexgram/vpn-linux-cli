//! DexGram VPN for macOS.
use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::{Arc, atomic::AtomicBool};

use anyhow::{Context, Result};
use clap::Parser;
use dexgram_cli_support::foreground::{self, Action, Platform, TunDevice};

#[derive(Parser)]
#[command(
    name = "dexgram-vpn",
    bin_name = "dexgram-vpn",
    version,
    about = "DexGram VPN for macOS · SOCKS5 and utun",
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
    tun,
    on_interrupt,
};

#[cfg(target_os = "macos")]
fn tun(path: &Path) -> Result<(Command, TunDevice)> {
    use anyhow::ensure;
    ensure!(
        !rustix::process::geteuid().is_root(),
        "Run the CLI as your own user. Run sudo -v first to authorize the utun engine."
    );
    // Never let sudo read the account or the private configuration frame.
    // The supervisor, status files and device ID stay with the invoking user.
    let mut command = Command::new("/usr/bin/sudo");
    command.args(["-n", "--"]).arg(path).current_dir("/");
    Ok((command, TunDevice::Utun))
}

#[cfg(not(target_os = "macos"))]
fn tun(_: &Path) -> Result<(Command, TunDevice)> {
    anyhow::bail!("utun requires macOS.");
}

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
