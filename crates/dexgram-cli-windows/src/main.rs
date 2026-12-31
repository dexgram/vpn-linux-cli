//! DexGram VPN for Windows.
use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::{Arc, atomic::AtomicBool};

use anyhow::{Context, Result};
use clap::Parser;
use dexgram_cli_support::foreground::{self, Action, Platform, TunDevice};

#[cfg(windows)]
mod wintun;

#[derive(Parser)]
#[command(
    name = "dexgram-vpn",
    bin_name = "dexgram-vpn",
    version,
    about = "DexGram VPN for Windows · SOCKS5 and Wintun",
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
    engine_name: "trusttunnel_client.exe",
    command,
    tun,
    on_interrupt,
};

#[cfg(windows)]
fn tun(path: &Path) -> Result<(Command, TunDevice)> {
    let driver = wintun::open_driver(&path.with_file_name("wintun.dll"))?;
    Ok((command(path), TunDevice::Wintun(driver)))
}

#[cfg(not(windows))]
fn tun(_: &Path) -> Result<(Command, TunDevice)> {
    anyhow::bail!("Wintun requires Windows.");
}

fn on_interrupt(stop: Arc<AtomicBool>) -> Result<()> {
    ctrlc::set_handler(move || stop.store(true, std::sync::atomic::Ordering::Relaxed))?;
    Ok(())
}

fn state_dir() -> Result<PathBuf> {
    env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .map(|path| path.join("DexGram VPN"))
        .context("Cannot locate the current user's Local AppData directory.")
}

fn command(path: &Path) -> Command {
    let command = Command::new(path);
    #[cfg(windows)]
    let command = {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut hidden = command;
        hidden.creation_flags(CREATE_NO_WINDOW);
        hidden
    };
    command
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    foreground::finish(cli.action.run(&HOST, cli.account_stdin))
}
