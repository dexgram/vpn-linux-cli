//! DexGram VPN for Windows.
use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::{Arc, atomic::AtomicBool};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use dexgram_cli_support::foreground::{self, Action, Platform, TunDevice};

#[cfg(any(windows, test))]
mod service;
#[cfg(windows)]
mod uninstall;
#[cfg(windows)]
mod wintun;

#[derive(Parser)]
#[command(
    name = "dexgram-vpn",
    bin_name = "dexgram-vpn",
    version,
    about = "DexGram VPN client for Windows",
    after_help = r"Save your account in Windows Credential Manager
  .\dexgram-vpn.exe login

Install the optional service once in PowerShell as administrator
  .\dexgram-vpn.exe service install

Start and stop the system VPN in a regular PowerShell with the service
  .\dexgram-vpn.exe connect FR
  .\dexgram-vpn.exe status --json
  .\dexgram-vpn.exe disconnect

Without the service, run connect as administrator and keep PowerShell open.

Start a local proxy without administrator rights
  .\dexgram-vpn.exe connect FR --socks5",
    arg_required_else_help = true
)]
struct Cli {
    #[command(subcommand)]
    action: Option<CommandLine>,
    /// Remove the service, this user's logins and device ID, and the packaged CLI (administrator).
    #[arg(long, exclusive = true)]
    uninstall: bool,
    /// Read the account number from a pipe (login, list, check or connect).
    #[arg(long, global = true)]
    account_stdin: bool,
}

#[derive(Subcommand)]
enum CommandLine {
    #[command(flatten)]
    Native(Action),
    /// Manage the optional Windows service for Wintun connections.
    #[command(subcommand)]
    Service(Management),
    #[cfg(windows)]
    #[command(hide = true)]
    ServiceHost { owner: String },
}

#[derive(Clone, Copy, Subcommand)]
enum Management {
    /// Copy the complete bundle to Program Files and start the service (administrator).
    Install,
    /// Check the Windows service, independently of VPN connection status.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Register the verified desktop installation in Program Files.
    #[command(hide = true)]
    Register,
    #[command(hide = true)]
    Unregister,
    #[command(hide = true)]
    Purge,
    /// Verify that the invoking account owns the installed service.
    #[command(hide = true)]
    VerifyOwner,
    /// Start the service without connecting to a VPN (administrator).
    Start,
    /// Disconnect the VPN and stop the service (administrator).
    Stop,
    /// Stop and remove the service and its installed files (administrator).
    Uninstall,
}

const HOST: Platform = Platform {
    state_dir,
    #[cfg(windows)]
    credential: Some(credential),
    #[cfg(not(windows))]
    credential: None,
    engine_name: "trusttunnel_client.exe",
    command,
    tun,
    #[cfg(windows)]
    check_service_idle: Some(service::check_service_idle),
    #[cfg(not(windows))]
    check_service_idle: None,
    on_interrupt,
};

#[cfg(windows)]
fn credential(service: &str) -> Result<keyring_core::Entry> {
    use keyring_core::api::CredentialStoreApi;
    use std::collections::HashMap;
    use windows_native_keyring_store::Store;

    // Keep the generic credential on this machine, including for domain users.
    let options = HashMap::from([("persistence", "Local")]);
    Store::new()?
        .build(service, "personal", Some(&options))
        .context("Cannot open Windows Credential Manager.")
}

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
    let cli: Cli = foreground::parse_cli();
    foreground::finish(run(cli))
}

fn run(cli: Cli) -> Result<()> {
    if cli.uninstall {
        anyhow::ensure!(
            cli.action.is_none() && !cli.account_stdin,
            "Use --uninstall on its own."
        );
        #[cfg(windows)]
        return uninstall::run();
        #[cfg(not(windows))]
        anyhow::bail!("Uninstall requires the native Windows build.");
    }
    let action = cli.action.context("Choose a command. See --help.")?;
    #[cfg(windows)]
    let result = service::run(action, cli.account_stdin);
    #[cfg(not(windows))]
    let result = match action {
        CommandLine::Native(action) => action.run(&HOST, cli.account_stdin),
        CommandLine::Service(_) => Err(anyhow::anyhow!("The DexGram service requires Windows.")),
    };
    result
}
