//! DexGram VPN for macOS.
#[cfg(any(test, target_os = "macos"))]
mod firewall;
#[cfg(target_os = "macos")]
mod service;
#[cfg(target_os = "macos")]
use dexgram_cli_support::foreground::service::client::Service;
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
    about = "DexGram VPN client for macOS",
    after_help = "Save your account in Keychain as your regular user
  ./dexgram-vpn login

With the desktop package and delegated PF anchor
  ./dexgram-vpn connect FR --require-service

Start a portable system VPN with utun in the same terminal
  sudo -v
  ./dexgram-vpn connect FR

Start a local proxy without administrator rights
  ./dexgram-vpn connect FR --socks5",
    arg_required_else_help = true
)]
struct Cli {
    #[cfg(target_os = "macos")]
    #[arg(long, exclusive = true, hide = true)]
    service_host: bool,
    #[cfg(target_os = "macos")]
    #[arg(long, exclusive = true, hide = true)]
    release_filters: bool,
    #[command(subcommand)]
    action: Option<Action>,
    /// Stop the VPN and remove this user's logins, device ID and packaged CLI.
    #[arg(long, exclusive = true)]
    uninstall: bool,
    /// Read the account number from a pipe (login, list, check or connect).
    #[arg(long, global = true)]
    account_stdin: bool,
}

const HOST: Platform = Platform {
    state_dir,
    #[cfg(target_os = "macos")]
    credential: Some(credential),
    #[cfg(not(target_os = "macos"))]
    credential: None,
    engine_name: "trusttunnel_client",
    command,
    tun,
    #[cfg(target_os = "macos")]
    check_service_idle: Some(service::check_idle),
    #[cfg(not(target_os = "macos"))]
    check_service_idle: None,
    on_interrupt,
};

#[cfg(target_os = "macos")]
fn credential(service: &str) -> Result<keyring_core::Entry> {
    use apple_native_keyring_store::keychain::{Cred, MacKeychainDomain};

    anyhow::ensure!(
        !rustix::process::geteuid().is_root(),
        "Run the CLI as your own user to access your login keychain."
    );
    Cred::build(MacKeychainDomain::User, service, "personal")
        .context("Cannot open the macOS login keychain.")
}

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

#[cfg(target_os = "macos")]
fn uninstall() -> Result<()> {
    use dexgram_cli_support::foreground::uninstall;

    anyhow::ensure!(
        !rustix::process::geteuid().is_root(),
        "Run --uninstall as your own user to remove your login keychain entries."
    );
    let bundle = uninstall::Bundle::current()?;
    service::check_idle()?;
    uninstall::personal(&HOST)?;
    if let Some(bundle) = bundle {
        bundle.remove(|path| Ok(std::fs::remove_file(path)?))?;
    }
    dexgram_cli_support::output("Removed DexGram VPN data for this macOS user.")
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
    #[cfg(target_os = "macos")]
    if cli.service_host {
        return service::run();
    }
    #[cfg(target_os = "macos")]
    if cli.release_filters {
        anyhow::ensure!(
            rustix::process::geteuid().is_root(),
            "Filter recovery requires administrator authorization."
        );
        anyhow::ensure!(
            !Path::new("/var/run/com.dexgram.VPN.sock").try_exists()?,
            "Stop the VPN helper before recovering filters."
        );
        return firewall::release();
    }
    if cli.uninstall {
        anyhow::ensure!(
            cli.action.is_none() && !cli.account_stdin,
            "Use --uninstall on its own."
        );
        #[cfg(target_os = "macos")]
        return uninstall();
        #[cfg(not(target_os = "macos"))]
        anyhow::bail!("Uninstall requires the native macOS build.");
    }
    let action = cli.action.context("Choose a command. See --help.")?;
    #[cfg(target_os = "macos")]
    let result = service::Daemon::run(&HOST, action, cli.account_stdin);
    #[cfg(not(target_os = "macos"))]
    let result = action.run(&HOST, cli.account_stdin);
    result
}

fn main() -> ExitCode {
    foreground::finish(run(foreground::parse_cli()))
}
