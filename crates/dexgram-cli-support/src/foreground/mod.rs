//! Foreground SOCKS5 and TUN operations for Windows and macOS.
//! Neither platform depends on Linux profiles, systemd or firewall code.
mod engine;
mod state;
mod tunnel;

use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::{Arc, atomic::AtomicBool};

use anyhow::{Context, Result, ensure};
use clap::{Args, Subcommand};
use dexgram_core::Session;

use crate::http::HttpTransport;
use crate::selection::{CountrySelection, Destination};
use crate::{account_id, diagnostic, output, server_list_hint, status, write_catalog};

/// The host chooses the per-user state location and how to launch the engine.
pub struct Platform {
    pub state_dir: fn() -> Result<PathBuf>,
    pub engine_name: &'static str,
    pub command: fn(&Path) -> Command,
    pub tun: fn(&Path) -> Result<(Command, TunDevice)>,
    pub on_interrupt: fn(Arc<AtomicBool>) -> Result<()>,
}

/// Keep the verified driver handle alive until the Windows engine exits.
pub enum TunDevice {
    Wintun(std::fs::File),
    Utun,
}

impl Platform {
    fn engine(&self, explicit: Option<PathBuf>, mode: tunnel::Mode) -> Result<PathBuf> {
        let path = match explicit {
            Some(path) => {
                ensure!(
                    mode != tunnel::Mode::Tun,
                    "System tunnels require the bundled engine."
                );
                path
            }
            None => std::env::current_exe()?.with_file_name(self.engine_name),
        };
        if mode == tunnel::Mode::Tun {
            // An elevated launch must not follow a link to a different engine.
            let metadata = path.symlink_metadata().context(
                "Cannot locate the bundled TrustTunnel engine. Extract the complete bundle for --tun.",
            )?;
            ensure!(
                metadata.is_file(),
                "Expected the bundled TrustTunnel executable."
            );
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
                ensure!(
                    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
                    "The bundled TrustTunnel engine must not be a reparse point."
                );
            }
        }
        // Always start the selected file. Never search PATH or the working
        // directory for a program that will receive VPN credentials.
        let path = path.canonicalize().context(
            "Cannot locate the DexGram build of TrustTunnel. Install the complete bundle.",
        )?;
        ensure!(
            path.metadata()?.is_file(),
            "Expected a TrustTunnel executable."
        );
        Ok(path)
    }
}

fn api() -> Result<HttpTransport> {
    let api = HttpTransport::from_env()?;
    if !api.is_default_origin() {
        diagnostic(format_args!(
            "Using a custom DexGram API at {}",
            api.origin()
        ));
    }
    Ok(api)
}

fn warn(message: &str) {
    diagnostic(message);
}

fn with_cleanup<T>(result: Result<T>, cleanup: Result<()>) -> Result<T> {
    match (result, cleanup) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) | (Ok(_), Err(error)) => Err(error),
        (Err(error), Err(cleanup)) => {
            Err(error.context(format!("Cleanup also failed. {cleanup:#}")))
        }
    }
}

/// Foreground commands that each host can combine with platform-specific ones.
#[derive(Subcommand)]
pub enum Action {
    /// List matching servers by load without registering a device.
    #[command(visible_alias = "servers")]
    List(List),
    /// Verify traffic through a temporary SOCKS5 proxy without changing system routes.
    Check(Check),
    /// Start a system VPN by default. Use --socks5 for a local proxy. Press Ctrl+C to stop.
    Connect(Connect),
    /// Show the current user's local connection state.
    Status(Status),
    /// Ask the current user's foreground connection to stop.
    Disconnect,
    /// Show how to read JSON responses.
    Json,
}

impl Action {
    /// Dispatch an operation using the host's storage and process policies.
    ///
    /// # Errors
    /// Propagates input, API, tunnel, state and output errors from the command.
    pub fn run(self, host: &Platform, account_stdin: bool) -> Result<()> {
        match self {
            Self::List(args) => args.run(account_stdin),
            Self::Check(args) => args.run(host, account_stdin),
            Self::Connect(args) => args.run(host, account_stdin),
            Self::Status(args) => args.run(host),
            Self::Disconnect => disconnect(host),
            Self::Json => json_help(),
        }
    }
}

#[derive(Args)]
pub struct List {
    #[command(flatten)]
    selection: CountrySelection,
    /// Print JSON v1. Supply the account through --account-stdin.
    #[arg(long)]
    json: bool,
}

impl List {
    /// List matching servers without loading an installation identity.
    ///
    /// # Errors
    /// Reports invalid filters, account, API and output failures.
    fn run(self, from_stdin: bool) -> Result<()> {
        let selection = self.selection.resolve()?;
        let filter = selection.filter()?;
        ensure!(
            !self.json || from_stdin,
            "Use --account-stdin with list --json."
        );
        let api = api()?;
        let account = account_id(from_stdin)?;
        let session = Session::login(&api, &account, &warn)?;
        drop(account);
        let catalog = session.catalog_for(&filter)?;
        drop(session);
        write_catalog(&catalog.into_servers(), self.json)
    }
}

#[derive(Args)]
struct Tunnel {
    /// Local proxy port (1080 for connect --socks5, a free port for check).
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
    port: Option<u16>,
    /// Use only IPv4 to reach the server.
    #[arg(long)]
    ipv4_only: bool,
    /// Path to a trusted DexGram build of trusttunnel_client for SOCKS5 only.
    #[arg(long, value_name = "PATH")]
    client: Option<PathBuf>,
}

#[derive(Args)]
pub struct Check {
    #[command(flatten)]
    selection: CountrySelection,
    #[command(flatten)]
    tunnel: Tunnel,
}

impl Check {
    /// Start a temporary proxy and stop it after verifying traffic.
    ///
    /// # Errors
    /// Fails if preparation, the health check or cleanup fails.
    fn run(self, host: &Platform, from_stdin: bool) -> Result<()> {
        self.tunnel.run(
            host,
            from_stdin,
            self.selection.resolve()?,
            tunnel::Mode::Check,
        )
    }
}

#[derive(Args)]
#[command(group(clap::ArgGroup::new("proxy_options")
    .args(["port", "client"])
    .multiple(true)
    .requires("socks5")
))]
pub struct Connect {
    #[command(flatten)]
    selection: Destination,
    #[command(flatten)]
    tunnel: Tunnel,
    /// Change system routes and DNS using Wintun or utun (default). Requires elevated privileges.
    #[arg(long, conflicts_with_all = ["socks5", "port", "client"])]
    tun: bool,
    /// Run only a SOCKS5 proxy on 127.0.0.1. No administrator privileges required.
    #[arg(long)]
    socks5: bool,
}

impl Connect {
    /// Run a foreground connection until disconnect or Ctrl+C.
    ///
    /// # Errors
    /// Reports preparation, connection, verification and cleanup failures.
    fn run(self, host: &Platform, from_stdin: bool) -> Result<()> {
        self.tunnel.run(
            host,
            from_stdin,
            self.selection.resolve()?,
            if self.socks5 {
                tunnel::Mode::Socks
            } else {
                tunnel::Mode::Tun
            },
        )
    }
}

#[derive(Args)]
pub struct Status {
    /// Print a versioned snapshot. An unavailable status returns exit code 1.
    #[arg(long)]
    json: bool,
}

impl Status {
    /// Inspect local session state without authentication or network access.
    ///
    /// # Errors
    /// Reports unreadable state and output failures.
    fn run(self, host: &Platform) -> Result<()> {
        let reply = (host.state_dir)().and_then(|dir| state::query(&dir, false));
        if self.json {
            status::write_json(reply, io::stdout().lock())
        } else {
            let status = reply?;
            status.outcome()?;
            output(status.render())
        }
    }
}

/// Request an orderly stop via the current user's control file.
///
/// # Errors
/// Returns any failure to read or update the session.
fn disconnect(host: &Platform) -> Result<()> {
    output(state::query(&(host.state_dir)()?, true)?.render())
}

/// Show examples for a non-interactive consumer.
///
/// # Errors
/// Returns any output failure.
fn json_help() -> Result<()> {
    output(
        "Use --json after status, list or its alias servers.

  dexgram-vpn status --json
  dexgram-vpn list FR --account-stdin --json
  dexgram-vpn servers --city Paris --account-stdin --json

Read one account line from a private pipe. Read JSON v1 from stdout and diagnostics from stderr.
An unavailable status returns JSON and exits with code 1.",
    )
}

pub fn finish(result: Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            diagnostic(format_args!("Error: {error:#}{}", server_list_hint(&error)));
            ExitCode::FAILURE
        }
    }
}
