//! Foreground SOCKS5 operations used by the Windows and macOS binaries.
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
    pub on_interrupt: fn(Arc<AtomicBool>) -> Result<()>,
}

impl Platform {
    fn engine(&self, explicit: Option<PathBuf>) -> Result<PathBuf> {
        let path = match explicit {
            Some(path) => path,
            None => std::env::current_exe()?.with_file_name(self.engine_name),
        };
        // Always start the selected file. Never search PATH or the working
        // directory for a program that will receive VPN credentials.
        let path = path.canonicalize().context(
            "Cannot locate the DexGram build of TrustTunnel. Install the complete bundle or use --client PATH.",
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
    /// Verify traffic through TrustTunnel and stop the proxy.
    Check(Check),
    /// Run a foreground proxy for a country, city or server. Press Ctrl+C to stop.
    Connect(Connect),
    /// Show the current user's local connection state.
    Status(Status),
    /// Ask the current user's foreground proxy to stop.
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
    /// Local SOCKS5 port (1080 for connect, a free port for check).
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
    port: Option<u16>,
    /// Use only IPv4 to reach the server.
    #[arg(long)]
    ipv4_only: bool,
    /// Path to a trusted DexGram build of trusttunnel_client.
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
pub struct Connect {
    #[command(flatten)]
    selection: Destination,
    #[command(flatten)]
    tunnel: Tunnel,
}

impl Connect {
    /// Run a foreground proxy until disconnect or Ctrl+C.
    ///
    /// # Errors
    /// Reports preparation, connection, verification and cleanup failures.
    fn run(self, host: &Platform, from_stdin: bool) -> Result<()> {
        self.tunnel.run(
            host,
            from_stdin,
            self.selection.resolve()?,
            tunnel::Mode::Connect,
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
