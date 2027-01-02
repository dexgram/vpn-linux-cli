//! Native SOCKS5 and TUN operations for Windows and macOS.
//! Neither platform depends on Linux profiles, systemd or firewall code.
mod account;
mod engine;
mod engine_io;
pub mod service;
mod state;
mod tunnel;
pub mod uninstall;

use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::{Arc, atomic::AtomicBool};

use anyhow::{Context, Result, ensure};
use clap::{Args, Subcommand};
use dexgram_core::Session;
use keyring_core::Entry;

use crate::http::HttpTransport;
use crate::selection::{CountrySelection, Destination};
use crate::trusttunnel::ProtocolChoice;
use crate::{diagnostic, json, output, server_list_hint, status};

pub use crate::parse_cli;
pub use tunnel::{Phase, Protection, TunnelControl, run_managed_tun};

/// The host chooses the per-user stores and how to launch the engine.
pub struct Platform {
    pub state_dir: fn() -> Result<PathBuf>,
    /// Only native builds can persist logins. Parser builds have no store.
    pub credential: Option<fn(&str) -> Result<Entry>>,
    pub engine_name: &'static str,
    pub command: fn(&Path) -> Command,
    pub tun: fn(&Path) -> Result<(Command, TunDevice)>,
    /// A managed tunnel and a foreground session must never share control.
    pub check_service_idle: Option<fn() -> Result<()>>,
    pub on_interrupt: fn(Arc<AtomicBool>) -> Result<()>,
}

/// Keep the verified driver handle alive until the Windows engine exits.
pub enum TunDevice {
    Wintun(std::fs::File),
    Utun,
}

impl Platform {
    /// Ask the personal CLI for its local session without contacting the API.
    ///
    /// # Errors
    /// Propagates storage and status validation errors.
    pub fn foreground_status(&self) -> Result<status::Status> {
        state::query(&(self.state_dir)()?, false)
    }

    /// Ask the live foreground owner to stop, or return disconnected.
    /// A damaged snapshot must not prevent a stop request.
    ///
    /// # Errors
    /// Propagates lock and storage failures.
    pub fn disconnect_foreground(&self) -> Result<status::Status> {
        state::query(&(self.state_dir)()?, true)
    }

    /// Reserve the session after the account prompt. Only read or create the
    /// personal ID when the service requests it for a matching destination.
    ///
    /// # Errors
    /// Rejects concurrent foreground sessions and inaccessible state.
    pub fn reserve_service_device(
        &self,
    ) -> Result<impl FnOnce() -> Result<dexgram_core::DeviceFingerprint>> {
        let session = state::SessionLock::for_service((self.state_dir)()?)?;
        Ok(move || session.device())
    }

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

const JSON_HELP: &str = "\
Use --json after profile, status, exit-ip, list or its alias servers.

  dexgram-vpn profile --json
  dexgram-vpn status --json
  dexgram-vpn exit-ip --json
  dexgram-vpn list --json
  dexgram-vpn list FR --json
  dexgram-vpn servers --city Paris --account-stdin --json

Use a saved account or pass one line through a private pipe with --account-stdin.
Read JSON v1 from stdout and diagnostics from stderr.
Add --json-version 2 for the confirmed protocol or structured list errors.
An unavailable status returns JSON and exits with code 1.";

/// Foreground commands in the same order as the Linux CLI.
#[derive(Subcommand)]
pub enum Action {
    /// Verify and save your personal account.
    ///
    /// Type or paste your 16-digit number and press Enter. Each character
    /// appears as an asterisk. For automation, use a private pipe with
    /// --account-stdin. Login never starts a tunnel or registers a device.
    ///
    /// The CLI saves the number in Windows Credential Manager or macOS Keychain.
    /// Run 'dexgram-vpn logout' to forget it.
    Login,
    /// Forget the saved account and keep the device ID.
    ///
    /// This leaves any active tunnel running. Use 'dexgram-vpn disconnect' to stop it.
    Logout,
    /// Read personal profile metadata from the local credential store.
    Profile {
        #[arg(long, required = true, conflicts_with = "account_stdin")]
        json: bool,
    },
    /// Show the current connection status.
    Status(Status),
    /// Check the public IP through the connected system tunnel.
    ExitIp {
        #[arg(long, conflicts_with = "account_stdin")]
        json: bool,
    },
    /// List servers by increasing load without registering a VPN device.
    #[command(visible_alias = "servers")]
    List(List),
    /// Verify traffic through a temporary SOCKS5 proxy and stop it.
    Check(Check),
    /// Connect to a country, city or server.
    ///
    /// Run 'dexgram-vpn login' once to reuse your account. Try 'dexgram-vpn connect FR',
    /// 'dexgram-vpn connect Paris' or 'dexgram-vpn connect vpn.example.org'.
    /// Use 'dexgram-vpn list' for city names and domains.
    ///
    /// The default system tunnel changes routes and DNS. Use --socks5 for
    /// a local proxy. For foreground connections, keep this terminal open.
    /// Press Ctrl+C or run 'dexgram-vpn disconnect' in a second terminal.
    #[cfg_attr(
        windows,
        command(
            after_help = "With the Windows service installed, connect waits for verified traffic and returns to PowerShell. Use disconnect in the same terminal. Without the service, run PowerShell as administrator and keep it open."
        )
    )]
    #[cfg_attr(
        target_os = "macos",
        command(
            after_help = "The installed helper requires enabled PF and a dedicated first quick DexGram anchor. Without the helper, run sudo -v in this terminal first and keep it open. Foreground TUN has no system kill switch."
        )
    )]
    Connect(Connect),
    /// Stop the current connection.
    Disconnect,
    /// Show JSON output examples for status, list and servers.
    #[command(after_help = JSON_HELP)]
    Json,
}

impl Action {
    /// Dispatch an operation using the host's storage and process policies.
    ///
    /// # Errors
    /// Propagates input, API, tunnel, state and output errors from the command.
    pub fn run(self, host: &Platform, account_stdin: bool) -> Result<()> {
        match self {
            Self::Login => account::login(host, account_stdin),
            Self::Logout => {
                ensure!(
                    !account_stdin,
                    "Remove --account-stdin to forget the saved account."
                );
                account::logout(host)
            }
            Self::ExitIp { json } => crate::exit_ip::run(json, || host.foreground_status()),
            Self::Profile { .. } => account::profile(host),
            Self::Status(args) => args.run(host),
            Self::List(args) => args.run(host, account_stdin),
            Self::Check(args) => args.run(host, account_stdin),
            Self::Connect(args) => args.run(host, account_stdin),
            Self::Disconnect => output(host.disconnect_foreground()?.render()),
            Self::Json => output(JSON_HELP),
        }
    }
}

#[derive(Args)]
pub struct List {
    #[command(flatten)]
    selection: CountrySelection,
    #[command(flatten)]
    format: json::Format,
}

impl List {
    /// List matching servers without loading an installation identity.
    ///
    /// # Errors
    /// Reports invalid filters, account, API and output failures.
    fn run(self, host: &Platform, from_stdin: bool) -> Result<()> {
        let version = self.format.version();
        json::report_catalog(self.servers(host, from_stdin), version)
    }

    fn servers(self, host: &Platform, from_stdin: bool) -> Result<Vec<dexgram_core::Server>> {
        let selection = self.selection.resolve()?;
        let filter = selection.filter()?;
        let api = api()?;
        let prompt = if self.format.version().is_some() {
            account::Prompt::Never
        } else {
            account::Prompt::IfMissing
        };
        let account = account::resolve(host, &api, from_stdin, prompt)?;
        let session = Session::login(&api, &account, &warn)?;
        drop(account);
        let catalog = session.catalog_for(&filter)?;
        drop(session);
        Ok(catalog.into_servers())
    }
}

#[derive(Args)]
struct Tunnel {
    /// Override config.toml. Auto (default) tries HTTP/3 (QUIC) then HTTP/2.
    #[arg(long, value_enum)]
    protocol: Option<ProtocolChoice>,
    /// Local proxy port (1080 for connect --socks5, a free port for check).
    #[arg(long, help_heading = "SOCKS5 options", value_parser = clap::value_parser!(u16).range(1..))]
    port: Option<u16>,
    /// Use only IPv4 to reach the server.
    #[arg(long)]
    ipv4_only: bool,
    /// Path to a trusted DexGram build of trusttunnel_client for SOCKS5 only.
    #[arg(long, help_heading = "SOCKS5 options", value_name = "PATH")]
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
    /// Change system routes and DNS (default).
    #[cfg_attr(
        windows,
        arg(
            help = "Change system routes and DNS (default). Requires the Windows service or administrator rights."
        )
    )]
    #[cfg_attr(
        target_os = "macos",
        arg(
            help = "Use the installed system service (default). Portable builds require sudo -v for utun."
        )
    )]
    #[arg(long, help_heading = "Connection mode", conflicts_with_all = ["socks5", "port", "client"])]
    tun: bool,
    /// Run only a SOCKS5 proxy on 127.0.0.1. No administrator privileges required.
    #[arg(long, help_heading = "Connection mode")]
    socks5: bool,
    /// Require a protected service tunnel. Fail if the service is missing.
    #[cfg(any(windows, target_os = "macos"))]
    #[arg(long, conflicts_with = "socks5", help_heading = "Connection mode")]
    #[cfg_attr(windows, arg(conflicts_with = "foreground"))]
    require_service: bool,
    /// Replace this confirmed gateway while keeping the service filters installed.
    #[cfg(any(windows, target_os = "macos"))]
    #[arg(
        long,
        requires = "require_service",
        value_name = "CURRENT_DOMAIN",
        help_heading = "Connection mode"
    )]
    replace_server: Option<String>,
    /// Bypass the Windows service and keep this terminal open. Wintun requires administrator rights.
    #[cfg(windows)]
    #[arg(long, help_heading = "Connection mode")]
    foreground: bool,
    #[command(flatten)]
    tunnel: Tunnel,
}

impl Connect {
    /// Only system tunnels can use the installed VPN service.
    #[cfg(any(windows, target_os = "macos"))]
    #[must_use]
    pub const fn prefers_service(&self) -> bool {
        #[cfg(windows)]
        {
            !self.socks5 && !self.foreground
        }
        #[cfg(target_os = "macos")]
        {
            !self.socks5
        }
    }

    /// Validate the selection and API origin before reading a personal account.
    ///
    /// # Errors
    /// Refuses proxy settings, custom origins and unreadable personal logins.
    #[cfg(any(windows, target_os = "macos"))]
    pub fn for_service(
        self,
        host: &Platform,
        from_stdin: bool,
    ) -> Result<(
        dexgram_core::Selection,
        bool,
        ProtocolChoice,
        dexgram_core::Account,
    )> {
        ensure!(
            self.prefers_service() && self.tunnel.client.is_none() && self.tunnel.port.is_none(),
            "The VPN service only supports system tunnels."
        );
        let selection = self.selection.resolve()?;
        let api = api()?;
        require_builtin(&api)?;
        let protocol = state::protocol(&(host.state_dir)()?, self.tunnel.protocol)?;
        let account = account::resolve(host, &api, from_stdin, account::Prompt::IfMissing)?;
        Ok((selection, self.tunnel.ipv4_only, protocol, account))
    }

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
    #[command(flatten)]
    format: json::Format,
}

impl Status {
    /// Inspect local session state without authentication or network access.
    ///
    /// # Errors
    /// Reports unreadable state and output failures.
    fn run(self, host: &Platform) -> Result<()> {
        self.write(host.foreground_status())
    }

    /// Preserve the same error and exit-code contract for both owners.
    ///
    /// # Errors
    /// Propagates status and output failures after writing any available JSON.
    pub fn write(self, reply: Result<status::Status>) -> Result<()> {
        if let Some(version) = self.format.version() {
            status::write_json_version(reply, version, io::stdout().lock())
        } else {
            let status = reply?;
            status.outcome()?;
            output(status.render())
        }
    }
}

fn require_builtin(api: &HttpTransport) -> Result<()> {
    ensure!(
        api.is_default_origin(),
        "System tunnels require the built-in DexGram API. Unset DEXGRAM_BACKEND_URL."
    );
    Ok(())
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
