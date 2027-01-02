mod cli;
mod control;
mod desktop;
mod firewall_cli;
mod identity;
mod report;
mod status;
mod systemd;

use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
    mpsc,
};

use anyhow::{Context, Result, ensure};
use rustix::process::{Resource, Rlimit, geteuid, setrlimit};
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM, SIGUSR1};

use cli::{Action, Cli, diagnostic, output};
use desktop::Request;
use dexgram_cli_support::{json, parse_cli};
use dexgram_core::{Catalog, Selection};
use dexgram_vpn::{
    Account, Client, DeviceFingerprint, DnsSettings, Event, Mode, Prepared, ProtocolChoice,
    ServiceConfig, Storage,
};
use status::ConnectionStatus;

#[derive(Clone, Copy)]
enum RunMode<'a> {
    Check,
    Interactive {
        switch_socket: Option<&'a std::os::unix::net::UnixListener>,
    },
    Service,
}

fn interactive_client() -> Result<Client> {
    let client = Client::from_env()?;
    if !client.is_default_origin() {
        diagnostic(format_args!(
            "Using a custom DexGram API at {}",
            client.origin()
        ));
    }
    Ok(client)
}

fn system_profile_exists(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        // Even a dangling link is a configured profile. Let the private reader reject it.
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).context("Cannot inspect the system profile."),
    }
}

impl cli::Profile {
    const fn missing_account(&self) -> MissingAccount {
        if self.personal {
            MissingAccount::Prompt
        } else {
            MissingAccount::CheckService
        }
    }

    fn use_system(&self, from_stdin: bool) -> Result<bool> {
        self.choose(
            geteuid().is_root(),
            from_stdin,
            Path::new(ServiceConfig::PATH),
        )
    }

    fn choose(&self, root: bool, from_stdin: bool, path: &Path) -> Result<bool> {
        ensure!(
            !self.system || root,
            "Run this command with sudo to use the system profile."
        );
        ensure!(
            !self.system || !from_stdin,
            "The service uses its own account. Remove --account-stdin."
        );
        if !root || self.personal || from_stdin {
            return Ok(false);
        }
        let configured = system_profile_exists(path)?;
        ensure!(
            !self.system || configured,
            "Run 'sudo dexgram-vpn login --system' first."
        );
        Ok(configured)
    }
}

#[derive(Clone, Copy)]
enum MissingAccount {
    Prompt,
    CheckService,
    RequireLogin,
}

struct PersonalLogin {
    account: Account,
    saved: bool,
    protocol: ProtocolChoice,
}

fn resolve_account(
    origin: &str,
    from_stdin: bool,
    missing: MissingAccount,
) -> Result<PersonalLogin> {
    let profile = identity::personal_profile((!from_stdin).then_some(origin), None)?;
    let protocol = profile.protocol;
    if let Some(account) = profile.account {
        diagnostic("Using the saved DexGram account.");
        return Ok(PersonalLogin {
            account,
            saved: true,
            protocol,
        });
    }
    if from_stdin {
        return Ok(PersonalLogin {
            account: cli::account_id(true)?,
            saved: false,
            protocol,
        });
    }
    if matches!(missing, MissingAccount::RequireLogin) {
        anyhow::bail!(json::NoSavedAccount::Personal);
    }
    if matches!(missing, MissingAccount::CheckService)
        && !geteuid().is_root()
        && Path::new(ServiceConfig::PATH)
            .parent()
            .is_some_and(Path::is_dir)
    {
        anyhow::bail!(
            "No personal account saved. Run this command with sudo to use the system profile, or use 'dexgram-vpn login' for a personal account."
        );
    }
    Ok(PersonalLogin {
        account: cli::account_id(false)?,
        saved: false,
        protocol,
    })
}

fn report(event: &Event<'_>, run_mode: RunMode<'_>, mut out: impl Write) -> io::Result<()> {
    match event {
        // The connection result reports the failure and any cleanup errors.
        Event::Catalog(_) | Event::Failed => {}
        Event::Connecting(s) => diagnostic(format_args!(
            "Connecting to {} ({}) via {}:443…",
            s.city, s.country, s.domain
        )),
        Event::Trying(protocol) => diagnostic(format_args!(
            "Trying {} for the VPN gateway.",
            protocol.name()
        )),
        Event::Transport(protocol) => diagnostic(format_args!(
            "Using {} for the VPN gateway.",
            protocol.name()
        )),
        Event::Retrying(reason) => {
            diagnostic(format_args!(
                "TrustTunnel — {reason}. Trying another server in the same country…"
            ));
        }
        Event::Gateway { ipv6, result } => {
            let family = if *ipv6 { "IPv6" } else { "IPv4" };
            diagnostic(format_args!(
                "Direct {family} TCP check on port 443 — {result}."
            ));
        }
        Event::Verifying(port) => diagnostic(format_args!(
            "TrustTunnel confirmed the connection. Checking /health over SOCKS5 on 127.0.0.1:{port}…"
        )),
        Event::Recovering => diagnostic("TrustTunnel lost the connection. Waiting for recovery…"),
        Event::DnsWarning => diagnostic(
            "Warning — TrustTunnel could not confirm the system DNS settings. Check 'resolvectl status dexgram0'.",
        ),
        Event::Connected(mode) => {
            if let Mode::Socks(port) = mode {
                writeln!(out, "Proxy connected  socks5h://127.0.0.1:{port}")?;
                writeln!(
                    out,
                    "Only applications configured to use this proxy will use the VPN."
                )?;
            } else {
                writeln!(out, "TrustTunnel confirmed the TUN connection.")?;
            }
            if matches!(run_mode, RunMode::Interactive { .. }) {
                writeln!(out, "Press Ctrl+C or run dexgram-vpn disconnect to stop.")?;
            }
        }
        Event::Checked => {
            writeln!(
                out,
                "Check passed. DexGram /health responded through the TrustTunnel proxy."
            )?;
        }
    }
    Ok(())
}

fn announce(event: &Event<'_>, mode: RunMode<'_>, ready: &mut bool, out: impl Write) -> Result<()> {
    if matches!(mode, RunMode::Service) && !*ready && matches!(event, Event::Connected(_)) {
        systemd::ready()?;
        *ready = true;
    }
    let result = report(event, mode, out);
    match mode {
        RunMode::Check => cli::finish_output(result),
        RunMode::Interactive { .. } => result.context("Cannot report the foreground connection."),
        RunMode::Service => {
            // Readiness goes to systemd directly. A closed journal is not a stop request.
            if let Err(error) = result {
                diagnostic(format_args!(
                    "Warning — cannot write service output. {error}"
                ));
            }
            Ok(())
        }
    }
}

fn run(args: Cli) -> Result<()> {
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .context("Cannot disable core dumps.")?;
    let from_stdin = args.account_stdin;
    match args.action {
        Action::InternalDeviceId { existing_only } => identity::send_to_parent(existing_only),
        Action::InternalAccount { origin } => Account::send_saved_to_parent(origin.as_deref()),
        Action::InternalDesktop => desktop::serve(),
        Action::Firewall {
            command: cli::Firewall::Status { json: true },
        } => Request::Firewall {}.run(),
        Action::LockdownMode {
            command: cli::Lockdown::Get { json: true },
        } => Request::Lockdown {}.run(),
        Action::Firewall { command } => firewall_cli::manage(command),
        Action::LockdownMode { command } => firewall_cli::lockdown(command),
        Action::Login {
            system: true,
            country,
            ..
        } => system_login(country.as_deref(), from_stdin),
        Action::Login { file, .. } => personal_login(file, from_stdin),
        Action::Logout => {
            identity::manage_as_caller()?;
            if Account::forget()? {
                output("Saved account removed. Device ID retained.")
            } else {
                output("No saved account.")
            }
        }
        Action::ExitIp { system, json } => dexgram_cli_support::exit_ip::run(json, || {
            if system && !geteuid().is_root() {
                desktop::system_status()
            } else {
                control::structured_status()
            }
        }),
        Action::InspectProfile { profile, json } => {
            ensure!(
                !from_stdin,
                "Profile inspection does not accept --account-stdin."
            );
            if profile.system {
                return Request::Profile { json }.run();
            }
            identity::manage_as_caller()?;
            report::profile(false, json)
        }
        Action::Status {
            system: true,
            format,
        } => Request::Status {
            version: format.version(),
        }
        .run(),
        Action::Status {
            system: false,
            format,
        } => show_connection(format.version()),
        Action::Disconnect { system: true } => Request::Disconnect {}.run(),
        Action::Disconnect { system: false } => show_status(control::disconnect()?),
        Action::Service {
            config,
            check_config,
        } => service(config, check_config, from_stdin),
        Action::List {
            selection,
            profile,
            format,
        } => {
            let version = format.version();
            let selection = match selection.resolve() {
                Ok(selection) => selection,
                Err(error) => return json::report_catalog(Err(error), version),
            };
            if profile.system {
                return Request::List { selection, version }.run();
            }
            json::report_catalog(
                list(&selection, &profile, from_stdin, version.is_some()),
                version,
            )
        }
        Action::Check { selection, tunnel } => check(&selection.resolve()?, &tunnel, from_stdin),
        Action::Connect(opts) => start_connection(opts, from_stdin),
        Action::Json => output(cli::JSON_HELP),
    }
}

fn show_connection(version: Option<json::Version>) -> Result<()> {
    match version {
        Some(version) => dexgram_cli_support::status::write_json_version(
            control::structured_status(),
            version,
            io::stdout().lock(),
        ),
        None => show_status(control::status()?),
    }
}

fn system_login(country: Option<&str>, from_stdin: bool) -> Result<()> {
    ServiceConfig::login(
        country,
        || {
            diagnostic(format_args!(
                "The service will store your account number in plain text in {} (root only, mode 600).",
                ServiceConfig::PATH
            ));
            cli::account_id(from_stdin)
        },
        identity::existing_for_caller,
    )?;
    output(format_args!(
        "System profile saved to {}.",
        ServiceConfig::PATH
    ))?;
    output("To apply this login, run 'sudo systemctl restart dexgram-vpn'.")?;
    output("To change countries later, run 'sudo dexgram-vpn connect AT'.")
}

fn personal_login(file: bool, from_stdin: bool) -> Result<()> {
    identity::manage_as_caller()?;
    let client = interactive_client()?;
    diagnostic(format_args!(
        "Personal profile: {}",
        Account::profile_path()?.display()
    ));
    let storage = if file {
        diagnostic("The profile will store your account number in plain text (mode 600).");
        Storage::File
    } else {
        diagnostic(
            "The Linux keyring will store your account number. The profile stores a reference.",
        );
        Storage::Keyring
    };
    client.remember(cli::account_id(from_stdin)?, storage)?;
    output("Personal account saved. Run 'dexgram-vpn logout' to forget it.")
}

fn show_status(message: Option<String>) -> Result<()> {
    if let Some(message) = message {
        return output(message);
    }
    output("Disconnected.")?;
    if geteuid().is_root() {
        match dexgram_vpn::firewall::status() {
            Ok(Some(label)) => {
                output(format_args!(
                    "DexGram firewall rules remain installed (last policy: {label})."
                ))?;
            }
            Ok(None) => {}
            Err(error) => diagnostic(format_args!(
                "Warning — cannot confirm the firewall status. {error:#}"
            )),
        }
    }
    Ok(())
}

fn service(config: std::path::PathBuf, check_config: bool, from_stdin: bool) -> Result<()> {
    ensure!(
        !from_stdin,
        "Service mode reads account_id from its private file. Remove --account-stdin."
    );
    let settings = ServiceConfig::load(&config).with_context(|| systemd::ConfigError(config))?;
    if check_config {
        return output("Service configuration is valid.");
    }
    ensure!(geteuid().is_root(), "The system service must run as root.");
    let client = Client::for_service()?;
    let mut tunnel = Prepared::new(None, settings.mode, settings.ipv4_only)?;
    tunnel.protocol = settings.protocol;
    if settings.mode == Mode::Tun {
        tunnel = tunnel.with_tun_settings(settings.killswitch, settings.dns)?;
    }
    connect(
        &client,
        settings.account,
        &settings.selection,
        tunnel,
        RunMode::Service,
    )
    .map(drop)
}

fn system_list(selection: &Selection) -> Result<Vec<dexgram_core::Server>> {
    Client::check_service_env()?;
    let config = ServiceConfig::inspect(Path::new(ServiceConfig::PATH))?
        .ok_or(json::NoSavedAccount::System)?;
    if let control::ServiceCatalog::Ready(catalog) = control::system_catalog()? {
        diagnostic("Using the running service's server list. Loads are from connection time.");
        Ok(catalog.matching(selection)?.into_servers())
    } else {
        Client::for_service()?.list(config.account, selection)
    }
}

fn list(
    selection: &Selection,
    profile: &cli::Profile,
    from_stdin: bool,
    json: bool,
) -> Result<Vec<dexgram_core::Server>> {
    if profile.use_system(from_stdin)? {
        system_list(selection)
    } else {
        let client = interactive_client()?;
        let missing = if json {
            MissingAccount::RequireLogin
        } else {
            profile.missing_account()
        };
        let account = if from_stdin {
            cli::account_id(true)?
        } else {
            resolve_account(&client.origin(), false, missing)?.account
        };
        client.list(account, selection)
    }
}

fn check(selection: &Selection, opts: &cli::Tunnel, from_stdin: bool) -> Result<()> {
    let mode = Mode::Check(opts.port.unwrap_or(0));
    let mut tunnel = Prepared::new(opts.client.as_deref(), mode, opts.ipv4_only)?;
    let client = interactive_client()?;
    let login = resolve_account(&client.origin(), from_stdin, MissingAccount::Prompt)?;
    tunnel.protocol = opts.protocol.unwrap_or(login.protocol);
    connect(&client, login.account, selection, tunnel, RunMode::Check).map(drop)
}

fn start_connection(args: cli::Connect, from_stdin: bool) -> Result<()> {
    let cli::Connect {
        destination,
        tunnel: opts,
        profile,
        tun,
        no_killswitch,
        block_lan,
        dns,
    } = args;
    let mut selection = destination.resolve()?;
    let location_only = opts.client.is_none()
        && opts.port.is_none()
        && !opts.ipv4_only
        && !no_killswitch
        && !block_lan
        && dns.is_empty();
    if profile.system || profile.use_system(from_stdin)? {
        ensure!(
            location_only,
            "The service manages its own engine, port, IP, firewall and DNS settings. Edit {} or use --personal.",
            ServiceConfig::PATH
        );
        return Request::Connect {
            selection,
            tun,
            protocol: opts.protocol,
        }
        .run();
    }
    let (mode, tun_settings) = if tun {
        let policy = firewall_cli::interactive(no_killswitch, block_lan)?;
        (Mode::Tun, Some((policy, DnsSettings { upstreams: dns })))
    } else {
        (Mode::Socks(opts.port.unwrap_or(1080)), None)
    };
    if location_only && opts.protocol.is_none() && !from_stdin {
        if let Some(message) = control::switch(&selection, mode == Mode::Tun)? {
            return output(message);
        }
    }
    let prepare = || -> Result<Prepared> {
        let mut tunnel = Prepared::new(opts.client.as_deref(), mode, opts.ipv4_only)?;
        if let Some((killswitch, dns)) = &tun_settings {
            tunnel = tunnel.with_tun_settings(*killswitch, dns.clone())?;
            diagnostic("TUN mode will change system routes and DNS.");
        }
        Ok(tunnel)
    };
    let mut tunnel = prepare()?;
    let client = interactive_client()?;
    let login = resolve_account(&client.origin(), from_stdin, profile.missing_account())?;
    let protocol = opts.protocol.unwrap_or(login.protocol);
    tunnel.protocol = protocol;
    let mut account = login.account;
    let socket = login.saved.then(control::bind).transpose()?;
    let run_mode = RunMode::Interactive {
        switch_socket: socket.as_ref(),
    };
    while let Some(next) = connect(&client, account, &selection, tunnel, run_mode)? {
        (account, selection) = next;
        tunnel = prepare()?;
        tunnel.protocol = protocol;
    }
    Ok(())
}

// Each foreground switch installs a fresh stop flag. Retire the old handlers
// once its engine and control worker have stopped.
struct Signals(Vec<signal_hook::SigId>);

impl Signals {
    fn install(stop: &Arc<AtomicBool>, preserve: &Arc<AtomicBool>) -> Result<Self> {
        let mut signals = Self(Vec::new());
        for signal in [SIGHUP, SIGUSR1] {
            signals
                .0
                .push(signal_hook::flag::register(signal, Arc::clone(preserve))?);
        }
        for signal in [SIGINT, SIGTERM, SIGHUP, SIGUSR1] {
            signals
                .0
                .push(signal_hook::flag::register(signal, Arc::clone(stop))?);
        }
        Ok(signals)
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        for id in self.0.drain(..) {
            signal_hook::low_level::unregister(id);
        }
    }
}

// A switch only ends the current engine. A disconnect ends the entire
// foreground session, including any destination that was already queued.
#[derive(Clone, Default)]
struct SessionShutdown {
    stop: Arc<AtomicBool>,
    handoff: Option<Arc<AtomicBool>>,
}

impl SessionShutdown {
    fn switching(&self) -> bool {
        self.handoff
            .as_ref()
            .is_some_and(|request| request.load(Ordering::Acquire))
    }

    fn stopping(&self) -> bool {
        self.stop.load(Ordering::Acquire) || self.switching()
    }

    fn next_destination(
        &self,
        queued: &mpsc::Receiver<(Account, Selection)>,
    ) -> Result<Option<(Account, Selection)>> {
        if self.stop.load(Ordering::Acquire) || !self.switching() {
            return Ok(None);
        }
        let next = queued
            .try_recv()
            .context("Missing verified destination for the switch.")?;
        Ok(Some(next))
    }
}

struct ForegroundSwitch {
    tun: bool,
    status: Arc<Mutex<ConnectionStatus>>,
    stop: Arc<AtomicBool>,
    handoff: Arc<AtomicBool>,
    next: mpsc::SyncSender<(Account, Selection)>,
}

impl ForegroundSwitch {
    fn status(&self) -> Result<std::sync::MutexGuard<'_, ConnectionStatus>> {
        self.status
            .lock()
            .map_err(|_| anyhow::anyhow!("Status unavailable."))
    }

    fn handler(self, catalog: Arc<OnceLock<Catalog>>, origin: String) -> control::SwitchHandler {
        Arc::new(move |destination, tun| {
            self.request(destination, tun, |selection| {
                catalog
                    .get()
                    .context("Waiting for the server list.")?
                    .check(selection)?;
                identity::personal_profile(Some(&origin), Some(&self.stop))?
                    .account
                    .context("No saved personal account. Run 'dexgram-vpn login' first.")
            })
        })
    }

    fn request(
        &self,
        destination: Selection,
        require_tun: bool,
        verify: impl FnOnce(&Selection) -> Result<Account>,
    ) -> Result<()> {
        ensure!(
            !require_tun || self.tun,
            "The active connection is a SOCKS proxy. Disconnect it before starting TUN."
        );
        ensure!(
            self.status()?.connected(),
            "Switching destinations requires a confirmed connection. Run 'dexgram-vpn status'."
        );
        let account = verify(&destination)?;
        // Keep the recheck and commit together. The keyring lookup above
        // must never hold the status lock.
        let status = self.status()?;
        ensure!(
            status.connected()
                && !self.stop.load(Ordering::Acquire)
                && !self.handoff.load(Ordering::Acquire),
            "The current connection changed or is closing. Run 'dexgram-vpn status'."
        );
        self.next
            .try_send((account, destination))
            .map_err(|err| match err {
                mpsc::TrySendError::Full(_) => {
                    anyhow::anyhow!("A connection change is already in progress.")
                }
                mpsc::TrySendError::Disconnected(_) => {
                    anyhow::anyhow!("The connection has closed.")
                }
            })?;
        // Publish the destination before releasing the snapshot to readers.
        self.handoff.store(true, Ordering::Release);
        drop(status);
        Ok(())
    }
}

fn connect(
    client: &Client,
    account: Account,
    selection: &Selection,
    mut tunnel: Prepared,
    run_mode: RunMode<'_>,
) -> Result<Option<(Account, Selection)>> {
    let mut shutdown = SessionShutdown::default();
    let stop = &shutdown.stop;
    let preserve = tunnel.preserve_on_stop();
    let _signals = Signals::install(stop, &preserve)?;
    let protection = tunnel.protection();
    if let Some(policy) = protection {
        if policy.enabled {
            diagnostic(
                "Enabling system kill switch. On failure, reconnect or run 'sudo dexgram-vpn firewall release'.",
            );
        } else {
            diagnostic(
                "Warning — the system kill switch is disabled. Your public IP and DNS traffic may be exposed.",
            );
        }
    }
    let (send, receive) = mpsc::sync_channel(1);
    let status = Arc::new(Mutex::new(ConnectionStatus::new(
        protection,
        tunnel.uses_custom_dns(),
    )));
    let catalog = Arc::new(OnceLock::<Catalog>::new());
    let control = match run_mode {
        RunMode::Check => None,
        RunMode::Service => Some(control::Control::start(
            shutdown.clone(),
            status,
            None,
            Some(Arc::clone(&catalog)),
        )?),
        RunMode::Interactive { switch_socket } => {
            let switch = switch_socket.map(|socket| {
                let handoff = tunnel.handoff_request();
                shutdown.handoff = Some(Arc::clone(&handoff));
                let handler = ForegroundSwitch {
                    tun: protection.is_some(),
                    status: Arc::clone(&status),
                    stop: Arc::clone(stop),
                    handoff,
                    next: send,
                }
                .handler(Arc::clone(&catalog), client.origin());
                (socket, handler)
            });
            Some(control::Control::start(
                shutdown.clone(),
                status,
                switch,
                None,
            )?)
        }
    };
    let mut ready = false;
    let mut notification = Ok(());
    let device = if matches!(run_mode, RunMode::Service) {
        DeviceFingerprint::load_system
    } else {
        identity::for_caller
    };
    let result = client.connect_with_device(account, selection, tunnel, device, stop, |event| {
        if let Some(channel) = &control {
            if let Event::Catalog(servers) = event {
                catalog.get_or_init(|| servers);
                return;
            }
            channel.update(&event);
        }
        if let Err(error) = announce(&event, run_mode, &mut ready, io::stdout()) {
            // Unwind through normal engine and firewall cleanup. Losing the
            // foreground reader is not a deliberate request to reopen traffic.
            notification = Err(error);
            preserve.store(true, Ordering::Release);
            stop.store(true, Ordering::Release);
        }
    });
    // Join the control worker before deciding whether an accepted disconnect
    // cancelled the next destination.
    drop(control);
    if let Err(error) = notification {
        if let Err(shutdown) = result {
            return Err(error.context(format!("Connection shutdown failed. {shutdown:#}")));
        }
        if protection.is_some_and(|policy| policy.enabled) {
            return Err(error.context("Internet blocked by the kill switch. Reconnect or check 'sudo dexgram-vpn firewall status'."));
        }
        return Err(error);
    }
    result?;
    shutdown.next_destination(&receive)
}

fn main() -> ExitCode {
    let args: Cli = parse_cli();
    let service = matches!(args.action, Action::Service { .. });
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        // A disconnect during startup must not trigger Restart=on-failure.
        Err(error) if service && error.is::<dexgram_vpn::StopRequested>() => ExitCode::SUCCESS,
        Err(error) => {
            diagnostic(format_args!(
                "Error — {error:#}{}",
                cli::server_list_hint(&error)
            ));
            if error.is::<systemd::ConfigError>() {
                ExitCode::from(78)
            } else if service && error.is::<dexgram_vpn::AccountRejected>() {
                ExitCode::from(77)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lost_foreground_reader_is_an_error_for_both_persistent_modes() {
        for mode in [Mode::Tun, Mode::Socks(1080)] {
            let (reader, writer) = io::pipe().unwrap();
            drop(reader);
            let error = announce(
                &Event::Connected(mode),
                RunMode::Interactive {
                    switch_socket: None,
                },
                &mut false,
                writer,
            )
            .unwrap_err();
            assert_eq!(
                error.downcast_ref::<io::Error>().unwrap().kind(),
                io::ErrorKind::BrokenPipe
            );
        }
    }

    #[test]
    fn only_root_automatically_uses_an_existing_system_profile() {
        let configured = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let missing = configured.with_file_name("nonexistent-dexgram-test-profile.toml");
        let automatic = cli::Profile::default();
        let personal = cli::Profile {
            personal: true,
            ..Default::default()
        };
        let system = cli::Profile {
            system: true,
            ..Default::default()
        };
        assert!(automatic.choose(true, false, &configured).unwrap());
        assert!(!automatic.choose(false, false, &configured).unwrap());
        assert!(!automatic.choose(true, true, &configured).unwrap());
        assert!(!automatic.choose(true, false, &missing).unwrap());
        assert!(!personal.choose(true, false, &configured).unwrap());
        assert!(system.choose(true, false, &configured).unwrap());
        assert!(system.choose(true, false, &missing).is_err());
        assert!(system.choose(false, false, &configured).is_err());
        assert!(system.choose(true, true, &configured).is_err());
    }

    #[test]
    fn a_dangling_system_profile_is_not_a_missing_personal_profile() {
        let id = std::fs::read_to_string("/proc/sys/kernel/random/uuid").unwrap();
        let link = std::env::temp_dir().join(format!("dexgram-profile-{}", id.trim()));
        std::os::unix::fs::symlink("missing/config.toml", &link).unwrap();
        let result = cli::Profile::default().choose(true, false, &link);
        std::fs::remove_file(link).unwrap();
        assert!(result.unwrap());
    }

    fn mark_connected(change: &ForegroundSwitch) {
        let servers = Catalog::from_snapshot(
            br#"[{"country":"AT","city":"Vienna","domain":"at.test","ipv4":"192.0.2.1"}]"#,
        )
        .unwrap()
        .into_servers();
        let mut status = change.status.lock().unwrap();
        status.observe(&Event::Connecting(&servers[0]));
        let mode = if change.tun {
            Mode::Tun
        } else {
            Mode::Socks(1080)
        };
        status.observe(&Event::Connected(mode));
    }

    #[test]
    fn a_foreground_handoff_verifies_before_stopping_and_preserves_protection() -> Result<()> {
        let (send, receive) = mpsc::sync_channel(1);
        let change = ForegroundSwitch {
            tun: true,
            status: Arc::default(),
            stop: Arc::default(),
            handoff: Arc::default(),
            next: send,
        };
        let target = || Selection {
            country: Some("AT".into()),
            ..Default::default()
        };
        assert!(change.request(target(), true, |_| unreachable!()).is_err());
        mark_connected(&change);
        assert!(
            change
                .request(target(), true, |_| anyhow::bail!("no matching server"))
                .is_err()
        );
        assert!(!change.stop.load(Ordering::Acquire));
        assert!(!change.handoff.load(Ordering::Acquire));
        assert!(receive.try_recv().is_err());
        change.request(target(), false, |requested| {
            assert!(*requested == target());
            Account::parse("0123456789012345")
        })?;
        assert!(!change.stop.load(Ordering::Acquire));
        assert!(change.handoff.load(Ordering::Acquire));
        let shutdown = SessionShutdown {
            stop: Arc::clone(&change.stop),
            handoff: Some(Arc::clone(&change.handoff)),
        };
        drop(change);
        let (_, selected) = shutdown
            .next_destination(&receive)?
            .context("Switch was lost.")?;
        assert!(selected == target());
        assert!(shutdown.next_destination(&receive).is_err());
        Ok(())
    }

    #[test]
    fn recovery_or_failure_during_account_lookup_cancels_the_switch() {
        let (send, receive) = mpsc::sync_channel(1);
        let change = ForegroundSwitch {
            tun: false,
            status: Arc::default(),
            stop: Arc::default(),
            handoff: Arc::default(),
            next: send,
        };
        for event in [Event::Recovering, Event::Failed] {
            mark_connected(&change);
            let target = || Selection {
                country: Some("AT".into()),
                ..Default::default()
            };
            let result = change.request(target(), false, |_| {
                change.status.try_lock().unwrap().observe(&event);
                Account::parse("0123456789012345")
            });
            assert!(result.is_err());
            assert!(change.request(target(), false, |_| unreachable!()).is_err());
            assert!(!change.stop.load(Ordering::Acquire));
            assert!(!change.handoff.load(Ordering::Acquire));
            assert!(receive.try_recv().is_err());
        }
    }

    #[test]
    fn switching_cannot_change_modes_or_override_a_disconnect() {
        let (send, receive) = mpsc::sync_channel(1);
        let change = ForegroundSwitch {
            tun: false,
            status: Arc::default(),
            stop: Arc::default(),
            handoff: Arc::default(),
            next: send,
        };
        mark_connected(&change);
        let target = || Selection {
            server: Some("vienna.test".into()),
            ..Default::default()
        };
        assert!(change.request(target(), true, |_| unreachable!()).is_err());
        assert!(
            change
                .request(target(), false, |_| {
                    change.stop.store(true, Ordering::Release);
                    Account::parse("0123456789012345")
                })
                .is_err()
        );
        assert!(!change.handoff.load(Ordering::Acquire));
        assert!(receive.try_recv().is_err());
    }
}
