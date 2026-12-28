mod cli;
mod control;
mod firewall_cli;
mod identity;
mod systemd;

use std::path::Path;
use std::process::ExitCode;
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicBool, Ordering},
    mpsc,
};

use anyhow::{Context, Result, ensure};
use clap::Parser;
use rustix::process::{Resource, Rlimit, geteuid, setrlimit};
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM, SIGUSR1};

use cli::{Action, Cli};
use dexgram_core::{Catalog, Selection};
use dexgram_vpn::{
    Account, Client, DeviceFingerprint, DnsSettings, Event, Mode, Prepared, ServiceConfig, Storage,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum RunMode {
    Check,
    Interactive { saved: bool },
    Service,
}

fn interactive_client() -> Result<Client> {
    let client = Client::from_env()?;
    if !client.is_default_origin() {
        eprintln!("Using a custom DexGram API at {}", client.origin());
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

fn resolve_account(
    origin: &str,
    from_stdin: bool,
    allow_service_hint: bool,
) -> Result<(Account, bool)> {
    if from_stdin {
        return Ok((cli::account_id(true)?, false));
    }
    if let Some(account) = identity::saved_account(origin)? {
        eprintln!("Using the saved DexGram account.");
        return Ok((account, true));
    }
    if allow_service_hint
        && !geteuid().is_root()
        && Path::new(ServiceConfig::PATH)
            .parent()
            .is_some_and(Path::is_dir)
    {
        anyhow::bail!(
            "No personal account saved. Run this command with sudo to use the system profile, or use 'dexgram-vpn login' for a personal account."
        );
    }
    Ok((cli::account_id(false)?, false))
}

fn report(event: &Event<'_>, run_mode: RunMode) {
    match event {
        Event::Catalog(_) => {}
        Event::Connecting(s) => eprintln!(
            "Connecting to {} ({}) via {}:443…",
            s.city, s.country, s.domain
        ),
        Event::Retrying(reason) => {
            eprintln!("TrustTunnel — {reason}. Trying another server in the same country…");
        }
        Event::Gateway { ipv6, result } => {
            let family = if *ipv6 { "IPv6" } else { "IPv4" };
            eprintln!("Direct {family} TCP check on port 443 — {result}.");
        }
        Event::Verifying(port) => eprintln!(
            "TrustTunnel confirmed the connection. Checking /health over SOCKS5 on 127.0.0.1:{port}…"
        ),
        Event::Recovering => eprintln!("TrustTunnel lost the connection. Waiting for recovery…"),
        Event::DnsWarning => eprintln!(
            "Warning — TrustTunnel could not confirm the system DNS settings. Check 'resolvectl status dexgram0'."
        ),
        Event::Connected(mode) => {
            if let Mode::Socks(port) = mode {
                println!("Proxy connected  socks5h://127.0.0.1:{port}");
                println!("Only applications configured to use this proxy will use the VPN.");
            } else {
                println!("TrustTunnel confirmed the TUN connection.");
            }
            if matches!(run_mode, RunMode::Interactive { .. }) {
                println!("Press Ctrl+C or run dexgram-vpn disconnect to stop.");
            }
        }
        Event::Checked => {
            println!("Check passed. DexGram /health responded through the TrustTunnel proxy.")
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
        Action::InternalAccount { origin } => Account::send_saved_to_parent(&origin),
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
                println!("Saved account removed. Device ID retained.");
            } else {
                println!("No saved account.");
            }
            Ok(())
        }
        Action::Status => control::status().map(show_status),
        Action::Disconnect => control::disconnect().map(show_status),
        Action::Service {
            config,
            check_config,
        } => service(config, check_config, from_stdin),
        Action::List { selection, profile } => list(&selection.resolve()?, &profile, from_stdin),
        Action::Check { selection, tunnel } => check(&selection.resolve()?, &tunnel, from_stdin),
        Action::Connect(opts) => start_connection(opts, from_stdin),
    }
}

fn system_login(country: Option<&str>, from_stdin: bool) -> Result<()> {
    ServiceConfig::login(
        country,
        || {
            eprintln!(
                "The service will store your account number in plain text in {} (root only, mode 600).",
                ServiceConfig::PATH
            );
            cli::account_id(from_stdin)
        },
        identity::existing_for_caller,
    )?;
    println!("System profile saved to {}.", ServiceConfig::PATH);
    println!("To apply this login, run 'sudo systemctl restart dexgram-vpn'.");
    println!("To change countries later, run 'sudo dexgram-vpn connect AT'.");
    Ok(())
}

fn personal_login(file: bool, from_stdin: bool) -> Result<()> {
    identity::manage_as_caller()?;
    let client = interactive_client()?;
    eprintln!("Personal profile: {}", Account::profile_path()?.display());
    let storage = if file {
        eprintln!("The profile will store your account number in plain text (mode 600).");
        Storage::File
    } else {
        eprintln!(
            "The Linux keyring will store your account number. The profile stores a reference."
        );
        Storage::Keyring
    };
    client.remember(cli::account_id(from_stdin)?, storage)?;
    println!("Personal account saved. Run 'dexgram-vpn logout' to forget it.");
    Ok(())
}

fn show_status(message: Option<String>) {
    if let Some(message) = message {
        println!("{message}");
        return;
    }
    println!("Disconnected.");
    if geteuid().is_root() {
        match dexgram_vpn::firewall::status() {
            Ok(Some(label)) => {
                println!("DexGram firewall rules remain installed (last policy: {label}).")
            }
            Ok(None) => {}
            Err(error) => eprintln!("Warning — cannot confirm the firewall status. {error:#}"),
        }
    }
}

fn service(config: std::path::PathBuf, check_config: bool, from_stdin: bool) -> Result<()> {
    ensure!(
        !from_stdin,
        "Service mode reads account_id from its private file. Remove --account-stdin."
    );
    let settings = ServiceConfig::load(&config).with_context(|| systemd::ConfigError(config))?;
    if check_config {
        println!("Service configuration is valid.");
        return Ok(());
    }
    ensure!(geteuid().is_root(), "The system service must run as root.");
    let client = Client::for_service()?;
    let mut tunnel = Prepared::new(None, settings.mode, settings.ipv4_only)?;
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

fn list(selection: &Selection, profile: &cli::Profile, from_stdin: bool) -> Result<()> {
    let servers = if profile.use_system(from_stdin)? {
        Client::check_service_env()?;
        let config = ServiceConfig::load(Path::new(ServiceConfig::PATH))?;
        if let control::ServiceCatalog::Ready(catalog) = control::system_catalog()? {
            eprintln!("Using the running service's server list. Loads are from connection time.");
            catalog.matching(selection)?.into_servers()
        } else {
            Client::for_service()?.list(config.account, selection)?
        }
    } else {
        let client = interactive_client()?;
        let (account, _) = resolve_account(&client.origin(), from_stdin, !profile.personal)?;
        client.list(account, selection)?
    };
    match cli::display(&servers) {
        // A pipe such as "list | head" can close after the first few rows.
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        result => Ok(result?),
    }
}

fn check(selection: &Selection, opts: &cli::Tunnel, from_stdin: bool) -> Result<()> {
    let mode = Mode::Check(opts.port.unwrap_or(0));
    let tunnel = Prepared::new(opts.client.as_deref(), mode, opts.ipv4_only)?;
    let client = interactive_client()?;
    let (account, _) = resolve_account(&client.origin(), from_stdin, false)?;
    connect(&client, account, selection, tunnel, RunMode::Check).map(drop)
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
    if profile.use_system(from_stdin)? {
        ensure!(
            location_only,
            "The service manages its own engine, port, IP, firewall and DNS settings. Edit {} or use --personal.",
            ServiceConfig::PATH
        );
        return systemd::connect(&selection, tun);
    }
    let (mode, tun_settings) = if tun {
        let policy = firewall_cli::interactive(no_killswitch, block_lan)?;
        (Mode::Tun, Some((policy, DnsSettings { upstreams: dns })))
    } else {
        (Mode::Socks(opts.port.unwrap_or(1080)), None)
    };
    if location_only && !from_stdin {
        if let Some(message) = control::switch(&selection, mode == Mode::Tun)? {
            println!("{message}");
            return Ok(());
        }
    }
    let prepare = || -> Result<Prepared> {
        let mut tunnel = Prepared::new(opts.client.as_deref(), mode, opts.ipv4_only)?;
        if let Some((killswitch, dns)) = &tun_settings {
            tunnel = tunnel.with_tun_settings(*killswitch, dns.clone())?;
            eprintln!("TUN mode will change system routes and DNS.");
        }
        Ok(tunnel)
    };
    let mut tunnel = prepare()?;
    let client = interactive_client()?;
    let (mut account, saved) = resolve_account(&client.origin(), from_stdin, !profile.personal)?;
    let run_mode = RunMode::Interactive { saved };
    while let Some(next) = connect(&client, account, &selection, tunnel, run_mode)? {
        (account, selection) = next;
        tunnel = prepare()?;
    }
    Ok(())
}

// Each foreground switch installs a fresh stop flag. Retire the old handlers
// once its engine and control socket have closed.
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

struct ForegroundSwitch {
    tun: bool,
    online: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    preserve: Arc<AtomicBool>,
    next: mpsc::Sender<(Account, Selection)>,
}

impl ForegroundSwitch {
    fn handler(self, catalog: Arc<OnceLock<Catalog>>, origin: String) -> control::SwitchHandler {
        Arc::new(move |destination, tun| {
            self.request(destination, tun, |selection| {
                catalog
                    .get()
                    .context("Waiting for the server list.")?
                    .check(selection)?;
                identity::saved_account(&origin)?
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
            self.online.load(Ordering::Acquire),
            "Wait for the current connection to finish starting."
        );
        let account = verify(&destination)?;
        ensure!(
            self.online.load(Ordering::Acquire) && !self.stop.load(Ordering::Acquire),
            "The current connection is closing."
        );
        self.next
            .send((account, destination))
            .map_err(|_| anyhow::anyhow!("The connection has closed."))?;
        // Publish the handoff before waking the engine's shutdown path.
        self.preserve.store(true, Ordering::Release);
        self.stop.store(true, Ordering::Release);
        Ok(())
    }
}

struct ConnectionStatus {
    location: String,
    protected_tun: bool,
    dns: &'static str,
    dns_issue: bool,
}

impl ConnectionStatus {
    fn tun(&self) -> String {
        let switch = if self.protected_tun { "on" } else { "off" };
        let warning = if self.dns_issue {
            " (system DNS setup unconfirmed)"
        } else {
            ""
        };
        format!(
            "Connected to {} · TUN · system kill switch {switch} · DNS {}{warning}",
            self.location, self.dns
        )
    }

    fn update(&mut self, channel: &control::Control, online: &AtomicBool, event: &Event<'_>) {
        match event {
            Event::Connecting(s) => {
                self.location = format!("{} ({}) · {}", s.city, s.country, s.domain);
                channel.update(format!("Connecting to {}…", self.location));
            }
            Event::Verifying(_) => {
                channel.update(format!("Verifying traffic through {}…", self.location));
            }
            Event::Recovering => {
                online.store(false, Ordering::Release);
                channel.update(format!("Reconnecting to {}…", self.location));
            }
            Event::DnsWarning => {
                self.dns_issue = true;
                channel.update_connection(self.tun(), self.protected_tun);
            }
            Event::Connected(mode) => {
                let status = match mode {
                    Mode::Socks(port) => format!(
                        "Connected to {} · socks5h://127.0.0.1:{port}",
                        self.location
                    ),
                    Mode::Tun => self.tun(),
                    Mode::Check(_) => return,
                };
                online.store(true, Ordering::Release);
                channel.update_connection(status, self.protected_tun);
            }
            Event::Catalog(_) | Event::Checked | Event::Retrying(_) | Event::Gateway { .. } => {}
        }
    }
}

fn connect(
    client: &Client,
    account: Account,
    selection: &Selection,
    tunnel: Prepared,
    run_mode: RunMode,
) -> Result<Option<(Account, Selection)>> {
    let stop = Arc::new(AtomicBool::new(false));
    let preserve = tunnel.preserve_on_stop();
    let _signals = Signals::install(&stop, &preserve)?;
    let protection = tunnel.protection();
    if let Some(policy) = protection {
        if policy.enabled {
            eprintln!(
                "Enabling system kill switch. On failure, reconnect or run 'sudo dexgram-vpn firewall release'."
            );
        } else {
            eprintln!(
                "Warning — the system kill switch is disabled. Your public IP and DNS traffic may be exposed."
            );
        }
    }
    let (send, receive) = mpsc::channel();
    let online = Arc::new(AtomicBool::new(false));
    let catalog = Arc::new(OnceLock::<Catalog>::new());
    let switch = matches!(run_mode, RunMode::Interactive { saved: true }).then(|| {
        ForegroundSwitch {
            tun: protection.is_some(),
            online: Arc::clone(&online),
            stop: Arc::clone(&stop),
            preserve: Arc::clone(&preserve),
            next: send,
        }
        .handler(Arc::clone(&catalog), client.origin())
    });
    let shared_catalog = (run_mode == RunMode::Service).then(|| Arc::clone(&catalog));
    let control = (run_mode != RunMode::Check)
        .then(|| control::Control::start(Arc::clone(&stop), switch, shared_catalog))
        .transpose()?;
    let mut status = ConnectionStatus {
        location: String::new(),
        protected_tun: protection.is_some_and(|p| p.enabled),
        dns: if tunnel.uses_custom_dns() {
            "custom"
        } else {
            "TrustTunnel default"
        },
        dns_issue: false,
    };
    let mut readiness = None;
    let device = if run_mode == RunMode::Service {
        DeviceFingerprint::load_system
    } else {
        identity::for_caller
    };
    client.connect_with_device(account, selection, tunnel, device, &stop, |event| {
        if let Some(channel) = &control {
            if let Event::Catalog(servers) = event {
                catalog.get_or_init(|| servers);
                return;
            }
            status.update(channel, &online, &event);
            if run_mode == RunMode::Service
                && matches!(event, Event::Connected(_))
                && readiness.get_or_insert_with(systemd::ready).is_err()
            {
                preserve.store(true, Ordering::Release);
                stop.store(true, Ordering::Release);
                return;
            }
        }
        report(&event, run_mode);
    })?;
    readiness.transpose()?;
    // Both an unused sender and a closed channel mean no handoff.
    Ok(receive.try_recv().ok())
}

fn main() -> ExitCode {
    let args = Cli::parse();
    let service = matches!(args.action, Action::Service { .. });
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        // A disconnect during startup must not trigger Restart=on-failure.
        Err(error) if service && error.is::<dexgram_vpn::StopRequested>() => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error — {error:#}{}", cli::server_list_hint(&error));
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

    #[test]
    fn a_foreground_handoff_verifies_before_stopping_and_preserves_protection() {
        let (send, receive) = mpsc::channel();
        let change = ForegroundSwitch {
            tun: true,
            online: Arc::default(),
            stop: Arc::default(),
            preserve: Arc::default(),
            next: send,
        };
        let target = || Selection {
            country: Some("AT".into()),
            ..Default::default()
        };
        assert!(change.request(target(), true, |_| unreachable!()).is_err());
        change.online.store(true, Ordering::Release);
        assert!(
            change
                .request(target(), true, |_| anyhow::bail!("no matching server"))
                .is_err()
        );
        assert!(!change.stop.load(Ordering::Acquire));
        assert!(!change.preserve.load(Ordering::Acquire));
        assert!(receive.try_recv().is_err());
        change
            .request(target(), false, |requested| {
                assert!(*requested == target());
                Account::parse("0123456789012345")
            })
            .unwrap();
        assert!(change.stop.load(Ordering::Acquire));
        assert!(change.preserve.load(Ordering::Acquire));
        assert!(receive.try_recv().unwrap().1 == target());
    }

    #[test]
    fn switching_cannot_change_modes_or_override_a_disconnect() {
        let (send, receive) = mpsc::channel();
        let change = ForegroundSwitch {
            tun: false,
            online: Arc::new(AtomicBool::new(true)),
            stop: Arc::default(),
            preserve: Arc::default(),
            next: send,
        };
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
        assert!(!change.preserve.load(Ordering::Acquire));
        assert!(receive.try_recv().is_err());
    }
}
