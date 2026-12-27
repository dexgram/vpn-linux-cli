mod cli;
mod control;
mod firewall_cli;
mod identity;
mod systemd;

use std::process::ExitCode;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use anyhow::{Context, Result, ensure};
use clap::Parser;
use rustix::process::{Resource, Rlimit, geteuid, setrlimit};
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM, SIGUSR1};

use cli::{Action, Cli};
use dexgram_vpn::{
    Account, Client, DeviceFingerprint, DnsSettings, Event, Mode, Prepared, Selection,
    ServiceConfig, Storage,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum RunMode {
    Check,
    Interactive,
    Service,
}

fn interactive_client() -> Result<Client> {
    let client = Client::from_env()?;
    if !client.is_default_origin() {
        eprintln!("Using a custom DexGram API at {}", client.origin());
    }
    Ok(client)
}

fn resolve_account(origin: &str, from_stdin: bool) -> Result<Account> {
    if from_stdin {
        return cli::account_id(true);
    }
    if let Some(account) = identity::saved_account(origin)? {
        eprintln!("Using the saved DexGram account.");
        return Ok(account);
    }
    cli::account_id(false)
}

fn report(event: Event<'_>, run_mode: RunMode) {
    match event {
        Event::Connecting(s) => eprintln!(
            "Connecting to {} ({}) via {}:443…",
            s.city, s.country, s.domain
        ),
        Event::Retrying(reason) => {
            eprintln!("TrustTunnel — {reason}. Trying another server in the same country…");
        }
        Event::Gateway { ipv6, result } => {
            let family = if ipv6 { "IPv6" } else { "IPv4" };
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
            if run_mode == RunMode::Interactive {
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
    let (opts, mode, run_mode, tun_settings) = match args.action {
        Action::InternalDeviceId { existing_only } => {
            return identity::send_to_parent(existing_only);
        }
        Action::Firewall { command } => return firewall_cli::manage(command),
        Action::LockdownMode { command } => return firewall_cli::lockdown(command),
        Action::InternalAccount { origin } => return Account::send_saved_to_parent(&origin),
        Action::Login {
            system: true,
            country,
            ..
        } => {
            ServiceConfig::login(
                country.as_deref(),
                || {
                    eprintln!(
                        "The service will store your account number in plain text in {} (root only, mode 600).",
                        ServiceConfig::PATH
                    );
                    cli::account_id(args.account_stdin)
                },
                identity::existing_for_caller,
            )?;
            println!("System profile saved to {}.", ServiceConfig::PATH);
            println!("To connect or apply changes, run 'sudo systemctl restart dexgram-vpn'.");
            return Ok(());
        }
        Action::Login { file, .. } => {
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
            client.remember(cli::account_id(args.account_stdin)?, storage)?;
            println!("Personal account saved. Run 'dexgram-vpn logout' to forget it.");
            return Ok(());
        }
        Action::Logout => {
            identity::manage_as_caller()?;
            if Account::forget()? {
                println!("Saved account removed. Device ID retained.");
            } else {
                println!("No saved account.");
            }
            return Ok(());
        }
        Action::Status | Action::Disconnect => {
            let disconnect = matches!(args.action, Action::Disconnect);
            if let Some(message) = control::request(disconnect)? {
                println!("{message}");
            } else {
                println!("Disconnected.");
                if geteuid().is_root() {
                    if let Ok(Some(label)) = dexgram_vpn::firewall::status() {
                        println!("DexGram firewall rules remain installed (last policy: {label}).");
                    }
                }
            }
            return Ok(());
        }
        Action::Service {
            config,
            check_config,
        } => {
            ensure!(
                !args.account_stdin,
                "Service mode reads account_id from its private file. Remove --account-stdin."
            );
            let settings =
                ServiceConfig::load(&config).with_context(|| systemd::ConfigError(config))?;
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
            return connect(
                client,
                settings.account,
                settings.selection,
                tunnel,
                RunMode::Service,
            );
        }
        Action::List(filters) => {
            let client = interactive_client()?;
            let account = resolve_account(&client.origin(), args.account_stdin)?;
            return Ok(cli::display(&client.list(account, &filters.into())?)?);
        }
        Action::Check(opts) => {
            let mode = Mode::Check(opts.port.unwrap_or(0));
            (opts, mode, RunMode::Check, None)
        }
        Action::Connect {
            tunnel: opts,
            tun,
            no_killswitch,
            block_lan,
            dns,
        } => {
            let (mode, settings) = if tun {
                let policy = firewall_cli::interactive(no_killswitch, block_lan)?;
                (Mode::Tun, Some((policy, DnsSettings { upstreams: dns })))
            } else {
                (Mode::Socks(opts.port.unwrap_or(1080)), None)
            };
            (opts, mode, RunMode::Interactive, settings)
        }
    };
    let mut tunnel = Prepared::new(opts.client.as_deref(), mode, opts.ipv4_only)?;
    if let Some((killswitch, dns)) = tun_settings {
        tunnel = tunnel.with_tun_settings(killswitch, dns)?;
        eprintln!("TUN mode will change system routes and DNS.");
    }
    let client = interactive_client()?;
    let account = resolve_account(&client.origin(), args.account_stdin)?;
    connect(client, account, opts.selection.into(), tunnel, run_mode)
}

fn connect(
    client: Client,
    account: Account,
    selection: Selection,
    tunnel: Prepared,
    run_mode: RunMode,
) -> Result<()> {
    let stop = Arc::new(AtomicBool::new(false));
    let preserve = tunnel.preserve_on_stop();
    for signal in [SIGHUP, SIGUSR1] {
        signal_hook::flag::register(signal, Arc::clone(&preserve))?;
    }
    for signal in [SIGINT, SIGTERM, SIGHUP, SIGUSR1] {
        signal_hook::flag::register(signal, Arc::clone(&stop))?;
    }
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
    let control = (run_mode != RunMode::Check)
        .then(|| control::Control::start(Arc::clone(&stop)))
        .transpose()?;
    let mut location = String::new();
    let mut readiness = Ok(());
    let mut ready = false;
    let mut dns_issue = false;
    let dns = if tunnel.uses_custom_dns() {
        "custom"
    } else {
        "TrustTunnel default"
    };
    let tun_status = |location: &str, issue: bool| {
        let switch = if protection.is_some_and(|p| p.enabled) {
            "on"
        } else {
            "off"
        };
        let warning = if issue {
            " (system DNS setup unconfirmed)"
        } else {
            ""
        };
        format!("Connected to {location} · TUN · system kill switch {switch} · DNS {dns}{warning}")
    };
    let device = if run_mode == RunMode::Service {
        DeviceFingerprint::load_system
    } else {
        identity::for_caller
    };
    client.connect_with_device(account, &selection, tunnel, device, &stop, |event| {
        if let Some(channel) = &control {
            match &event {
                Event::Connecting(s) => {
                    location = format!("{} ({}) · {}", s.city, s.country, s.domain);
                    channel.update(format!("Connecting to {location}…"));
                }
                Event::Verifying(_) => {
                    channel.update(format!("Verifying traffic through {location}…"));
                }
                Event::Recovering => channel.update(format!("Reconnecting to {location}…")),
                Event::DnsWarning => {
                    dns_issue = true;
                    channel.update(tun_status(&location, true));
                }
                Event::Connected(mode) => {
                    channel.update(match mode {
                        Mode::Socks(port) => {
                            format!("Connected to {location} · socks5h://127.0.0.1:{port}")
                        }
                        _ => tun_status(&location, dns_issue),
                    });
                    if run_mode == RunMode::Service && !ready {
                        readiness = systemd::ready();
                        if readiness.is_err() {
                            preserve.store(true, Ordering::Relaxed);
                            stop.store(true, Ordering::Relaxed);
                            return;
                        }
                        ready = true;
                    }
                }
                Event::Checked | Event::Retrying(_) | Event::Gateway { .. } => {}
            }
        }
        report(event, run_mode);
    })?;
    readiness
}

fn main() -> ExitCode {
    let args = Cli::parse();
    let service = matches!(args.action, Action::Service { .. });
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        // A disconnect during startup must not trigger Restart=on-failure.
        Err(error) if service && error.is::<dexgram_vpn::StopRequested>() => ExitCode::SUCCESS,
        Err(error) => {
            if !service
                && error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::BrokenPipe)
            {
                return ExitCode::SUCCESS;
            }
            eprintln!("Error — {error:#}");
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
