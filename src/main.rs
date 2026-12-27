mod cli;
mod control;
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
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};

use cli::{Action, Cli};
use dexgram_vpn::{
    Account, Client, DeviceFingerprint, Event, Mode, Prepared, Selection, ServiceConfig, Storage,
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
    let (opts, mode, run_mode) = match args.action {
        Action::InternalDeviceId => return identity::send_to_parent(),
        Action::InternalAccount { origin } => return Account::send_saved_to_parent(&origin),
        Action::Login { file } => {
            identity::manage_as_caller()?;
            let client = interactive_client()?;
            let storage = if file {
                eprintln!(
                    "The account number will be saved in plain text in config.toml (mode 600)."
                );
                Storage::File
            } else {
                eprintln!("The account number will be saved in the Linux keyring.");
                Storage::Keyring
            };
            client.remember(cli::account_id(args.account_stdin)?, storage)?;
            println!("DexGram account saved. Run dexgram-vpn logout to forget it.");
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
            println!(
                "{}",
                control::request(matches!(args.action, Action::Disconnect))?
            );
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
            let client = Client::from_env()?;
            ensure!(
                client.is_default_origin(),
                "The service only uses the built-in API. Unset DEXGRAM_BACKEND_URL."
            );
            let tunnel = Prepared::new(None, settings.mode, settings.ipv4_only)?;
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
            (opts, mode, RunMode::Check)
        }
        Action::Connect { tunnel: opts, tun } => {
            let mode = if tun {
                Mode::Tun
            } else {
                Mode::Socks(opts.port.unwrap_or(1080))
            };
            (opts, mode, RunMode::Interactive)
        }
    };
    let tunnel = Prepared::new(opts.client.as_deref(), mode, opts.ipv4_only)?;
    if mode == Mode::Tun {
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
    for signal in [SIGINT, SIGTERM, SIGHUP] {
        signal_hook::flag::register(signal, Arc::clone(&stop))?;
    }
    let control = (run_mode != RunMode::Check)
        .then(|| control::Control::start(Arc::clone(&stop)))
        .transpose()?;
    let mut location = String::new();
    let mut readiness = Ok(());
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
                Event::Connected(mode) => {
                    let source = match mode {
                        Mode::Socks(port) => format!("socks5h://127.0.0.1:{port}"),
                        _ => "TUN".into(),
                    };
                    channel.update(format!("Connected to {location} · {source}"));
                    if run_mode == RunMode::Service {
                        readiness = systemd::ready();
                        if readiness.is_err() {
                            stop.store(true, Ordering::Relaxed);
                            return;
                        }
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
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::BrokenPipe)
            {
                return ExitCode::SUCCESS;
            }
            eprintln!("Error — {error:#}");
            if error.is::<systemd::ConfigError>() {
                ExitCode::from(78)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}
