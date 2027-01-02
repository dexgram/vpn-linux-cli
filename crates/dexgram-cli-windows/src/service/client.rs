//! Select the service or the personal foreground process for this command.
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use dexgram_cli_support::foreground::Action;
use dexgram_cli_support::status::Status;
use dexgram_cli_support::{diagnostic, output};
use windows_service::service::{Service, ServiceState};

use super::{PREVIOUS_FAILURE, host, manager, pipe, protocol::Request};
use crate::{CommandLine, HOST};

fn query(service: &Service) -> Result<Status> {
    pipe::connect(service)?.query(Request::Status)
}

fn require_idle(service: &Service) -> Result<()> {
    let current = query(service)?;
    ensure!(!current.is_unavailable(), "{PREVIOUS_FAILURE}");
    ensure!(
        current.is_disconnected(),
        "A service tunnel is active. Run 'dexgram-vpn disconnect' first."
    );
    Ok(())
}

pub(crate) fn check_service_idle() -> Result<()> {
    if let Some(service) = manager::installed()?
        && service.query_status()?.current_state != ServiceState::Stopped
    {
        require_idle(&service)?;
    }
    Ok(())
}

fn status() -> Result<Status> {
    let local = HOST.foreground_status()?;
    if !local.is_disconnected() {
        return Ok(local);
    }
    let Some(service) = manager::installed()? else {
        return Ok(local);
    };
    manager::running(&service)?;
    query(&service)
}

fn disconnect() -> Result<()> {
    let local = HOST.disconnect_foreground()?;
    if !local.is_disconnected() {
        return output(local.render());
    }
    let Some(service) = manager::installed()? else {
        return output(local.render());
    };
    manager::running(&service)?;
    let mut snapshot = pipe::connect(&service)?.query(Request::Disconnect)?;
    let deadline = Instant::now() + manager::STOP_LIMIT;
    while snapshot.is_stopping() {
        ensure!(
            Instant::now() < deadline,
            "The service is still stopping the tunnel. Check 'dexgram-vpn status'."
        );
        thread::sleep(Duration::from_millis(150));
        snapshot = query(&service)?;
    }
    ensure!(
        snapshot.is_disconnected(),
        "VPN shutdown unconfirmed. Check 'dexgram-vpn status'."
    );
    output(snapshot.render())
}

fn native(action: Action, account_stdin: bool) -> Result<()> {
    match action {
        Action::ExitIp { json } => dexgram_cli_support::exit_ip::run(json, status),
        Action::Status(args) => args.write(status()),
        Action::Disconnect => disconnect(),
        Action::Connect(args) if args.prefers_service() => {
            let Some(service) = manager::installed()? else {
                return Action::Connect(args).run(&HOST, account_stdin);
            };
            manager::running(&service)?;
            ensure!(
                HOST.foreground_status()?.is_disconnected(),
                "A foreground session is running. Use status or disconnect first."
            );
            require_idle(&service)?;
            let (selection, ipv4_only, protocol, account) =
                args.for_service(&HOST, account_stdin)?;
            let device = HOST.reserve_service_device()?;
            diagnostic(
                "Starting Wintun through the Windows service. System routes and DNS will change.",
            );
            let connected = pipe::connect(&service)?
                .connect(selection, ipv4_only, protocol, account, device)
                .context("Cannot start the VPN through the Windows service.")?;
            output(connected.render())?;
            output("You can close PowerShell. Run 'dexgram-vpn disconnect' to stop the VPN.")
        }
        other => other.run(&HOST, account_stdin),
    }
}

pub(crate) fn run(command: CommandLine, account_stdin: bool) -> Result<()> {
    match command {
        CommandLine::Native(action) => native(action, account_stdin),
        CommandLine::Service(action) => {
            ensure!(
                !account_stdin,
                "Service management does not accept an account."
            );
            manager::manage(action)
        }
        CommandLine::ServiceHost { owner } => host::dispatch(owner),
    }
}
