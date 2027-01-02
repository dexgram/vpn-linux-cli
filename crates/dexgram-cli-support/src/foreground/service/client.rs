//! One foreground session takes precedence over a managed system tunnel.
use std::thread;
use std::time::{Duration, Instant};

use super::protocol::{Channel, Intent, Messages, Request};
use crate::foreground::{Action, Platform};
use crate::status::Status;
use crate::{diagnostic, output};
use anyhow::{Context, Result, ensure};

// Includes the in-flight API requests and orderly engine teardown.
pub const STOP_LIMIT: Duration = Duration::from_secs(90);

/// The OS implementation checks the installation and authenticates each
/// connection before an account can reach the channel.
pub trait Service: Sized {
    type Transport: Messages;

    /// # Errors
    /// Only an absent installation yields `None`. Reject untrusted or unreadable files.
    fn installed() -> Result<Option<Self>>;

    /// # Errors
    /// Rejects an unavailable service or an unauthenticated local peer.
    fn channel(&self) -> Result<Channel<Self::Transport>>;

    /// # Errors
    /// Refuses foreground startup while the service is busy or its state is unknown.
    fn require_idle(&self) -> Result<()> {
        Intent::Connect.check(&self.channel()?.query(&Request::Status)?)
    }

    /// # Errors
    /// Propagates foreground state errors and failed service queries.
    fn status(host: &Platform) -> Result<Status> {
        let local = host.foreground_status()?;
        if !local.is_disconnected() {
            return Ok(local);
        }
        let Some(service) = Self::installed()? else {
            return Ok(local);
        };

        service.channel()?.query(&Request::Status)
    }

    /// # Errors
    /// Reports a failed or unconfirmed stop, including a previous worker
    /// error even when the service has already released its filters.
    fn disconnect(host: &Platform) -> Result<()> {
        let local = host.disconnect_foreground()?;
        if !local.is_disconnected() {
            return output(local.render());
        }
        let Some(service) = Self::installed()? else {
            return output(local.render());
        };

        let mut snapshot = service.channel()?.query(&Request::Disconnect)?;
        let deadline = Instant::now() + STOP_LIMIT;
        while snapshot.is_stopping() {
            ensure!(
                Instant::now() < deadline,
                "The service is still stopping the tunnel. Check 'dexgram-vpn status'."
            );
            thread::sleep(Duration::from_millis(150));
            snapshot = service.channel()?.query(&Request::Status)?;
        }
        ensure!(
            snapshot.is_disconnected(),
            "VPN shutdown unconfirmed. Check 'dexgram-vpn status'."
        );
        output(snapshot.render())
    }

    /// # Errors
    /// Propagates CLI, session and service errors. After an interrupted
    /// connection request, query the service before retrying.
    fn run(host: &Platform, action: Action, account_stdin: bool) -> Result<()> {
        match action {
            Action::ExitIp { json } => crate::exit_ip::run(json, || Self::status(host)),
            Action::Status(args) => args.write(Self::status(host)),
            Action::Disconnect => Self::disconnect(host),
            Action::Connect(mut args) if args.prefers_service() => {
                let Some(service) = Self::installed()? else {
                    ensure!(
                        !args.require_service,
                        "The protected VPN service is missing. Reinstall DexGram VPN."
                    );
                    return Action::Connect(args).run(host, account_stdin);
                };

                ensure!(
                    host.foreground_status()?.is_disconnected(),
                    "A foreground session is running. Use status or disconnect first."
                );
                let intent = match args.replace_server.take() {
                    Some(domain) => Intent::Replace(domain),
                    None if args.require_service => Intent::Protected,
                    None => Intent::Connect,
                };
                intent.check(&service.channel()?.query(&Request::Status)?)?;
                let (selection, ipv4_only, protocol, account) =
                    args.for_service(host, account_stdin)?;
                let device = host.reserve_service_device()?;
                diagnostic("Starting the system VPN service. System routes and DNS will change.");
                let connected = service
                    .channel()?
                    .connect(intent, selection, ipv4_only, protocol, account, device)
                    .context("Cannot start the VPN through the system service.")?;
                output(connected.render())?;
                output("You can close the terminal. Run 'dexgram-vpn disconnect' to stop the VPN.")
            }
            other => other.run(host, account_stdin),
        }
    }
}
