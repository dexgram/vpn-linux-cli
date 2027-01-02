//! Supervise one TrustTunnel session and its anonymous health checks.
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use dexgram_core::{Access, Account, DeviceFingerprint, Selection, ServerFilter, Session};

use super::account::{self, Prompt};
use super::engine::{Attempt, Engine, Event, NO_GATEWAY, Protocol, TunInterface, stopped};
use super::service::{protocol::Messages, worker::Control};
use super::state::{self, SessionLock};
use super::{Platform, TunDevice, Tunnel, api, warn};
use crate::http::HttpTransport;
use crate::status::{Dns, Status};
use crate::trusttunnel::{self, Listener, LogLevel, Protocol as Transport, ProtocolChoice};
use crate::{diagnostic, output, with_cleanup};

const POLL: Duration = Duration::from_millis(150);
const STARTUP: Duration = Duration::from_secs(40);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Check,
    Socks,
    Tun,
}

enum Link {
    Check(u16),
    Proxy(u16),
    Tun(TunDevice),
}

impl Link {
    fn listener(&self) -> Listener {
        match self {
            Self::Check(port) | Self::Proxy(port) => Listener::socks(*port),
            Self::Tun(TunDevice::Wintun(_)) => Listener::tun("DexGram VPN"),
            // Leave the utun number to the kernel.
            Self::Tun(TunDevice::Utun) => Listener::tun(""),
        }
    }

    fn socks_port(&self) -> Option<u16> {
        match self {
            Self::Check(port) | Self::Proxy(port) => Some(*port),
            Self::Tun(_) => None,
        }
    }
}

enum Probe {
    Proxy(u16),
    Tun(TunInterface),
}

// The gateway callback and local interface setup can finish in either order.
// A WAIT invalidates the gateway signal without removing the interface.
#[derive(Default)]
struct Startup {
    connected: bool,
    ever_connected: bool,
    interface: Option<TunInterface>,
}

impl Startup {
    fn advance(&mut self, link: &Link, event: Event) -> Result<Option<Probe>> {
        match event {
            Event::Connected => {
                self.connected = true;
                self.ever_connected = true;
            }
            Event::Waiting => self.connected = false,
            Event::Interface(interface) => {
                let matches_host = match link {
                    Link::Tun(TunDevice::Wintun(_)) => interface.name == "WINTUN",
                    Link::Tun(TunDevice::Utun) => interface.name.starts_with("utun"),
                    _ => false,
                };
                ensure!(
                    matches_host && self.interface.is_none(),
                    "Unexpected TrustTunnel interface."
                );
                self.interface = Some(interface);
            }
            Event::Stopped(code) => return Err(stopped(code)),
            Event::Ready(_) | Event::Accepted => bail!("Unexpected TrustTunnel startup event."),
        }
        if !self.connected {
            return Ok(None);
        }
        Ok(match link.socks_port() {
            Some(port) => Some(Probe::Proxy(port)),
            None => self.interface.take().map(Probe::Tun),
        })
    }
}

fn reserve(port: u16) -> Result<TcpListener> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .context("Local SOCKS5 port unavailable. Choose another port with --port.")
}

impl Tunnel {
    pub(super) fn run(
        self,
        host: &Platform,
        from_stdin: bool,
        selection: Selection,
        mode: Mode,
    ) -> Result<()> {
        let filter = selection.filter()?;
        if let Some(check_idle) = host.check_service_idle {
            check_idle()?;
        }
        let api = api()?;
        let client = host.engine(self.client, mode)?;
        let dir = (host.state_dir)()?;
        let choice = state::protocol(&dir, self.protocol)?;
        let resolve_account = || account::resolve(host, &api, from_stdin, Prompt::IfMissing);
        let (link, guard, engine, account) = match mode {
            Mode::Tun => {
                super::require_builtin(&api)?;
                diagnostic(
                    "TUN mode will change system routes and DNS. Use --socks5 for a local proxy.",
                );
                // Confirm privileges and driver availability before prompting.
                let (command, device) = (host.tun)(&client)?;
                let engine = Engine::start(command, Protocol::Tun)?;
                (Link::Tun(device), None, engine, resolve_account()?)
            }
            Mode::Check | Mode::Socks => {
                let default_port = if mode == Mode::Check { 0 } else { 1080 };
                let guard = reserve(self.port.unwrap_or(default_port))?;
                let port = guard.local_addr()?.port();
                let link = if mode == Mode::Check {
                    Link::Check(port)
                } else {
                    Link::Proxy(port)
                };
                let account = resolve_account()?;
                let engine = Engine::start((host.command)(&client), Protocol::Socks)?;
                (link, Some(guard), engine, account)
            }
        };
        let stop = Arc::new(AtomicBool::new(false));
        (host.on_interrupt)(Arc::clone(&stop)).context("Cannot install the shutdown handler.")?;
        let mut foreground = Foreground {
            session: SessionLock::acquire(dir, host.check_service_idle)?,
            stop,
            instructions_shown: false,
        };
        let mut supervisor = Supervisor {
            link,
            api,
            control: &mut foreground,
            protection: None,
            ipv4_only: self.ipv4_only,
            choice,
            transport: choice.first(),
        };
        let result = supervisor.start(engine, guard, account, &filter, host, &client);
        with_cleanup(result, foreground.session.release())?;
        match mode {
            Mode::Check => {
                output("Traffic verified through TrustTunnel. The test proxy has stopped.")
            }
            Mode::Socks | Mode::Tun => output("Disconnected."),
        }
    }
}

/// The foreground CLI owns a lifetime lock. A system service owns its
/// in-memory state and requests the device ID from the personal CLI.
pub trait TunnelControl {
    /// Return the caller's installation ID after the catalog has matched.
    ///
    /// # Errors
    /// Reports an invalid ID, inaccessible profile or lost caller.
    fn device(&mut self) -> Result<DeviceFingerprint>;
    /// Check for cancellation without waiting for the engine.
    ///
    /// # Errors
    /// Reports a failure to read the local control state.
    fn stopping(&self) -> Result<bool>;
    /// Publish the snapshot or return false if a stop request won the race.
    ///
    /// # Errors
    /// Reports failed writes or a missing startup acknowledgement.
    fn publish(&mut self, status: Status) -> Result<bool>;
}

struct Foreground {
    session: SessionLock,
    stop: Arc<AtomicBool>,
    instructions_shown: bool,
}

impl TunnelControl for Foreground {
    fn device(&mut self) -> Result<DeviceFingerprint> {
        self.session.device()
    }

    fn stopping(&self) -> Result<bool> {
        Ok(self.stop.load(Ordering::Relaxed) || self.session.stopping()?)
    }

    fn publish(&mut self, status: Status) -> Result<bool> {
        let message = status.render();
        let connected = status.connected();
        if !self.session.publish(status)? {
            return Ok(false);
        }
        diagnostic(message);
        if connected && !self.instructions_shown {
            diagnostic(
                "Keep this terminal open. Press Ctrl+C here or run 'dexgram-vpn disconnect' in a second terminal as the same user.",
            );
            self.instructions_shown = true;
        }
        Ok(true)
    }
}

/// Privileged policy phases. Only the built-in API may be reached directly
/// before provisioning. The engine subsequently needs only its pinned gateway.
#[derive(Clone, Copy)]
pub enum Phase<'a> {
    Blocked,
    Authenticate,
    Gateway,
    Tunnel(&'a str),
}

impl Phase<'_> {
    fn install(self, protection: &mut dyn Protection, peers: &[SocketAddr]) -> Result<()> {
        protection.replace(peers, self)?;
        protection.verify()
    }

    /// Only a closed policy may omit its exact HTTPS destinations.
    ///
    /// # Errors
    /// Rejects wildcard, multicast, loopback and unexpected peer ports.
    pub fn validate(self, peers: &[SocketAddr]) -> Result<()> {
        ensure!(
            peers.is_empty() == matches!(self, Self::Blocked),
            "Missing or unexpected VPN peers."
        );
        for peer in peers {
            let ip = peer.ip().to_canonical();
            ensure!(
                peer.port() == 443
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !ip.is_loopback(),
                "Invalid VPN peer."
            );
        }
        Ok(())
    }
}

/// The worker retains the identity of the installed rules. The service
/// controller alone may release them after a clean stop.
pub trait Protection {
    /// Commit one complete policy. The caller must confirm it with `verify`.
    ///
    /// # Errors
    /// Reports invalid peers or a rejected OS transaction. Existing
    /// blocking filters can still be active after an error.
    fn replace(&mut self, peers: &[SocketAddr], phase: Phase<'_>) -> Result<()>;

    /// # Errors
    /// Fails when the OS cannot confirm the last installed policy.
    fn verify(&self) -> Result<()>;
}

fn protected_session(
    protection: &mut dyn Protection,
    peers: &[SocketAddr],
    run: impl FnOnce(&mut dyn Protection) -> Result<()>,
) -> Result<()> {
    // A rejected preflight must not install a new block. Once the OS
    // accepts the exceptions, retire them even if the first readback fails.
    protection.replace(peers, Phase::Authenticate)?;
    let result = protection.verify().and_then(|()| run(protection));
    with_cleanup(result, Phase::Blocked.install(protection, &[]))
        .context("Tunnel failed. Filters may remain active. Run disconnect to release them.")
}

/// Run a system tunnel using only the service's own engine and the built-in
/// API. No caller-supplied paths, environment or engine configuration cross
/// the privilege boundary.
///
/// # Errors
/// Reports validation, authentication, connection, control and cleanup failures.
pub fn run_managed_tun<S: Messages>(
    host: &Platform,
    selection: &Selection,
    ipv4_only: bool,
    choice: ProtocolChoice,
    account: Account,
    control: &mut Control<S>,
    protection: &mut dyn Protection,
) -> Result<()> {
    let filter = selection.filter()?;
    let api = HttpTransport::built_in()?;
    let peers = api
        .url()
        .socket_addrs(|| Some(443))
        .context("Cannot resolve the built-in VPN API.")?;
    let api = api.pinned(&peers)?;
    let client = host.engine(None, Mode::Tun)?;
    control.retire_previous()?;
    let (command, device) = (host.tun)(&client)?;
    ensure!(!control.stopping()?, "Connection cancelled.");
    protected_session(protection, &peers, |protection| {
        let engine = Engine::start(command, Protocol::Tun)?;
        let mut supervisor = Supervisor {
            link: Link::Tun(device),
            api,
            control,
            protection: Some(protection),
            ipv4_only,
            choice,
            transport: choice.first(),
        };
        supervisor.start(engine, None, account, &filter, host, &client)
    })
}

struct Supervisor<'a> {
    link: Link,
    api: HttpTransport,
    control: &'a mut dyn TunnelControl,
    protection: Option<&'a mut dyn Protection>,
    ipv4_only: bool,
    choice: ProtocolChoice,
    transport: Transport,
}

impl Supervisor<'_> {
    fn start(
        &mut self,
        engine: Engine,
        guard: Option<TcpListener>,
        account: Account,
        filter: &ServerFilter<'_>,
        host: &Platform,
        client: &std::path::Path,
    ) -> Result<()> {
        let mut attempt = engine.run(|engine| {
            ensure!(!self.control.stopping()?, "Connection cancelled.");
            // A user may have left the account prompt open for a long time.
            engine.ensure_running()?;
            let login = Session::login(&self.api, &account, &warn)?;
            drop(account);
            let (_, access) = login.provision_for(filter, || {
                ensure!(!self.control.stopping()?, "Connection cancelled.");
                engine.ensure_running()?;
                let device = self.control.device()?;
                ensure!(!self.control.stopping()?, "Connection cancelled.");
                Ok(device)
            })?;
            self.attempt(engine, guard, access)
        })?;
        // The previous engine must be reaped and all its output checked
        // before any new process acquires the same port or system interface.
        while let Some(access) = self.retry(attempt)? {
            let (engine, guard) = if let Some(port) = self.link.socks_port() {
                let guard = reserve(port)?;
                (
                    Engine::start((host.command)(client), Protocol::Socks)?,
                    Some(guard),
                )
            } else {
                let (command, device) = (host.tun)(client)?;
                self.link = Link::Tun(device);
                (Engine::start(command, Protocol::Tun)?, None)
            };
            attempt = engine.run(|engine| self.attempt(engine, guard, access))?;
        }
        Ok(())
    }

    fn publish(&mut self, status: &Status) -> Result<()> {
        ensure!(
            self.control.publish(status.clone())?,
            "Connection cancelled."
        );
        Ok(())
    }

    // Reuse credentials only for a transport retry or the single eligible alternate.
    // The caller must reap the first engine before reusing its port.
    fn attempt(
        &mut self,
        engine: &mut Engine,
        guard: Option<TcpListener>,
        access: Access,
    ) -> Result<Attempt<Access>> {
        let result = self.connect(engine, guard, access);
        // Invalidate a confirmed snapshot before child cleanup can block.
        // During fallback the original session remains in its startup phase.
        let final_state = match &result {
            Ok(Attempt::NoGateway(_) | Attempt::TimedOut(_)) => return result,
            Ok(Attempt::Finished) => Status::stopping(),
            Err(_) => Status::unavailable(),
        };
        with_cleanup(result, self.control.publish(final_state).map(drop))
    }

    fn connect(
        &mut self,
        engine: &mut Engine,
        guard: Option<TcpListener>,
        access: Access,
    ) -> Result<Attempt<Access>> {
        ensure!(!self.control.stopping()?, "Connection cancelled.");
        let mut status = Status::connecting(access.server());
        self.publish(&status)?;
        let config = trusttunnel::settings_with_protocol(
            &access,
            self.link.listener(),
            self.ipv4_only,
            &[],
            LogLevel::Info,
            self.transport,
        )?;
        let gateways = if let Some(protection) = &mut self.protection {
            let peers: Vec<_> = access.server().sockets(self.ipv4_only).collect();
            Phase::Gateway.install(*protection, &peers)?;
            peers
        } else {
            Vec::new()
        };
        drop(guard);
        engine.configure(config)?;
        let start = Instant::now();
        let mut startup = Startup::default();
        let probe = loop {
            ensure!(!self.control.stopping()?, "Connection cancelled.");
            if start.elapsed() >= STARTUP {
                if !startup.ever_connected {
                    return Ok(Attempt::TimedOut(access));
                }
                bail!("TrustTunnel connection unconfirmed after 40 seconds.");
            }
            let Some(event) = engine.next(POLL)? else {
                engine.ensure_running()?;
                continue;
            };
            if event == Event::Stopped(NO_GATEWAY) && !startup.ever_connected {
                return Ok(Attempt::NoGateway(access));
            }
            if let Some(probe) = startup.advance(&self.link, event)? {
                break probe;
            }
        };
        drop(access);
        if let (Some(protection), Probe::Tun(interface)) = (&mut self.protection, &probe) {
            Phase::Tunnel(&interface.name).install(*protection, &gateways)?;
        }
        self.verify(engine, &mut status, &probe)?;
        if !matches!(self.link, Link::Check(_)) {
            self.supervise(engine, &mut status, &probe)?;
        }
        Ok(Attempt::Finished)
    }

    fn retry(&mut self, attempt: Attempt<Access>) -> Result<Option<Access>> {
        let (mut access, timed_out) = match attempt {
            Attempt::Finished => return Ok(None),
            Attempt::NoGateway(access) => (access, false),
            Attempt::TimedOut(access) => (access, true),
        };
        ensure!(!self.control.stopping()?, "Connection cancelled.");
        if let Some(next) = self.choice.fallback(self.transport) {
            diagnostic("QUIC gateway probe failed. Retrying the same server over HTTP/2.");
            self.transport = next;
            return Ok(Some(access));
        }
        // Only a definitive failed probe allows switching to another server.
        ensure!(
            !timed_out,
            "TrustTunnel connection unconfirmed after 40 seconds."
        );
        if self.link.socks_port().is_some() && access.switch_to_alternate() {
            diagnostic("Gateway probe failed. Trying one alternate in the same country.");
            self.transport = self.choice.first();
            return Ok(Some(access));
        }
        Err(stopped(NO_GATEWAY))
    }

    fn verify(&mut self, engine: &mut Engine, status: &mut Status, probe: &Probe) -> Result<()> {
        engine.ensure_running()?;
        match probe {
            Probe::Proxy(port) => {
                status.verifying(*port);
                self.publish(status)?;
                self.api
                    .check_proxy(*port)
                    .context("Traffic verification through SOCKS5 failed.")?;
            }
            Probe::Tun(interface) => {
                diagnostic("Verifying traffic through the system tunnel…");
                self.api
                    .check_tun(interface.source, &interface.name)
                    .context("Traffic verification through the system tunnel failed.")?;
            }
        }
        ensure!(!self.control.stopping()?, "Verification cancelled.");
        if let Some(protection) = &self.protection {
            protection.verify()?;
        }
        engine.ensure_running()?;
        // Never confirm a previous connection if recovery began during /health.
        match engine.next(Duration::ZERO)? {
            None => {}
            Some(Event::Stopped(code)) => return Err(stopped(code)),
            Some(_) => bail!("TrustTunnel changed state during verification."),
        }
        if !matches!(self.link, Link::Check(_)) {
            match probe {
                Probe::Proxy(port) => status.connected_socks(*port),
                Probe::Tun(_) => {
                    status.connected_tun(self.protection.is_some(), Dns::Default, false);
                }
            }
            #[cfg(target_os = "macos")]
            if let Probe::Tun(interface) = probe {
                status.utun = Some(interface.name.clone());
            }
            status.set_protocol(self.transport);
            self.publish(status)?;
        }
        Ok(())
    }

    fn supervise(&mut self, engine: &mut Engine, status: &mut Status, probe: &Probe) -> Result<()> {
        // Match the visible status polling period without putting privileged
        // firewall inspection on the socket listener's critical path.
        const AUDIT_INTERVAL: Duration = Duration::from_secs(2);
        let mut audit = Instant::now();
        while !self.control.stopping()? {
            if let Some(protection) = &self.protection
                && audit.elapsed() >= AUDIT_INTERVAL
            {
                protection.verify()?;
                audit = Instant::now();
            }
            match engine.next(POLL)? {
                None => engine.ensure_running()?,
                Some(Event::Waiting) if status.connected() => {
                    status.recovering();
                    self.publish(status)?;
                }
                Some(Event::Connected) if !status.connected() => {
                    self.verify(engine, status, probe)?;
                }
                Some(Event::Stopped(code)) => return Err(stopped(code)),
                Some(Event::Ready(_) | Event::Interface(_) | Event::Accepted) => {
                    bail!("Unexpected TrustTunnel control event.")
                }
                Some(Event::Connected | Event::Waiting) => {}
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_initial_readback_retires_api_access_and_reports_cleanup_failure() -> Result<()> {
        #[derive(Default)]
        struct Unreadable {
            blocked: bool,
        }

        impl Protection for Unreadable {
            fn replace(&mut self, peers: &[SocketAddr], phase: Phase<'_>) -> Result<()> {
                phase.validate(peers)?;
                self.blocked = matches!(phase, Phase::Blocked);
                Ok(())
            }

            fn verify(&self) -> Result<()> {
                if self.blocked {
                    bail!("Cannot confirm block.");
                }
                bail!("Cannot confirm API policy.");
            }
        }

        let mut policy = Unreadable::default();
        let peers = ["192.0.2.1:443".parse()?];
        let failure = protected_session(&mut policy, &peers, |_| {
            panic!("The engine must not start without a verified policy.")
        })
        .unwrap_err();
        assert!(policy.blocked);
        let message = format!("{failure:#}");
        assert!(message.contains("Cannot confirm API policy."));
        assert!(message.contains("Cannot confirm block."));
        Ok(())
    }

    #[test]
    fn only_the_blocked_policy_accepts_no_peers() -> Result<()> {
        let peers = ["192.0.2.1:443".parse()?, "[2001:db8::1]:443".parse()?];
        Phase::Blocked.validate(&[])?;
        assert!(Phase::Blocked.validate(&peers).is_err());
        for phase in [Phase::Authenticate, Phase::Gateway, Phase::Tunnel("utun1")] {
            phase.validate(&peers)?;
            assert!(phase.validate(&[]).is_err());
            for invalid in [
                "0.0.0.0:443",
                "[::]:443",
                "[::ffff:127.0.0.1]:443",
                "192.0.2.1:80",
                "[ff02::1]:443",
            ] {
                assert!(phase.validate(&[invalid.parse()?]).is_err());
            }
        }
        Ok(())
    }

    fn interface(name: &str) -> Event {
        Event::Interface(TunInterface {
            source: Ipv4Addr::new(172, 16, 219, 2),
            name: name.into(),
        })
    }

    #[test]
    fn tun_requires_both_gateway_and_local_interface_in_either_order() -> Result<()> {
        let link = Link::Tun(TunDevice::Utun);
        let mut startup = Startup::default();
        assert!(startup.advance(&link, Event::Connected)?.is_none());
        assert!(matches!(
            startup.advance(&link, interface("utun2"))?,
            Some(Probe::Tun(_))
        ));

        let link = Link::Tun(TunDevice::Wintun(tempfile::tempfile()?));
        let mut startup = Startup::default();
        assert!(startup.advance(&link, interface("WINTUN"))?.is_none());
        assert!(matches!(
            startup.advance(&link, Event::Connected)?,
            Some(Probe::Tun(_))
        ));
        Ok(())
    }

    #[test]
    fn recovery_revokes_the_previous_gateway_confirmation() -> Result<()> {
        let link = Link::Tun(TunDevice::Utun);
        let mut startup = Startup::default();
        assert!(startup.advance(&link, Event::Connected)?.is_none());
        assert!(startup.advance(&link, Event::Waiting)?.is_none());
        assert!(startup.advance(&link, interface("utun0"))?.is_none());
        assert!(matches!(
            startup.advance(&link, Event::Connected)?,
            Some(Probe::Tun(_))
        ));
        Ok(())
    }

    #[test]
    fn mismatched_or_repeated_interface_events_fail_closed() -> Result<()> {
        let link = Link::Tun(TunDevice::Utun);
        let mut startup = Startup::default();
        assert!(
            startup
                .advance(&Link::Check(9876), interface("utun1"))
                .is_err()
        );
        assert!(startup.advance(&link, interface("WINTUN")).is_err());
        assert!(startup.advance(&link, interface("utun1"))?.is_none());
        assert!(startup.advance(&link, interface("utun2")).is_err());
        assert!(startup.advance(&link, Event::Stopped(6)).is_err());
        Ok(())
    }
}
