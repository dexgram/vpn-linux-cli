//! One foreground TrustTunnel session with an anonymous, proxied health check.
use std::net::{Ipv4Addr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use dexgram_core::{Access, Selection, Session};

use super::engine::{Engine, Event, stopped};
use super::state::SessionLock;
use super::{Platform, Tunnel, api, warn, with_cleanup};
use crate::http::HttpTransport;
use crate::status::Status;
use crate::trusttunnel::{self, Listener, LogLevel};
use crate::{account_id, diagnostic, output};

const POLL: Duration = Duration::from_millis(150);
const STARTUP: Duration = Duration::from_secs(40);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Check,
    Connect,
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
        let api = api()?;
        let client = host.engine(self.client)?;
        let dir = (host.state_dir)()?;
        let guard = reserve(self.port.unwrap_or(match mode {
            Mode::Check => 0,
            Mode::Connect => 1080,
        }))?;
        let port = guard.local_addr()?.port();
        let account = account_id(from_stdin)?;
        let stop = Arc::new(AtomicBool::new(false));
        (host.on_interrupt)(Arc::clone(&stop)).context("Cannot install the shutdown handler.")?;
        let session = SessionLock::acquire(dir)?;
        let supervisor = Supervisor {
            mode,
            api,
            session,
            stop,
            port,
            ipv4_only: self.ipv4_only,
        };
        let result = (|| {
            // Complete the engine handshake before login or device registration.
            let retry = Engine::run((host.command)(&client), |engine| {
                ensure!(!supervisor.stopping()?, "Connection cancelled.");
                let login = Session::login(&supervisor.api, &account, &warn)?;
                drop(account);
                let (_, access) = login.provision_for(&filter, || {
                    ensure!(!supervisor.stopping()?, "Connection cancelled.");
                    supervisor.session.device()
                })?;
                supervisor.attempt(engine, guard, access)
            })?;
            if let Some(alternate) = retry {
                diagnostic("Gateway probe failed. Trying one alternate in the same country.");
                let guard = reserve(port)?;
                Engine::run((host.command)(&client), |engine| {
                    let retry = supervisor.attempt(engine, guard, alternate)?;
                    ensure!(retry.is_none(), "No further gateway retries allowed.");
                    Ok(())
                })?;
            }
            Ok(())
        })();
        with_cleanup(result, supervisor.session.release())?;
        match mode {
            Mode::Check => {
                output("Traffic verified through TrustTunnel. The test proxy has stopped.")
            }
            Mode::Connect => output("Disconnected."),
        }
    }
}

struct Supervisor {
    mode: Mode,
    api: HttpTransport,
    session: SessionLock,
    stop: Arc<AtomicBool>,
    port: u16,
    ipv4_only: bool,
}

impl Supervisor {
    fn stopping(&self) -> Result<bool> {
        Ok(self.stop.load(Ordering::Relaxed) || self.session.stopping()?)
    }

    fn publish(&self, status: &Status) -> Result<()> {
        ensure!(
            self.session.publish(status.clone())?,
            "Connection cancelled."
        );
        diagnostic(status.render());
        Ok(())
    }

    // Return credentials only for the core's single permitted alternate.
    // The caller must reap the first engine before reusing its port.
    fn attempt(
        &self,
        engine: &mut Engine,
        guard: TcpListener,
        access: Access,
    ) -> Result<Option<Access>> {
        let result = self.connect(engine, guard, access);
        // Invalidate a confirmed snapshot before child cleanup can block.
        // During fallback the original session remains in its startup phase.
        let final_state = match &result {
            Ok(Some(_)) => return result,
            Ok(None) => Status::stopping(),
            Err(_) => Status::unavailable(),
        };
        with_cleanup(result, self.session.publish(final_state).map(drop))
    }

    fn connect(
        &self,
        engine: &mut Engine,
        guard: TcpListener,
        mut access: Access,
    ) -> Result<Option<Access>> {
        ensure!(!self.stopping()?, "Connection cancelled.");
        let mut status = Status::connecting(access.server());
        self.publish(&status)?;
        let config = trusttunnel::settings(
            &access,
            Listener::socks(self.port),
            self.ipv4_only,
            &[],
            LogLevel::Info,
        )?;
        drop(guard);
        engine.configure(config)?;
        let start = Instant::now();
        loop {
            ensure!(!self.stopping()?, "Connection cancelled.");
            ensure!(
                start.elapsed() < STARTUP,
                "TrustTunnel connection unconfirmed after 40 seconds."
            );
            match engine.next(POLL)? {
                None | Some(Event::Waiting) => {}
                Some(Event::Connected) => break,
                Some(Event::Stopped(6)) if access.switch_to_alternate() => return Ok(Some(access)),
                Some(Event::Stopped(code)) => return Err(stopped(code)),
                Some(Event::Ready | Event::Accepted) => {
                    bail!("Unexpected TrustTunnel startup event.")
                }
            }
        }
        drop(access);
        self.verify(engine, &mut status)?;
        if self.mode == Mode::Connect {
            self.supervise(engine, &mut status)?;
        }
        Ok(None)
    }

    fn verify(&self, engine: &mut Engine, status: &mut Status) -> Result<()> {
        status.verifying(self.port);
        self.publish(status)?;
        engine.ensure_running()?;
        self.api
            .check_proxy(self.port)
            .context("Traffic verification through SOCKS5 failed.")?;
        ensure!(!self.stopping()?, "Verification cancelled.");
        engine.ensure_running()?;
        // Never confirm a previous connection if recovery began during /health.
        match engine.next(Duration::ZERO)? {
            None => {}
            Some(Event::Stopped(code)) => return Err(stopped(code)),
            Some(_) => bail!("TrustTunnel changed state during verification."),
        }
        if self.mode == Mode::Connect {
            status.connected_socks(self.port);
            self.publish(status)?;
        }
        Ok(())
    }

    fn supervise(&self, engine: &mut Engine, status: &mut Status) -> Result<()> {
        while !self.stopping()? {
            match engine.next(POLL)? {
                None => engine.ensure_running()?,
                Some(Event::Waiting) if status.connected() => {
                    status.recovering();
                    self.publish(status)?;
                }
                Some(Event::Connected) if !status.connected() => self.verify(engine, status)?,
                Some(Event::Stopped(code)) => return Err(stopped(code)),
                Some(Event::Ready | Event::Accepted) => {
                    bail!("Unexpected TrustTunnel control event.")
                }
                Some(Event::Connected | Event::Waiting) => {}
            }
        }
        Ok(())
    }
}
