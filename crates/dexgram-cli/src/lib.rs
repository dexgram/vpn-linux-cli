//! Blocking DexGram VPN client for Linux.
//! A GUI can run connections on a worker thread and receive events
//! without handling the tunnel password.

mod api;
mod config;
mod device;
mod diagnostic;
mod dns;
pub mod firewall;
mod helper;
mod private;
mod profile;
mod service;
mod tunnel;

use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Result, ensure};
use dexgram_core::{Session, Transport};

pub use api::Backend as Client;
pub use config::Mode;
pub use device::DeviceFingerprint;
pub use dexgram_cli_support::trusttunnel::{Protocol, ProtocolChoice};
pub use dexgram_core::{AccountRejected, Catalog, Selection, Server};
pub use dns::{DnsSettings, system_dns_is_lan_only};
pub use firewall::KillSwitch;
pub use helper::run_helper;
pub use profile::{PersonalProfile, Storage};
pub use service::ServiceConfig;
pub use tunnel::Prepared;

pub enum Event<'a> {
    /// The full validated server list from this connection's login.
    Catalog(Catalog),
    Connecting(&'a Server),
    Retrying(&'a str),
    /// A retry is about to start, before the engine selects an endpoint.
    Trying(Protocol),
    /// The transport selected by the engine for this verified connection.
    Transport(Protocol),
    Gateway {
        ipv6: bool,
        result: &'static str,
    },
    Verifying(u16),
    Recovering,
    DnsWarning,
    Connected(Mode),
    /// Supervision failed. The engine and firewall may still be shutting down.
    Failed,
    Checked,
}

/// A stop request received during setup, distinct from an engine failure.
#[derive(Debug)]
pub struct StopRequested;

impl std::fmt::Display for StopRequested {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("Connection interrupted.")
    }
}

impl std::error::Error for StopRequested {}

// Preserve the original typed failure for callers deciding whether to retry.
// The service treats StopRequested as success, so it must never mask failed cleanup.
fn with_cleanup<T>(result: Result<T>, cleanup: Result<()>) -> Result<T> {
    let Err(failure) = cleanup else {
        return result;
    };
    match result {
        Ok(_) => Err(failure),
        Err(error) if error.is::<StopRequested>() => {
            Err(failure.context(format!("{error:#} Cleanup failed.")))
        }
        Err(error) => Err(error.context(format!("Cleanup failed. {failure:#}"))),
    }
}

// Cleanup can run during unwinding or with a closed stderr.
fn warn(message: impl std::fmt::Display) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "Warning — {message}");
}

fn check_stop(stop: &AtomicBool) -> Result<()> {
    ensure!(!stop.load(Ordering::Relaxed), StopRequested);
    Ok(())
}

/// A validated account with Linux profile and keyring support.
pub struct Account(dexgram_core::Account);

impl From<dexgram_core::Account> for Account {
    fn from(account: dexgram_core::Account) -> Self {
        Self(account)
    }
}

impl Account {
    /// Parse an account before using it with a personal or system profile.
    ///
    /// # Errors
    /// Requires 16 digits, optionally formatted with spaces and hyphens.
    pub fn parse(input: &str) -> Result<Self> {
        dexgram_core::Account::parse(input).map(Self)
    }

    fn login<'a, T: Transport>(&self, api: &'a T) -> Result<Session<'a, T>> {
        Session::login(api, &self.0, &|message| warn(message))
    }
}

impl Client {
    /// Check the live API without provisioning a device. Running tunnels use
    /// their in-memory catalog instead, even if the current route has failed.
    ///
    /// # Errors
    /// Rejects invalid filters before login. Also reports authentication,
    /// catalog and matching failures.
    pub fn check_destination(&self, account: &Account, selection: &Selection) -> Result<()> {
        let filter = selection.filter()?;
        let session = account.login(self)?;
        session.catalog_for(&filter).map(drop)
    }

    /// Return the matching servers ordered by load, then domain.
    ///
    /// # Errors
    /// Returns the same errors as [`Self::check_destination`].
    pub fn list(&self, account: Account, selection: &Selection) -> Result<Vec<Server>> {
        let filter = selection.filter()?;
        let session = account.login(self)?;
        drop(account);
        Ok(session.catalog_for(&filter)?.into_servers())
    }

    /// Close the API session before starting the engine.
    /// Set `stop` to true to disconnect and wait for the engine to exit.
    ///
    /// # Errors
    /// Reports setup, engine and cleanup failures. Cancellation during startup
    /// can return [`StopRequested`]. A failed protected TUN can leave blocking
    /// rules in place.
    pub fn connect(
        &self,
        account: Account,
        selection: &Selection,
        prepared: Prepared,
        stop: &AtomicBool,
        notify: impl FnMut(Event<'_>),
    ) -> Result<()> {
        self.connect_with_device(
            account,
            selection,
            prepared,
            DeviceFingerprint::load,
            stop,
            notify,
        )
    }

    /// Use a custom identity provider, for example to resolve the user
    /// who invoked sudo. Load the identity once after authentication
    /// and server filtering.
    ///
    /// # Errors
    /// Rejects invalid filters before enabling protection or logging in.
    /// Propagates identity provider failures and the errors of [`Self::connect`].
    pub fn connect_with_device(
        &self,
        account: Account,
        selection: &Selection,
        prepared: Prepared,
        device: impl FnOnce() -> Result<DeviceFingerprint>,
        stop: &AtomicBool,
        mut notify: impl FnMut(Event<'_>),
    ) -> Result<()> {
        check_stop(stop)?;
        let filter = selection.filter()?;
        let preserve = prepared.preserve_on_stop();
        firewall::with_protection(prepared.protection(), stop, &preserve, |mut guard| {
            let backend = guard
                .as_deref_mut()
                .map(|guard| self.protected(guard, prepared.ipv4_only))
                .transpose()?;
            check_stop(stop)?;
            let session = account.login(backend.as_ref().unwrap_or(self))?;
            drop(account);
            check_stop(stop)?;
            if let Some(guard) = guard.as_deref_mut() {
                guard.verify()?;
            }
            let (catalog, access) = session.provision_for(&filter, || {
                check_stop(stop)?;
                if let Some(guard) = guard.as_deref_mut() {
                    guard.verify()?;
                }
                Ok(device()?.0)
            })?;
            drop(backend);
            check_stop(stop)?;
            notify(Event::Catalog(catalog));
            prepared.run(access, stop, |port| self.check_proxy(port), notify, guard)
        })
    }
}
