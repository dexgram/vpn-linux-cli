//! Blocking DexGram VPN client for Linux.
//! A GUI can run connections on a worker thread and receive events
//! without handling the tunnel password.

mod api;
mod catalog;
mod config;
mod device;
mod diagnostic;
mod dns;
pub mod firewall;
mod private;
mod profile;
mod service;
mod tunnel;

use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Result, ensure};
use zeroize::Zeroizing;

use api::Session;
pub use api::{AccountRejected, Backend as Client};
pub use catalog::{Catalog, Selection, Server};
pub use config::Mode;
pub use device::DeviceFingerprint;
pub use dns::{DnsSettings, system_dns_is_lan_only};
pub use firewall::KillSwitch;
pub use profile::Storage;
pub use service::ServiceConfig;
pub use tunnel::Prepared;

pub enum Event<'a> {
    /// The full validated server list from this connection's login.
    Catalog(Catalog),
    Connecting(&'a Server),
    Retrying(&'a str),
    Gateway {
        ipv6: bool,
        result: &'static str,
    },
    Verifying(u16),
    Recovering,
    DnsWarning,
    Connected(Mode),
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

// Cleanup can run during unwinding or with a closed stderr.
fn warn(message: impl std::fmt::Display) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "Warning — {message}");
}

fn check_stop(stop: &AtomicBool) -> Result<()> {
    ensure!(!stop.load(Ordering::Relaxed), StopRequested);
    Ok(())
}

/// A validated account number that is cleared on drop.
pub struct Account(Zeroizing<String>);

impl Account {
    /// Accept a formatted account number.
    ///
    /// # Errors
    /// Requires 16 ASCII digits after trimming and removing spaces and hyphens.
    pub fn parse(input: &str) -> Result<Self> {
        let number = Zeroizing::new(input.trim().replace([' ', '-'], ""));
        ensure!(
            number.len() == 16 && number.bytes().all(|c| c.is_ascii_digit()),
            "The DexGram account number must contain 16 digits."
        );
        Ok(Self(number))
    }
}

impl Client {
    /// Check the live API without provisioning a device. Running tunnels use
    /// their in-memory catalog instead, even if the current route has failed.
    ///
    /// # Errors
    /// Fails on login, an invalid API response or an empty selection result.
    pub fn check_destination(&self, account: &Account, selection: &Selection) -> Result<()> {
        let session = Session::login(self, &account.0)?;
        session.catalog(selection).map(drop)
    }

    /// Return the matching servers ordered by load, then domain.
    ///
    /// # Errors
    /// Fails if authentication or the catalog request fails, or no usable server
    /// matches.
    pub fn list(&self, account: Account, selection: &Selection) -> Result<Vec<Server>> {
        let session = Session::login(self, &account.0)?;
        drop(account);
        Ok(session.catalog(selection)?.into_servers())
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
    /// Propagates identity provider failures as well as the errors of
    /// [`Self::connect`].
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
        let preserve = prepared.preserve_on_stop();
        firewall::with_protection(prepared.protection(), stop, &preserve, |mut guard| {
            let backend = guard
                .as_deref_mut()
                .map(|guard| self.protected(guard, prepared.ipv4_only))
                .transpose()?;
            check_stop(stop)?;
            let session = Session::login(backend.as_ref().unwrap_or(self), &account.0)?;
            drop(account);
            check_stop(stop)?;
            if let Some(guard) = guard.as_deref_mut() {
                guard.verify()?;
            }
            // Keep the entire list for later switches. Filter before provisioning
            // so an invalid destination never registers a device.
            let catalog = session.catalog(&Selection::default())?;
            let matches = catalog.candidates(selection)?;
            check_stop(stop)?;
            if let Some(guard) = guard.as_deref_mut() {
                guard.verify()?;
            }
            let access = session.provision(matches, device)?;
            drop(session);
            drop(backend);
            check_stop(stop)?;
            notify(Event::Catalog(catalog));
            if let Some(guard) = guard.as_deref_mut() {
                guard.connecting(access.server.sockets(prepared.ipv4_only).collect())?;
            }
            prepared.run(access, stop, |port| self.check_proxy(port), notify, guard)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_format_preserves_leading_zero() {
        assert_eq!(
            &*Account::parse("0123-4567 8901-2345\n").unwrap().0,
            "0123456789012345"
        );
        for bad in [
            "",
            "012345678901234",
            "01234567890123456",
            "0123a456789012345",
            "１２３４５６７８９０１２３４５６",
        ] {
            assert!(Account::parse(bad).is_err());
        }
    }
}
