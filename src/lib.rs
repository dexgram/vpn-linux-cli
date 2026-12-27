//! Blocking DexGram VPN client for Linux.
//! A GUI can run connections on a worker thread and receive events
//! without handling the tunnel password.

mod api;
mod catalog;
mod config;
mod device;
mod diagnostic;
mod private;
mod profile;
mod service;
mod tunnel;

use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Result, ensure};
use zeroize::Zeroizing;

pub use api::Backend as Client;
use api::Session;
pub use catalog::{Selection, Server};
pub use config::Mode;
pub use device::DeviceFingerprint;
pub use profile::Storage;
pub use service::ServiceConfig;
pub use tunnel::Prepared;

pub enum Event<'a> {
    Connecting(&'a Server),
    Retrying(&'a str),
    Gateway { ipv6: bool, result: &'static str },
    Verifying(u16),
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

fn check_stop(stop: &AtomicBool) -> Result<()> {
    ensure!(!stop.load(Ordering::Relaxed), StopRequested);
    Ok(())
}

/// A validated account number that is cleared on drop.
pub struct Account(Zeroizing<String>);

impl Account {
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
    pub fn list(&self, account: Account, selection: &Selection) -> Result<Vec<Server>> {
        let session = Session::login(self, &account.0)?;
        drop(account);
        Ok(session.catalog(selection)?.into_servers())
    }

    /// Close the API session before starting the engine.
    /// Set `stop` to true to disconnect and wait for the engine to exit.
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
    pub fn connect_with_device(
        &self,
        account: Account,
        selection: &Selection,
        prepared: Prepared,
        device: impl FnOnce() -> Result<DeviceFingerprint>,
        stop: &AtomicBool,
        notify: impl FnMut(Event<'_>),
    ) -> Result<()> {
        check_stop(stop)?;
        let session = Session::login(self, &account.0)?;
        drop(account);
        check_stop(stop)?;
        let catalog = session.catalog(selection)?;
        check_stop(stop)?;
        let access = session.provision(catalog, device)?;
        drop(session);
        check_stop(stop)?;
        prepared.run(access, stop, |port| self.check_proxy(port), notify)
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
