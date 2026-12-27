//! Two separate, descriptor-scoped locks. Configuration changes serialize
//! with setup and teardown. A running TUN owns the runtime directory lock,
//! including when the user explicitly disabled nftables.
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use rustix::process::geteuid;

use crate::private::PrivateDir;

const LOCKDOWN: &str = "lockdown";

pub(super) fn root() -> Result<()> {
    ensure!(
        geteuid().is_root(),
        "System firewall management requires root privileges."
    );
    Ok(())
}

pub(super) struct State {
    persistent: PrivateDir,
    runtime: PathBuf,
}

impl State {
    pub fn lock() -> Result<Self> {
        root()?;
        Self::open(Path::new("/var/lib"), Path::new("/run"))
    }

    pub(super) fn open(base: &Path, runtime: &Path) -> Result<Self> {
        let dir = directory(base)?;
        dir.lock()?;
        Ok(Self {
            persistent: dir,
            runtime: runtime.to_owned(),
        })
    }

    pub fn preference(&self) -> Result<Option<bool>> {
        match self
            .persistent
            .read(LOCKDOWN, 4)?
            .as_deref()
            .map(String::as_str)
        {
            None => Ok(None),
            Some("on\n") => Ok(Some(true)),
            Some("off\n") => Ok(Some(false)),
            _ => bail!("Invalid private lockdown preference."),
        }
    }

    pub fn store(&self, value: Option<bool>) -> Result<()> {
        if let Some(value) = value {
            self.persistent
                .publish(LOCKDOWN, if value { b"on\n" } else { b"off\n" }, true)?;
        } else if self.preference()?.is_some() {
            self.persistent.remove(LOCKDOWN)?;
        }
        Ok(())
    }

    pub fn lease(&self) -> Result<Option<PrivateDir>> {
        try_lease(&self.runtime)
    }
}

fn directory(base: &Path) -> Result<PrivateDir> {
    PrivateDir::open(base, true)?.context("Cannot open the private firewall directory.")
}

fn try_lease(base: &Path) -> Result<Option<PrivateDir>> {
    let lease = directory(base)?;
    Ok(lease.try_lock()?.then_some(lease))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::tests::StateDir;

    #[test]
    fn separate_tun_instances_cannot_take_over_or_release_an_active_lease() {
        let temp = StateDir::new();
        let lease = try_lease(temp.base()).unwrap().unwrap();
        assert!(try_lease(temp.base()).unwrap().is_none());
        drop(lease);
        assert!(try_lease(temp.base()).unwrap().is_some());
    }

    #[test]
    fn preference_survives_restarts_and_reset_restores_the_config_default() {
        let temp = StateDir::new();
        for setting in [None, Some(true), Some(false), None] {
            State::open(temp.base(), temp.base())
                .unwrap()
                .store(setting)
                .unwrap();
            assert_eq!(
                State::open(temp.base(), temp.base())
                    .unwrap()
                    .preference()
                    .unwrap(),
                setting
            );
        }
        let state = State::open(temp.base(), temp.base()).unwrap();
        state.persistent.publish(LOCKDOWN, b"bad", true).unwrap();
        assert!(state.preference().is_err());
    }
}
