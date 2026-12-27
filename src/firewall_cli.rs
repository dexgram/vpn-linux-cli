use std::path::Path;

use anyhow::{Result, ensure};
use dexgram_vpn::{KillSwitch, Mode, ServiceConfig, firewall};
use rustix::process::geteuid;

use crate::cli::{Firewall, Lockdown, Switch};

fn system_policy() -> Result<Option<KillSwitch>> {
    ensure!(
        geteuid().is_root(),
        "System firewall management requires root privileges."
    );
    let path = Path::new("/etc/dexgram-vpn/config.toml");
    if !path.try_exists()? {
        return Ok(None);
    }
    let config = ServiceConfig::load(path)?;
    Ok((config.mode == Mode::Tun).then_some(config.killswitch))
}

pub fn interactive(no_killswitch: bool, block_lan: bool) -> Result<KillSwitch> {
    let defaults = system_policy()?.unwrap_or_default();
    Ok(KillSwitch {
        // A service opt-out does not silently disable interactive protection.
        enabled: !no_killswitch,
        lockdown: defaults.lockdown,
        allow_lan: defaults.allow_lan && !block_lan,
    })
}

pub fn manage(command: Firewall) -> Result<()> {
    match command {
        Firewall::Status => {
            let state = firewall::status()?.unwrap_or_else(|| "absent".into());
            println!("DexGram firewall policy  {state}");
        }
        Firewall::Check => {
            firewall::check()?;
            println!("nftables accepted the test policy. No changes were made.");
        }
        Firewall::Release => {
            firewall::release(system_policy()?.unwrap_or_default())?;
            println!("DexGram firewall rules removed.");
        }
        Firewall::EarlyBoot => {
            let policy = system_policy();
            // An explicit persistent lockdown must survive a missing or
            // malformed service profile. Report the profile error afterwards.
            firewall::early_boot(policy.as_ref().ok().copied().flatten())?;
            policy?;
        }
    }
    Ok(())
}

pub fn lockdown(command: Lockdown) -> Result<()> {
    let enabled = match command {
        // Keep a deliberate recovery path even if the profile was damaged.
        Lockdown::Set { value: Switch::Off } => {
            firewall::set_lockdown(KillSwitch::default(), Some(false))?
        }
        Lockdown::Set { value: Switch::On } => {
            firewall::set_lockdown(system_policy()?.unwrap_or_default(), Some(true))?
        }
        Lockdown::Get => firewall::lockdown(system_policy()?.unwrap_or_default())?,
        Lockdown::Reset => firewall::set_lockdown(system_policy()?.unwrap_or_default(), None)?,
    };
    println!("Lockdown mode  {}", if enabled { "on" } else { "off" });
    Ok(())
}
