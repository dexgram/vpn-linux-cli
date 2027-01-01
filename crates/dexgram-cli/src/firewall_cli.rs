use std::path::Path;

use anyhow::{Result, ensure};
use dexgram_vpn::{KillSwitch, Mode, ServiceConfig, firewall};
use rustix::process::geteuid;

use crate::cli::{Firewall, Lockdown, Switch, output};

fn system_policy() -> Result<Option<KillSwitch>> {
    ensure!(
        geteuid().is_root(),
        "System firewall management requires root privileges."
    );
    load_policy(Path::new(ServiceConfig::PATH))
}

fn load_policy(path: &Path) -> Result<Option<KillSwitch>> {
    if !crate::system_profile_exists(path)? {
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
        Firewall::Status { json: true } => return crate::report::firewall_status(),
        Firewall::Status { json: false } => {
            let state = firewall::status()?.unwrap_or_else(|| "absent".into());
            output(format_args!("DexGram firewall policy  {state}"))?;
        }
        Firewall::Check => {
            firewall::check()?;
            output("nftables accepted the test policy. No changes were made.")?;
        }
        Firewall::Release => {
            firewall::release(system_policy()?.unwrap_or_default())?;
            output("DexGram firewall rules removed.")?;
        }
        Firewall::EarlyBoot => {
            // An explicit persistent lockdown must survive a missing or
            // malformed service profile. Report the profile error afterwards.
            match system_policy() {
                Ok(settings) => firewall::early_boot(settings)?,
                Err(error) => {
                    if let Err(boot) = firewall::early_boot(None) {
                        return Err(
                            error.context(format!("Cannot restore early protection. {boot:#}"))
                        );
                    }
                    return Err(error);
                }
            }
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
        Lockdown::Get { json } => {
            let result =
                system_policy().and_then(|policy| firewall::lockdown(policy.unwrap_or_default()));
            if json {
                return crate::report::lockdown(result);
            }
            result?
        }
        Lockdown::Reset => firewall::set_lockdown(system_policy()?.unwrap_or_default(), None)?,
    };
    output(format_args!(
        "Lockdown mode  {}",
        if enabled { "on" } else { "off" }
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};

    #[test]
    fn a_damaged_service_profile_is_never_treated_as_no_tun_policy() {
        let uuid = fs::read_to_string("/proc/sys/kernel/random/uuid").unwrap();
        let dir = std::env::temp_dir().join(format!("dexgram-policy-{}", uuid.trim()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let path = dir.join("config.toml");
        let absent = load_policy(&path);
        symlink("missing", &path).unwrap();
        let damaged = load_policy(&path);
        fs::remove_file(&path).unwrap();
        let account = "account_id = '0123456789012345'";
        fs::write(&path, format!("{account}\nmode = 'socks'")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let socks = load_policy(&path);
        fs::write(
            &path,
            format!("{account}\nmode = 'tun'\n[killswitch]\nlockdown = true"),
        )
        .unwrap();
        let tun = load_policy(&path);
        fs::remove_dir_all(dir).unwrap();
        assert!(absent.unwrap().is_none());
        assert!(socks.unwrap().is_none());
        assert!(tun.unwrap().unwrap().lockdown);
        assert!(damaged.is_err());
    }
}
