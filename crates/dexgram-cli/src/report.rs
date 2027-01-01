//! Public Linux metadata. Reading a profile never authenticates or starts the VPN.
use std::io;
use std::path::Path;

use anyhow::{Result, ensure};
use dexgram_cli_support::{http::HttpTransport, json, output};
use dexgram_vpn::{
    Client, Mode, PersonalProfile, ProtocolChoice, ServiceConfig, Storage, firewall,
};
use rustix::process::geteuid;
use serde::Serialize;

#[derive(Serialize)]
#[serde(
    tag = "account",
    rename_all = "lowercase",
    rename_all_fields = "camelCase"
)]
enum Login {
    Missing {
        #[serde(skip_serializing_if = "Option::is_none")]
        protocol_preference: Option<ProtocolChoice>,
    },
    Configured {
        storage: Storage,
        protocol_preference: ProtocolChoice,
        #[serde(skip_serializing_if = "Option::is_none")]
        mode: Option<&'static str>,
    },
    Unavailable,
}

fn system_login(path: &Path) -> Result<Login> {
    let Some(profile) = ServiceConfig::inspect(path)? else {
        return Ok(Login::Missing {
            protocol_preference: None,
        });
    };
    let mode = match profile.mode {
        Mode::Tun => "tun",
        Mode::Socks(_) => "socks5",
        Mode::Check(_) => anyhow::bail!("Invalid service mode."),
    };
    Ok(Login::Configured {
        storage: Storage::File,
        protocol_preference: profile.protocol,
        mode: Some(mode),
    })
}

fn read_login(system: bool) -> Result<Login> {
    if system {
        ensure!(
            geteuid().is_root(),
            "The system profile requires administrator access."
        );
        Client::check_service_env()?;
        return system_login(Path::new(ServiceConfig::PATH));
    }
    let origin = HttpTransport::configured_origin()?
        .origin()
        .ascii_serialization();
    let (storage, protocol) = PersonalProfile::settings(&origin)?;
    Ok(match storage {
        Some(storage) => Login::Configured {
            storage,
            protocol_preference: protocol,
            mode: None,
        },
        None => Login::Missing {
            protocol_preference: Some(protocol),
        },
    })
}

pub fn profile(system: bool, as_json: bool) -> Result<()> {
    let scope = if system { "system" } else { "personal" };
    let result = read_login(system);
    if !as_json {
        let account = match result? {
            Login::Configured { .. } => "configured",
            Login::Missing { .. } => "missing",
            Login::Unavailable => "unavailable",
        };
        return output(format_args!("{scope} profile · account {account}"));
    }
    profile_json(scope, result, io::stdout().lock())
}

pub fn profile_unavailable(error: anyhow::Error) -> Result<()> {
    profile_json("system", Err(error), io::stdout().lock())
}

fn profile_json(scope: &str, result: Result<Login>, out: impl io::Write) -> Result<()> {
    #[derive(Serialize)]
    struct Profile<'a> {
        version: u8,
        scope: &'a str,
        #[serde(flatten)]
        login: &'a Login,
    }
    let (login, outcome) = match result {
        Ok(login) => (login, Ok(())),
        Err(error) => (Login::Unavailable, Err(error)),
    };
    json::reply(
        outcome,
        out,
        &Profile {
            version: json::VERSION,
            scope,
            login: &login,
        },
    )
}

pub fn firewall_status() -> Result<()> {
    #[derive(Serialize)]
    #[serde(tag = "state", rename_all = "lowercase")]
    enum Rules {
        Installed(firewall::InstalledPolicy),
        Absent,
    }
    let result =
        firewall::installed_policy().map(|rules| rules.map_or(Rules::Absent, Rules::Installed));
    snapshot(result)
}

pub fn lockdown(result: Result<bool>) -> Result<()> {
    #[derive(Serialize)]
    struct Lockdown {
        enabled: bool,
    }
    snapshot(result.map(|enabled| Lockdown { enabled }))
}

fn snapshot<T: Serialize>(result: Result<T>) -> Result<()> {
    #[derive(Serialize)]
    struct Snapshot<T> {
        version: u8,
        #[serde(flatten)]
        value: T,
    }
    let out = io::stdout().lock();
    match result {
        Ok(value) => json::write(
            out,
            &Snapshot {
                version: json::VERSION,
                value,
            },
        ),
        Err(error) => unavailable(error),
    }
}

pub fn unavailable(error: anyhow::Error) -> Result<()> {
    let reply = serde_json::json!({"version":json::VERSION,"state":"unavailable"});
    json::reply(Err(error), io::stdout().lock(), &reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use std::fs;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};

    #[test]
    fn system_profile_reports_only_public_fields_even_on_errors() -> Result<()> {
        let id = fs::read_to_string("/proc/sys/kernel/random/uuid")?;
        let dir = std::env::temp_dir().join(format!("dexgram-report-{}", id.trim()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let path = dir.join("config.toml");
        let inspect = |success| -> Result<Value> {
            let mut out = Vec::new();
            assert_eq!(
                profile_json("system", system_login(&path), &mut out).is_ok(),
                success
            );
            Ok(serde_json::from_slice(&out)?)
        };
        assert_eq!(
            inspect(true)?,
            json!({"version":1,"scope":"system","account":"missing"})
        );
        fs::write(
            &path,
            "mode = 'tun'\naccount_id = '0123456789012345'\nprotocol = 'http3'",
        )?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        assert_eq!(
            inspect(true)?,
            json!({
                "version":1,"scope":"system","account":"configured","storage":"file",
                "mode":"tun","protocolPreference":"http3"
            })
        );
        fs::write(&path, "mode = 'tun'\naccount_id = 'broken'")?;
        assert_eq!(
            inspect(false)?,
            json!({"version":1,"scope":"system","account":"unavailable"})
        );
        symlink("missing", dir.join("link"))?;
        assert!(system_login(&dir.join("link/config.toml")).is_err());
        fs::remove_dir_all(dir)?;
        Ok(())
    }
}
