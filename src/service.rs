//! Non-interactive system profile. Only connection settings belong here.
//! The service uses the built-in API and never looks up a desktop keyring.
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::catalog::{valid_country, valid_domain};
use crate::private::PrivateDir;
use crate::{Account, DnsSettings, KillSwitch, Mode, Selection};

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Listener {
    Tun,
    Socks,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    account_id: String,
    mode: Listener,
    country: Option<String>,
    city: Option<String>,
    server: Option<String>,
    port: Option<u16>,
    #[serde(default)]
    ipv4_only: bool,
    killswitch: Option<KillSwitch>,
    dns: Option<DnsSettings>,
}

pub struct ServiceConfig {
    pub account: Account,
    pub selection: Selection,
    pub mode: Mode,
    pub ipv4_only: bool,
    pub killswitch: KillSwitch,
    pub dns: DnsSettings,
}

impl ServiceConfig {
    /// Read a private file owned by the effective user. No network or state changes.
    pub fn load(path: &Path) -> Result<Self> {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .context("Invalid service file name.")?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let dir = PrivateDir::open_path(parent, false)?
            .context("Service configuration directory missing.")?;
        let text = dir
            .read(name, 8192)?
            .context("Service configuration file missing.")?;
        Self::parse(&text)
    }

    fn parse(text: &str) -> Result<Self> {
        // TOML diagnostics can include source lines, including the account number.
        let settings: Settings = toml::from_str(text).map_err(|error| {
            let at = error
                .span()
                .map(|span| {
                    let line = text
                        .bytes()
                        .take(span.start)
                        .filter(|&b| b == b'\n')
                        .count()
                        + 1;
                    format!(" near line {line}")
                })
                .unwrap_or_default();
            anyhow::anyhow!(
                "Invalid service configuration{at}. Check account_id, mode and the supported keys."
            )
        })?;
        let number = Zeroizing::new(settings.account_id);
        let account = Account::parse(&number)?;
        let mode = match settings.mode {
            Listener::Tun => {
                ensure!(settings.port.is_none(), "port is only valid in SOCKS mode.");
                Mode::Tun
            }
            Listener::Socks => {
                ensure!(
                    settings.killswitch.is_none() && settings.dns.is_none(),
                    "The killswitch and dns sections require TUN mode."
                );
                let port = settings.port.unwrap_or(1080);
                ensure!(port != 0, "port must be between 1 and 65535.");
                Mode::Socks(port)
            }
        };
        if let Some(country) = &settings.country {
            ensure!(valid_country(country), "country must contain two letters.");
        }
        if let Some(city) = &settings.city {
            ensure!(
                !city.trim().is_empty() && !city.chars().any(char::is_control),
                "Invalid city name."
            );
        }
        if let Some(server) = &settings.server {
            ensure!(
                valid_domain(server),
                "server must be a domain from the catalog."
            );
        }
        let killswitch = settings.killswitch.unwrap_or_default();
        let dns = settings.dns.unwrap_or_default();
        killswitch.validate()?;
        dns.validate()?;
        Ok(Self {
            account,
            mode,
            killswitch,
            dns,
            selection: Selection {
                country: settings.country,
                city: settings.city,
                server: settings.server,
            },
            ipv4_only: settings.ipv4_only,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::DEFAULT_ORIGIN;

    const EXAMPLE: &str = include_str!("../examples/config.toml.example");
    const ACCOUNT: &str = "0123456789012345";

    #[test]
    fn published_template_needs_only_an_account_and_contains_no_api_url() {
        assert!(!EXAMPLE.contains("://") && !EXAMPLE.contains(DEFAULT_ORIGIN));
        assert!(ServiceConfig::parse(EXAMPLE).is_err());
        let text = EXAMPLE.replace("REPLACE_WITH_16_DIGITS", ACCOUNT);
        let config = ServiceConfig::parse(&text).unwrap();
        assert_eq!(config.account.0.as_str(), ACCOUNT);
        assert!(config.mode == Mode::Tun);
        assert_eq!(config.selection.country.as_deref(), Some("FR"));
        assert!(!config.ipv4_only);
    }

    #[test]
    fn socks_defaults_and_filters_match_the_interactive_client() {
        let base = format!("account_id = '{ACCOUNT}'\nmode = 'socks'\n");
        let config = ServiceConfig::parse(&base).unwrap();
        assert!(config.mode == Mode::Socks(1080));
        assert!(config.selection.country.is_none());
        let config = ServiceConfig::parse(&format!(
            "{base}port = 1081\ncountry = 'fr'\ncity = 'Paris'\nserver = 'paris.test'\nipv4_only = true"
        )).unwrap();
        assert!(config.mode == Mode::Socks(1081));
        assert_eq!(config.selection.city.as_deref(), Some("Paris"));
        assert_eq!(config.selection.server.as_deref(), Some("paris.test"));
        assert!(config.ipv4_only);
    }

    #[test]
    fn existing_tun_profiles_enable_the_firewall_and_keep_native_dns() {
        let base = format!("account_id = '{ACCOUNT}'\nmode = 'tun'\n");
        let config = ServiceConfig::parse(&base).unwrap();
        assert!(config.killswitch.enabled && config.killswitch.allow_lan);
        assert!(!config.killswitch.lockdown);
        assert!(config.dns.upstreams.is_empty());
        let settings = "[killswitch]\nlockdown = true\nallow_lan = false\n[dns]\nupstreams = ['tls://dns.example','192.0.2.1:53']";
        let config = ServiceConfig::parse(&format!("{base}{settings}")).unwrap();
        assert!(config.killswitch.enabled && config.killswitch.lockdown);
        assert!(!config.killswitch.allow_lan);
        assert_eq!(config.dns.upstreams.len(), 2);
    }

    #[test]
    fn malformed_incompatible_or_unsafe_settings_fail_without_echoing_input() {
        for options in [
            "",
            "mode = 'unknown'",
            "mode = 'tun'\nport = 1080",
            "mode = 'socks'\nport = 0",
            "mode = 'socks'\nport = 65536",
            "mode = 'tun'\ncountry = 'not-a-code'",
            "mode = 'tun'\ncity = '   '",
            "mode = 'tun'\nserver = 'https://other.invalid'",
            "mode = 'tun'\norigin = 'https://other.invalid'",
            "mode = 'tun'\nclient = '/tmp/other'",
            "mode = 'tun'\nipv4_only = 1",
            "mode = 'tun'\naccount_id = 'duplicate'",
            "mode = 'tun'\n[killswitch]\nenabled = false\nlockdown = true",
            "mode = 'tun'\n[killswitch]\nallow_lan = 'false'",
            "mode = 'tun'\n[killswitch]\nextra = true",
            "mode = 'socks'\n[killswitch]\nlockdown = true",
            "mode = 'socks'\n[dns]\nupstreams = []",
            "mode = 'tun'\n[dns]\nupstream = '192.0.2.1:53'",
            "mode = 'tun'\n[dns]\nupstreams = ['https://user:other.invalid@dns.example/']",
        ] {
            let text = format!("account_id = '{ACCOUNT}'\n{options}");
            let err = ServiceConfig::parse(&text).err().unwrap();
            let message = format!("{err:#}");
            assert!(!message.contains(ACCOUNT) && !message.contains("other.invalid"));
        }
    }
}
