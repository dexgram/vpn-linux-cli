//! Non-interactive system profile. Only connection settings belong here.
//! The service uses the built-in API and never looks up a desktop keyring.
use std::cmp::Reverse;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use dexgram_core::{Transport, valid_country};
use rustix::process::geteuid;
use serde::Deserialize;
use toml::Spanned;
use zeroize::{Zeroize, Zeroizing};

use crate::private::{MAX_PROFILE, PrivateDir};
use crate::{
    Account, Client, DeviceFingerprint, DnsSettings, KillSwitch, Mode, ProtocolChoice, Selection,
};

const DEFAULT_TUN: &str = r#"mode = "tun"
protocol = "auto"  # Use "http2" or "http3" to force a transport.

[killswitch]
enabled = true
lockdown = false
allow_lan = true

[dns]
upstreams = []
"#;

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Listener {
    Tun,
    Socks,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    account_id: Option<Spanned<String>>,
    mode: Listener,
    protocol: Option<Spanned<ProtocolChoice>>,
    country: Option<Spanned<String>>,
    city: Option<Spanned<String>>,
    server: Option<Spanned<String>>,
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
    pub protocol: ProtocolChoice,
    pub ipv4_only: bool,
    pub killswitch: KillSwitch,
    pub dns: DnsSettings,
}

impl Settings {
    fn decode(text: &str) -> Result<Self> {
        // TOML diagnostics can include source lines, including the account number.
        toml::from_str(text).map_err(|error| {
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
        })
    }
}

fn missing(path: &Path, kind: &str) -> String {
    let mut message = format!("Service configuration {kind} missing.");
    if path == Path::new(ServiceConfig::PATH) {
        message.push_str(" Run 'sudo dexgram-vpn login --system' to create it.");
    }
    message
}

fn profile_path(path: &Path) -> Result<(&Path, &str)> {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .context("Invalid service file name.")?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok((parent, name))
}

fn directory(path: &Path, create: bool) -> Result<(PrivateDir, &str)> {
    let (parent, name) = profile_path(path)?;
    let dir = PrivateDir::open_path(parent, create)?.with_context(|| missing(path, "directory"))?;
    Ok((dir, name))
}

impl ServiceConfig {
    pub const PATH: &str = "/etc/dexgram-vpn/config.toml";

    /// Check the country, privileges and API destination before requesting the account.
    ///
    /// # Errors
    /// Reports country, privilege, authentication, identity import and profile update
    /// errors. A concurrent edit detected before publication cancels the write.
    pub fn login(
        country: Option<&str>,
        read_account: impl FnOnce() -> Result<Account>,
        caller_device: impl FnOnce() -> Result<Option<DeviceFingerprint>>,
    ) -> Result<()> {
        ensure!(
            country.is_none_or(valid_country),
            "The country code must contain two letters."
        );
        ensure!(
            geteuid().is_root(),
            "Run 'sudo dexgram-vpn login --system' to configure the service."
        );
        let client = Client::for_service()?;
        save_system(
            &client,
            Path::new(Self::PATH),
            Path::new("/var/lib"),
            read_account()?,
            country,
            caller_device,
        )
    }

    /// Read a private file owned by the effective user. No network or state changes.
    ///
    /// # Errors
    /// Rejects missing, unsafe, oversized and invalid service profiles.
    pub fn load(path: &Path) -> Result<Self> {
        let (dir, name) = directory(path, false)?;
        let text = dir
            .read(name, MAX_PROFILE)?
            .with_context(|| missing(path, "file"))?;
        Self::parse(&text)
    }

    /// Inspect a saved profile without creating files or waiting on an editor.
    /// Service startup itself uses [`Self::load`] while the activator holds the
    /// directory lock, so it can read the settings being tested for activation.
    ///
    /// # Errors
    /// Rejects busy, unsafe and malformed profiles. Only absence returns `None`.
    pub fn inspect(path: &Path) -> Result<Option<Self>> {
        let (parent, name) = profile_path(path)?;
        let Some(dir) = PrivateDir::open_path(parent, false)? else {
            return Ok(None);
        };
        let dir = dir
            .try_lock()?
            .context("The service profile is busy. Try again.")?;
        dir.try_read(name, MAX_PROFILE)?
            .map(|text| Self::parse(&text))
            .transpose()
    }

    /// Keep a private, locked copy of the old profile until the service is ready.
    /// The caller checks the destination while the current tunnel is still up.
    ///
    /// # Errors
    /// Reports privilege, validation, publication or activation failures. After
    /// a failed activation, rollback checks for intervening edits and reports
    /// any recovery failure.
    pub fn apply_destination(
        destination: &Selection,
        check: impl FnOnce(Self) -> Result<()>,
        activate: impl FnOnce() -> Result<()>,
        recover: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        Self::apply_connection(destination, None, check, activate, recover)
    }

    /// Apply destination and transport together under the same profile lock.
    ///
    /// # Errors
    /// Reports validation, activation and rollback errors as in [Self::apply_destination].
    pub fn apply_connection(
        destination: &Selection,
        protocol: Option<ProtocolChoice>,
        check: impl FnOnce(Self) -> Result<()>,
        activate: impl FnOnce() -> Result<()>,
        recover: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        ensure!(
            geteuid().is_root(),
            "Changing the service requires root privileges."
        );
        apply_destination(
            Path::new(Self::PATH),
            destination,
            protocol,
            check,
            activate,
            recover,
        )
    }

    fn parse(text: &str) -> Result<Self> {
        let settings = Settings::decode(text)?;
        let number = Zeroizing::new(
            settings
                .account_id
                .context("Missing account_id.")?
                .into_inner(),
        );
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
        let selection = Selection {
            country: settings.country.map(Spanned::into_inner),
            city: settings.city.map(Spanned::into_inner),
            server: settings.server.map(Spanned::into_inner),
        };
        selection.validate()?;
        let killswitch = settings.killswitch.unwrap_or_default();
        let dns = settings.dns.unwrap_or_default();
        killswitch.validate()?;
        dns.validate()?;
        Ok(Self {
            account,
            mode,
            killswitch,
            dns,
            selection,
            ipv4_only: settings.ipv4_only,
            protocol: settings
                .protocol
                .map(Spanned::into_inner)
                .unwrap_or_default(),
        })
    }
}

fn apply_destination(
    path: &Path,
    destination: &Selection,
    protocol: Option<ProtocolChoice>,
    check: impl FnOnce(ServiceConfig) -> Result<()>,
    activate: impl FnOnce() -> Result<()>,
    recover: impl FnOnce() -> Result<()>,
) -> Result<()> {
    destination.validate()?;
    let (dir, name) = directory(path, false)?;
    let dir = dir.lock()?;
    let read = || {
        dir.read(name, MAX_PROFILE)?
            .with_context(|| missing(path, "file"))
    };
    let original = read()?;
    let config = ServiceConfig::parse(&original)?;
    let change_destination = !destination.is_empty() && config.selection != *destination;
    let change_protocol = protocol.filter(|value| *value != config.protocol);
    check(config)?;
    if !change_destination && change_protocol.is_none() {
        return activate();
    }
    let updated = replace_connection(
        &original,
        change_destination.then_some(destination),
        change_protocol,
    )?;
    let replace = |before: &str, after: &str, conflict: &str| {
        dir.publish_checked(name, after.as_bytes(), true, || {
            ensure!(read()?.as_str() == before, "{conflict}");
            Ok(())
        })
    };
    replace(
        &original,
        &updated,
        "The service profile changed. Try again.",
    )?;
    let Err(failure) = activate() else {
        return Ok(());
    };

    // A manual edit during startup must not be overwritten on rollback.
    let restore = || -> Result<()> {
        replace(
            &updated,
            &original,
            "The service profile changed. Check the service settings.",
        )
        .context("Cannot restore the previous service profile.")?;
        recover()
            .context("Previous profile restored. Check 'sudo dexgram-vpn status' before retrying.")
    };
    match restore() {
        Ok(()) => Err(failure.context("Connection failed. Restored the previous service profile.")),
        Err(error) => Err(failure.context(format!("Connection failed. {error:#}"))),
    }
}

/// A new destination replaces all three filters together. Reuse TOML byte
/// ranges to preserve credentials, comments, DNS and firewall settings.
fn replace_connection(
    original: &str,
    destination: Option<&Selection>,
    protocol: Option<ProtocolChoice>,
) -> Result<Zeroizing<String>> {
    let mut fields = Settings::decode(original)?;
    if let Some(old) = &mut fields.account_id {
        old.get_mut().zeroize();
    }
    let mut text = Zeroizing::new(original.to_owned());
    let mut edits = Vec::new();
    if let Some(protocol) = protocol {
        let value = format!("\"{}\"", protocol.name());
        if let Some(old) = fields.protocol {
            edits.push((old.span(), value));
        } else {
            edits.push((0..0, format!("protocol = {value}\n")));
        }
    }
    if let Some(destination) = destination {
        for range in [fields.country, fields.city, fields.server]
            .into_iter()
            .flatten()
            .map(|field| field.span())
        {
            // TOML keys occupy one line. The value may be a multiline string.
            let start = text[..range.start].rfind('\n').map_or(0, |n| n + 1);
            let line_end = text[range.end..]
                .find('\n')
                .map_or(text.len(), |n| range.end + n + 1);
            let end = if text[range.end..line_end].trim().is_empty() {
                line_end
            } else {
                range.end
            };
            edits.push((start..end, String::new()));
        }
        let filters = toml::to_string(destination)
            .map_err(|_| anyhow::anyhow!("Cannot save the requested destination."))?;
        edits.push((0..0, filters));
    }
    // Remove existing keys before inserting at offset zero, even when the
    // first key in the file is a filter.
    edits.sort_by_key(|(range, _)| Reverse((range.start, range.end)));
    for (range, value) in edits {
        text.replace_range(range, &value);
    }
    ensure!(
        text.len() as u64 <= MAX_PROFILE,
        "Service profile too large."
    );
    let saved = ServiceConfig::parse(&text)?;
    ensure!(
        destination.is_none_or(|value| saved.selection == *value)
            && protocol.is_none_or(|value| saved.protocol == value),
        "Cannot verify the requested connection settings."
    );
    Ok(text)
}

fn save_system(
    api: &impl Transport,
    path: &Path,
    state: &Path,
    account: Account,
    country: Option<&str>,
    caller_device: impl FnOnce() -> Result<Option<DeviceFingerprint>>,
) -> Result<()> {
    // Validate without requesting a VPN token or touching either profile.
    drop(account.login(api)?);
    let (dir, name) = directory(path, true)?;
    let dir = dir.lock()?;
    let current = dir.read(name, MAX_PROFILE)?;
    // Keep the original until the device import completes. Editors need
    // not take our advisory lock and may change the file in the meantime.
    let mut text = current.clone().unwrap_or_default();
    update_profile(&mut text, &account, country).with_context(|| {
        format!(
            "Cannot configure {}. Check the service settings.",
            path.display()
        )
    })?;
    DeviceFingerprint::import_if_absent(state, caller_device)?;
    let check = || {
        if current.is_some() {
            ensure!(
                dir.read(name, MAX_PROFILE)? == current,
                "The service profile changed. Try again."
            );
        }
        Ok(())
    };
    ensure!(
        dir.publish_checked(name, text.as_bytes(), current.is_some(), check)?,
        "Another process created the service profile. Try again."
    );
    Ok(())
}

fn update_profile(
    text: &mut Zeroizing<String>,
    account: &Account,
    country: Option<&str>,
) -> Result<()> {
    if text.trim().is_empty() {
        text.push_str(DEFAULT_TUN);
    }
    let mut fields = Settings::decode(text)?;
    // Replace only the named TOML values. Keep comments, formatting and custom
    // service settings intact, including a SOCKS listener or a lockdown policy.
    let mut edits = Vec::new();
    let mut set = |key: &str, previous: Option<&Spanned<String>>, value: &str| {
        let (range, replacement) = match previous {
            Some(field) => (field.span(), format!("\"{value}\"")),
            None => (0..0, format!("{key} = \"{value}\"\n")),
        };
        edits.push((range, Zeroizing::new(replacement)));
    };
    if let Some(old) = &mut fields.account_id {
        old.get_mut().zeroize();
    }
    if let Some(code) = country {
        ensure!(
            (fields.city.is_none() && fields.server.is_none())
                || fields
                    .country
                    .as_ref()
                    .is_some_and(|c| c.get_ref().eq_ignore_ascii_case(code)),
            "This profile selects a city or server. Edit those filters before changing the country."
        );
        set(
            "country",
            fields.country.as_ref(),
            &code.to_ascii_uppercase(),
        );
    }
    set(
        "account_id",
        fields.account_id.as_ref(),
        account.0.expose_number(),
    );
    // Work backwards so earlier byte offsets remain valid after each edit.
    edits.sort_by_key(|(range, _)| Reverse(range.start));
    for (range, replacement) in edits {
        text.replace_range(range, &replacement);
    }
    ensure!(
        text.len() as u64 <= MAX_PROFILE,
        "Service profile too large."
    );
    ServiceConfig::parse(text)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::DEFAULT_ORIGIN;
    use crate::device::tests::StateDir;
    use crate::profile::tests::Mock;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    const EXAMPLE: &str = include_str!("../../../examples/config.toml.example");
    const ACCOUNT: &str = "0123456789012345";

    fn country(code: &str) -> Selection {
        Selection {
            country: Some(code.to_owned()),
            ..Selection::default()
        }
    }

    #[test]
    fn protocol_and_destination_can_be_added_at_the_first_filter_offset() -> Result<()> {
        let original = format!("country = 'FR'\naccount_id = '{ACCOUNT}'\nmode = 'socks'\n");
        let text =
            replace_connection(&original, Some(&country("AT")), Some(ProtocolChoice::Http3))?;
        let config = ServiceConfig::parse(&text)?;
        assert!(config.selection == country("AT"));
        assert_eq!(config.protocol, ProtocolChoice::Http3);
        let commented = format!("protocol = 'http3' # keep\n{original}");
        let updated = replace_connection(&commented, None, Some(ProtocolChoice::Http2))?;
        assert_eq!(*updated, format!("protocol = \"http2\" # keep\n{original}"));
        Ok(())
    }

    #[test]
    fn protocol_changes_preserve_filters_and_roll_back_with_the_destination() -> Result<()> {
        let etc = StateDir::new();
        let path = etc.base().join("config.toml");
        let original = format!(
            "account_id = '{ACCOUNT}'\nmode = 'tun'\ncountry = 'FR' # keep\n[killswitch]\nlockdown = true\n"
        );
        let dir = PrivateDir::open_path(etc.base(), false)?.unwrap();
        dir.publish("config.toml", original.as_bytes(), false)?;
        assert_eq!(ServiceConfig::load(&path)?.protocol, ProtocolChoice::Auto);
        assert!(ServiceConfig::parse(&format!("protocol = 'invalid'\n{original}")).is_err());
        apply_destination(
            &path,
            &Selection::default(),
            Some(ProtocolChoice::Http3),
            |_| Ok(()),
            || Ok(()),
            || panic!("unexpected rollback"),
        )?;
        let saved = fs::read_to_string(&path)?;
        assert!(saved.ends_with(&original));
        let active = ServiceConfig::load(&path)?;
        assert_eq!(active.protocol, ProtocolChoice::Http3);
        assert!(active.selection == country("FR"));
        let error = apply_destination(
            &path,
            &country("AT"),
            Some(ProtocolChoice::Http2),
            |_| Ok(()),
            || {
                let changed = ServiceConfig::load(&path)?;
                assert_eq!(changed.protocol, ProtocolChoice::Http2);
                assert!(changed.selection == country("AT"));
                anyhow::bail!("simulated startup failure")
            },
            || {
                assert_eq!(fs::read_to_string(&path)?, saved);
                Ok(())
            },
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("simulated startup failure"));
        assert_eq!(fs::read_to_string(&path)?, saved);
        apply_destination(
            &path,
            &country("AT"),
            None,
            |_| Ok(()),
            || Ok(()),
            || panic!("unexpected rollback"),
        )?;
        assert_eq!(ServiceConfig::load(&path)?.protocol, ProtocolChoice::Http3);
        apply_destination(
            &path,
            &Selection::default(),
            Some(ProtocolChoice::Auto),
            |_| Ok(()),
            || Ok(()),
            || panic!("unexpected rollback"),
        )?;
        let restored = ServiceConfig::load(&path)?;
        assert_eq!(restored.protocol, ProtocolChoice::Auto);
        assert!(restored.selection == country("AT"));
        Ok(())
    }

    #[test]
    fn switching_replaces_old_location_filters_and_preserves_every_other_setting() {
        let etc = StateDir::new();
        let path = etc.base().join("config.toml");
        let common = format!(
            "# My profile\naccount_id = '{ACCOUNT}' # keep\nmode = 'tun'\nipv4_only = true\n\
             [killswitch]\nlockdown = true\nallow_lan = false\n[dns]\nupstreams = ['tls://dns.example']\n"
        );
        let old = format!("country = 'FR'\ncity = 'Paris'\nserver = 'old.example'\n{common}");
        let dir = PrivateDir::open_path(etc.base(), false).unwrap().unwrap();
        dir.publish("config.toml", old.as_bytes(), false).unwrap();
        let server = Selection {
            server: Some("vienna.test".into()),
            ..Default::default()
        };
        let city = Selection {
            city: Some("City \"A\" #1".into()),
            ..country("AT")
        };
        for selection in [country("AT"), server, city] {
            apply_destination(
                &path,
                &selection,
                None,
                |current| {
                    assert_eq!(current.account.0.expose_number(), ACCOUNT);
                    Ok(())
                },
                || {
                    let active = ServiceConfig::load(&path)?;
                    assert!(active.selection == selection);
                    assert!(
                        active.ipv4_only
                            && active.killswitch.lockdown
                            && !active.killswitch.allow_lan
                    );
                    assert!(fs::read_to_string(&path)?.ends_with(&common));
                    Ok(())
                },
                || panic!("unexpected rollback"),
            )
            .unwrap();
            assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        }
        let before = fs::metadata(&path).unwrap().ino();
        apply_destination(
            &path,
            &Selection::default(),
            None,
            |_| Ok(()),
            || Ok(()),
            || unreachable!(),
        )
        .unwrap();
        assert_eq!(before, fs::metadata(&path).unwrap().ino());
    }

    #[test]
    fn invalid_destinations_leave_the_live_service_alone_and_activation_failure_rolls_back() {
        use std::cell::Cell;
        let etc = StateDir::new();
        let path = etc.base().join("config.toml");
        let original = EXAMPLE.replace("REPLACE_WITH_16_DIGITS", ACCOUNT);
        let dir = PrivateDir::open_path(etc.base(), false).unwrap().unwrap();
        dir.publish("config.toml", original.as_bytes(), false)
            .unwrap();
        let invalid = Selection {
            server: Some("bad.test:443".into()),
            ..Default::default()
        };
        assert!(
            apply_destination(
                &path,
                &invalid,
                None,
                |_| unreachable!(),
                || unreachable!(),
                || unreachable!()
            )
            .is_err()
        );
        assert!(
            apply_destination(
                &path,
                &country("ZZ"),
                None,
                |_| anyhow::bail!("no matching servers"),
                || unreachable!(),
                || unreachable!()
            )
            .is_err()
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        let recovered = Cell::new(false);
        let error = apply_destination(
            &path,
            &country("AT"),
            None,
            |_| Ok(()),
            || {
                assert!(ServiceConfig::load(&path)?.selection == country("AT"));
                anyhow::bail!("startup failed")
            },
            || {
                assert_eq!(fs::read_to_string(&path)?, original);
                recovered.set(true);
                Ok(())
            },
        )
        .unwrap_err();
        assert!(recovered.get());
        assert!(!format!("{error:#}").contains(ACCOUNT));
        assert!(format!("{error:#}").contains("startup failed"));

        let error = apply_destination(
            &path,
            &country("AT"),
            None,
            |_| Ok(()),
            || anyhow::bail!("failure starting the new unit"),
            || anyhow::bail!("failure restarting the old unit"),
        )
        .unwrap_err();
        let message = format!("{error:#}");
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        assert!(message.contains("failure restarting the old unit"));
        assert!(
            message.contains("failure starting the new unit"),
            "{message}"
        );
        assert!(!message.contains(ACCOUNT));
    }

    #[test]
    fn switch_respects_manual_edits_and_rejects_unsafe_files() {
        let etc = StateDir::new();
        let path = etc.base().join("config.toml");
        let old = format!("mode = 'socks'\naccount_id = '{ACCOUNT}'\ncity = '''old\nname'''\n");
        let valid = old.replace("old\nname", "Paris");
        let dir = PrivateDir::open_path(etc.base(), false).unwrap().unwrap();
        dir.publish("config.toml", old.as_bytes(), false).unwrap();
        let switch = || {
            apply_destination(
                &path,
                &country("AT"),
                None,
                |_| Ok(()),
                || {
                    fs::write(&path, "# manual edit\n")?;
                    anyhow::bail!("startup failed")
                },
                || unreachable!(),
            )
        };
        assert!(switch().is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), old);
        dir.publish("config.toml", valid.as_bytes(), true).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(switch().is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), valid);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let error = switch().unwrap_err();
        assert!(format!("{error:#}").contains("startup failed"));
        assert!(format!("{error:#}").contains("profile changed"));
        assert_eq!(fs::read_to_string(&path).unwrap(), "# manual edit\n");
    }

    #[test]
    fn system_login_preserves_manual_edits_during_device_import() {
        let etc = StateDir::new();
        let state = StateDir::new();
        let path = etc.base().join("config.toml");
        let dir = PrivateDir::open_path(etc.base(), false).unwrap().unwrap();
        dir.publish("config.toml", b"mode = 'tun'\n", false)
            .unwrap();
        let edited = "mode = 'tun'\n[killswitch]\nlockdown = true\n";
        let error = save_system(
            &Mock::default(),
            &path,
            state.base(),
            Account::parse(ACCOUNT).unwrap(),
            Some("FR"),
            || {
                fs::write(&path, edited)?;
                Ok(None)
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains("profile changed"));
        assert_eq!(fs::read_to_string(&path).unwrap(), edited);
    }

    #[test]
    fn system_login_verifies_once_and_creates_a_private_service_profile() {
        let etc = StateDir::new();
        let state = StateDir::new();
        let dir = etc.base().join("dexgram-vpn");
        let path = dir.join("config.toml");
        let api = Mock::default();
        let login = |number| {
            save_system(
                &api,
                &path,
                state.base(),
                Account::parse(number)?,
                None,
                || Ok(None),
            )
        };
        login(ACCOUNT).unwrap();
        assert_eq!(*api.0.borrow(), ["/v1/auth/account-id", "/v1/auth/logout"]);
        let config = ServiceConfig::load(&path).unwrap();
        assert_eq!(config.account.0.expose_number(), ACCOUNT);
        assert!(config.mode == Mode::Tun && config.selection.country.is_none());
        assert_eq!(config.protocol, ProtocolChoice::Auto);
        assert!(config.killswitch.enabled && !config.killswitch.lockdown);
        assert!(config.dns.upstreams.is_empty());
        assert_eq!(fs::metadata(dir).unwrap().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        let saved = fs::read_to_string(&path).unwrap();
        assert!(!saved.contains("demo.fake.token") && !saved.contains("://"));
        assert!(!state.file().exists());
        assert!(login("1000000000000000").is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), saved);
    }

    #[test]
    fn system_login_reuses_a_personal_uuid_once_and_never_replaces_the_machine_id() {
        let etc = StateDir::new();
        let state = StateDir::new();
        let personal = StateDir::new();
        let path = etc.base().join("dexgram-vpn/config.toml");
        let api = Mock::default();
        let account = || Account::parse(ACCOUNT).unwrap();
        save_system(&api, &path, state.base(), account(), Some("fr"), || {
            personal.load().map(Some)
        })
        .unwrap();
        let id = fs::read(personal.file()).unwrap();
        assert_eq!(fs::read(state.file()).unwrap(), id);
        assert_eq!(fs::metadata(state.file()).unwrap().mode() & 0o777, 0o600);
        let again = || {
            save_system(&api, &path, state.base(), account(), None, || {
                panic!("existing system ID must win")
            })
        };
        again().unwrap();
        assert_eq!(fs::read(state.file()).unwrap(), id);
        assert_eq!(
            ServiceConfig::load(&path)
                .unwrap()
                .selection
                .country
                .as_deref(),
            Some("FR")
        );
        let before = fs::read(&path).unwrap();
        fs::write(state.file(), "broken").unwrap();
        assert!(again().is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(fs::read(state.file()).unwrap(), b"broken");
    }

    #[test]
    fn login_changes_only_selected_toml_values() {
        let number = Account::parse(ACCOUNT).unwrap();
        let input = "# Café\ncountry = 'GB' # location\naccount_id = 'old' # user\nmode = 'socks'\nport = 4321\n";
        let mut text = Zeroizing::new(input.to_owned());
        update_profile(&mut text, &number, Some("fr")).unwrap();
        assert_eq!(
            *text,
            input
                .replace("'GB'", "\"FR\"")
                .replace("'old'", &format!("\"{ACCOUNT}\""))
        );
        let mut text = Zeroizing::new(EXAMPLE.to_owned());
        update_profile(&mut text, &number, Some("DE")).unwrap();
        assert_eq!(
            *text,
            EXAMPLE
                .replace("REPLACE_WITH_16_DIGITS", ACCOUNT)
                .replace("\"FR\"", "\"DE\"")
        );
        let custom = "mode = 'tun'\ncity = 'Paris'\n[killswitch]\nlockdown = true\nallow_lan = false\n[dns]\nupstreams = ['tls://dns.example']\n";
        let mut text = Zeroizing::new(custom.to_owned());
        update_profile(&mut text, &number, None).unwrap();
        assert_eq!(*text, format!("account_id = \"{ACCOUNT}\"\n{custom}"));
        assert!(update_profile(&mut text, &number, Some("US")).is_err());
    }

    #[test]
    fn system_login_rejects_an_invalid_country_before_requesting_the_account() {
        let error = ServiceConfig::login(
            Some("France"),
            || panic!("unexpected account request"),
            || panic!("unexpected device lookup"),
        )
        .unwrap_err();
        assert!(error.to_string().contains("country code"));
    }

    #[test]
    fn system_login_rejects_bad_credentials_and_unsafe_existing_profiles_without_writes() {
        let etc = StateDir::new();
        let state = StateDir::new();
        let path = etc.base().join("dexgram-vpn/config.toml");
        let api = Mock::default();
        let login = |number| {
            save_system(
                &api,
                &path,
                state.base(),
                Account::parse(number)?,
                None,
                || panic!("no device lookup on failure"),
            )
        };
        assert!(login("1000000000000000").is_err());
        assert!(!path.parent().unwrap().exists());
        let dir = PrivateDir::open(etc.base(), true).unwrap().unwrap();
        let broken = format!("mode = 'tun'\naccount_id = '{ACCOUNT}\n");
        dir.publish("config.toml", broken.as_bytes(), false)
            .unwrap();
        let error = login(ACCOUNT).unwrap_err();
        assert!(!format!("{error:#}").contains(ACCOUNT));
        assert_eq!(fs::read_to_string(&path).unwrap(), broken);
        let valid = EXAMPLE.replace("REPLACE_WITH_16_DIGITS", ACCOUNT);
        fs::write(&path, &valid).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(login(ACCOUNT).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let other = etc.base().join("original");
        fs::rename(&path, &other).unwrap();
        symlink(&other, &path).unwrap();
        assert!(login(ACCOUNT).is_err());
        assert!(path.is_symlink());
        assert_eq!(fs::read_to_string(&other).unwrap(), valid);
        assert!(!state.file().exists());
    }

    #[test]
    fn published_template_needs_only_an_account_and_contains_no_api_url() {
        assert!(!EXAMPLE.contains("://") && !EXAMPLE.contains(DEFAULT_ORIGIN));
        assert!(ServiceConfig::parse(EXAMPLE).is_err());
        let text = EXAMPLE.replace("REPLACE_WITH_16_DIGITS", ACCOUNT);
        let config = ServiceConfig::parse(&text).unwrap();
        assert_eq!(config.account.0.expose_number(), ACCOUNT);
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
