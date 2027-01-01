//! Under sudo, access state with the original user's privileges.
//! The root process never traverses the user's home directory.
use std::env;
use std::ffi::OsStr;
use std::fs::{File, Permissions};
use std::io::{self, Read, Seek, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use clap::ValueEnum;
use dexgram_vpn::{Account, DeviceFingerprint, PersonalProfile, ProtocolChoice};
use rustix::fs::{FileType, MemfdFlags, fstat, memfd_create};
use rustix::process::geteuid;
use zeroize::Zeroizing;

// The internal sender writes the canonical UUID with no newline.
const DEVICE_BYTES: usize = 36;
// Local device state needs no interactive prompt. A keyring prompt gets
// the switch request window less time for reaping and the socket reply.
const DEVICE_TIMEOUT: Duration = Duration::from_secs(5);
const ACCOUNT_TIMEOUT: Duration = Duration::from_secs(70);

fn sudo_caller(euid: u32, uid: Option<&OsStr>, gid: Option<&OsStr>) -> Result<Option<(u32, u32)>> {
    if euid != 0 || (uid.is_none() && gid.is_none()) {
        return Ok(None);
    }
    let parse_id = |value: Option<&OsStr>| {
        value
            .and_then(OsStr::to_str)
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|&n| n != u32::MAX)
            .context("Missing or invalid sudo identity. Check SUDO_UID and SUDO_GID.")
    };
    let uid = parse_id(uid)?;
    let gid = parse_id(gid)?;
    Ok((uid != 0).then_some((uid, gid)))
}

fn as_caller() -> Result<Option<Command>> {
    let caller = sudo_caller(
        geteuid().as_raw(),
        env::var_os("SUDO_UID").as_deref(),
        env::var_os("SUDO_GID").as_deref(),
    )?;
    let Some((uid, gid)) = caller else {
        return Ok(None);
    };
    // The child looks up its own UID's home directory even under sudo -H.
    let mut child = Command::new("/proc/self/exe");
    child.uid(uid).gid(gid).env_clear().current_dir("/");
    for name in ["XDG_STATE_HOME", "XDG_CONFIG_HOME", "PATH"] {
        if let Some(value) = env::var_os(name) {
            child.env(name, value);
        }
    }
    child
        .env("XDG_RUNTIME_DIR", format!("/run/user/{uid}"))
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path=/run/user/{uid}/bus"),
        );
    Ok(Some(child))
}

/// Personal login and logout run unprivileged even under sudo.
pub fn manage_as_caller() -> Result<()> {
    if let Some(mut child) = as_caller()? {
        for name in [
            "DEXGRAM_BACKEND_URL",
            "DEXGRAM_PIN_PRIMARY",
            "DEXGRAM_PIN_BACKUP",
        ] {
            if let Some(value) = env::var_os(name) {
                child.env(name, value);
            }
        }
        let error = child.args(env::args_os().skip(1)).exec();
        return Err(error).context("Cannot manage the account as the original sudo user.");
    }
    Ok(())
}

pub fn for_caller() -> Result<DeviceFingerprint> {
    let Some(child) = as_caller()? else {
        return DeviceFingerprint::load();
    };
    read_caller_device(child, false)?.context("Missing device ID for the original sudo user.")
}

/// Never open a user's state directory as root or create personal files for a service.
pub fn existing_for_caller() -> Result<Option<DeviceFingerprint>> {
    let Some(child) = as_caller()? else {
        return Ok(None);
    };
    read_caller_device(child, true)
}

fn read_caller_device(
    mut child: Command,
    existing_only: bool,
) -> Result<Option<DeviceFingerprint>> {
    child
        .arg("internal-device-id")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    if existing_only {
        child.arg("--existing-only");
    }
    let output = dexgram_vpn::run_helper(&mut child, DEVICE_BYTES, DEVICE_TIMEOUT, None)
        .context("Cannot load the device ID as the original sudo user.")?;
    ensure!(
        output.status.success(),
        "Device ID unavailable for the original sudo user."
    );
    if existing_only && output.stdout.is_empty() {
        return Ok(None);
    }
    let id = std::str::from_utf8(&output.stdout).context("Invalid local device ID response.")?;
    DeviceFingerprint::parse(id).map(Some)
}

pub fn send_to_parent(existing_only: bool) -> Result<()> {
    let stdout = io::stdout();
    ensure!(
        !geteuid().is_root() && FileType::from_raw_mode(fstat(&stdout)?.st_mode) == FileType::Fifo,
        "This internal command can only read the device ID under sudo."
    );
    let id = if existing_only {
        let Some(id) = DeviceFingerprint::existing()? else {
            return Ok(());
        };
        id
    } else {
        DeviceFingerprint::load()?
    };
    stdout.lock().write_all(id.as_str().as_bytes())?;
    Ok(())
}

/// The unprivileged process reads its own profile. The account travels
/// through a private anonymous file descriptor, never through arguments or the environment.
pub fn personal_profile(
    origin: Option<&str>,
    stop: Option<&AtomicBool>,
) -> Result<PersonalProfile> {
    let Some(mut child) = as_caller()? else {
        return PersonalProfile::read(origin, stop);
    };
    let mut transfer = File::from(memfd_create("dexgram-account", MemfdFlags::CLOEXEC)?);
    transfer.set_permissions(Permissions::from_mode(0o600))?;
    child
        .arg("internal-account")
        .args(origin)
        .stdin(Stdio::null())
        .stdout(Stdio::from(transfer.try_clone()?));
    let output = dexgram_vpn::run_helper(&mut child, 0, ACCOUNT_TIMEOUT, stop)
        .context("Cannot read the original sudo user's account.")?;
    ensure!(
        output.status.success(),
        "Cannot load the saved account of the original sudo user."
    );
    transfer.rewind()?;
    // A transport name, one newline and at most one canonical account number.
    const MAX_RESPONSE: usize = 5 + 1 + 16;
    let mut raw = Zeroizing::new(String::with_capacity(MAX_RESPONSE + 1));
    transfer
        .take(MAX_RESPONSE as u64 + 1)
        .read_to_string(&mut raw)?;
    parse_profile(&raw, origin.is_some())
}

fn parse_profile(raw: &str, allow_account: bool) -> Result<PersonalProfile> {
    const INVALID: &str = "Invalid local profile response.";
    let (name, number) = raw.split_once('\n').context(INVALID)?;
    let protocol = ProtocolChoice::from_str(name, false).map_err(|_| anyhow::anyhow!(INVALID))?;
    let account = if number.is_empty() {
        None
    } else {
        ensure!(
            allow_account && number.len() == 16 && number.bytes().all(|n| n.is_ascii_digit()),
            INVALID
        );
        Some(Account::parse(number)?)
    };
    Ok(PersonalProfile { account, protocol })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sudo_profile_channel_only_accepts_a_known_choice_and_an_optional_account() -> Result<()>
    {
        for choice in [
            ProtocolChoice::Auto,
            ProtocolChoice::Http2,
            ProtocolChoice::Http3,
        ] {
            let mut raw = format!("{}\n", choice.name());
            let preferences = parse_profile(&raw, false)?;
            assert!(preferences.account.is_none());
            assert_eq!(preferences.protocol, choice);
            raw.push_str("0123456789012345");
            let login = parse_profile(&raw, true)?;
            assert!(login.account.is_some());
            assert_eq!(login.protocol, choice);
            assert!(parse_profile(&raw, false).is_err());
        }
        for invalid in [
            "",
            "http3",
            "http3\n123",
            "http2\n01234567890123456",
            "http3\n\n",
            "private\n",
        ] {
            let error = parse_profile(invalid, true).err().unwrap();
            assert_eq!(error.to_string(), "Invalid local profile response.");
        }
        Ok(())
    }

    #[test]
    fn user_and_direct_root_load_their_own_device() {
        assert_eq!(
            sudo_caller(1000, Some("0".as_ref()), Some("0".as_ref())).unwrap(),
            None
        );
        assert_eq!(sudo_caller(0, None, None).unwrap(), None);
        assert_eq!(
            sudo_caller(0, Some("0".as_ref()), Some("0".as_ref())).unwrap(),
            None
        );
    }

    #[test]
    fn sudo_uses_the_callers_uid_and_gid_or_stops_if_ambiguous() {
        let uid = Some(OsStr::new("1000"));
        let gid = Some(OsStr::new("100"));
        assert_eq!(sudo_caller(0, uid, gid).unwrap(), Some((1000, 100)));
        assert!(sudo_caller(0, None, gid).is_err());
        assert!(sudo_caller(0, uid, None).is_err());
        assert!(sudo_caller(0, Some("4294967295".as_ref()), gid).is_err());
        assert!(sudo_caller(0, Some("bad".as_ref()), gid).is_err());
    }
}
