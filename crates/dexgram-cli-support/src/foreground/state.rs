//! Per-user lifetime lock, bounded status and installation identity.
//! Provisioning requires a foreground lock or a service reservation.
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use dexgram_core::DeviceFingerprint;
use fs2::FileExt;

use crate::status::{MAX_REPLY_BYTES, Status};
use crate::trusttunnel::ProtocolChoice;

const INSTANCE: &str = "session.lock";
const SNAPSHOT: &str = "status.json";
const DEVICE: &str = "device-id";
const LOGINS: &str = "accounts.lock";
const DESKTOP: &str = "desktop.lock";
const ACTIVATION: &str = "desktop.show";
const APPEARANCE: &str = "gui.toml";
const CONFIG: &str = "config.toml";
const MAX_CONFIG_BYTES: u64 = 8192;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Preferences {
    #[serde(default)]
    protocol: ProtocolChoice,
}

// Only the personal CLI reads this file. The system service receives a
// validated choice, never the path or contents of the user's profile.
pub(super) fn protocol(dir: &Path, requested: Option<ProtocolChoice>) -> Result<ProtocolChoice> {
    if let Some(choice) = requested {
        return Ok(choice);
    }
    let path = dir.join(CONFIG);
    if !inspect(dir, true)? || !inspect(&path, false)? {
        return Ok(ProtocolChoice::default());
    }
    let mut text = String::new();
    open(&path, false)?
        .take(MAX_CONFIG_BYTES + 1)
        .read_to_string(&mut text)
        .context("Cannot read config.toml.")?;
    ensure!(
        text.len() as u64 <= MAX_CONFIG_BYTES,
        "Oversized config.toml."
    );
    let settings: Preferences = toml::from_str(&text).map_err(|_| {
        anyhow::anyhow!("Invalid config.toml. Set protocol to auto, http2 or http3.")
    })?;
    Ok(settings.protocol)
}

fn check_entry(meta: &fs::Metadata, directory: bool) -> Result<()> {
    ensure!(
        if directory {
            meta.is_dir()
        } else {
            meta.is_file()
        },
        "Unexpected file type in DexGram VPN state."
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            meta.uid() == rustix::process::geteuid().as_raw()
                && meta.mode() & 0o077 == 0
                && (directory || meta.nlink() == 1),
            "DexGram VPN state must be private and owned by the current user."
        );
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        ensure!(
            meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "DexGram VPN state must not use a reparse point."
        );
    }
    Ok(())
}

fn inspect(path: &Path, directory: bool) -> Result<bool> {
    match path.symlink_metadata() {
        Ok(meta) => {
            check_entry(&meta, directory)?;
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).context("Cannot inspect DexGram VPN state."),
    }
}

fn open(path: &Path, create: bool) -> Result<File> {
    inspect(path, false)?;
    let mut options = OpenOptions::new();
    options.read(true).write(create).create(create);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(i32::try_from(
            (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits(),
        )?);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options
        .open(path)
        .context("Cannot open DexGram VPN state.")?;
    check_entry(&file.metadata()?, false)?;
    Ok(file)
}

fn lock_acquired(result: io::Result<()>) -> Result<bool> {
    match result {
        Ok(()) => Ok(true),
        Err(error) if error.raw_os_error() == fs2::lock_contended_error().raw_os_error() => {
            Ok(false)
        }
        Err(error) => Err(error).context("Cannot lock DexGram VPN state."),
    }
}

fn try_lock(file: &File) -> Result<bool> {
    lock_acquired(FileExt::try_lock_exclusive(file))
}

// Serialize startup, status queries and stop requests. The lifetime lock
// remains held across all network operations. This shorter lock never does.
fn snapshot_file(dir: &Path) -> Result<File> {
    let file = open(&dir.join(SNAPSHOT), true)?;
    let start = Instant::now();
    while !try_lock(&file)? {
        ensure!(
            start.elapsed() < Duration::from_secs(1),
            "Timed out waiting for VPN status."
        );
        thread::sleep(Duration::from_millis(10));
    }
    Ok(file)
}

fn read_status(file: &File) -> Result<Status> {
    let mut text = String::new();
    file.take(MAX_REPLY_BYTES as u64 + 1)
        .read_to_string(&mut text)?;
    ensure!(text.len() <= MAX_REPLY_BYTES, "Oversized VPN status.");
    Status::decode_foreground(&text)
}

fn write_status(mut file: &File, status: Status) -> Result<()> {
    use std::io::Seek;
    let bytes = status.encode()?;
    file.rewind()?;
    file.set_len(0)?;
    file.write_all(&bytes).context("Cannot publish VPN status.")
}

pub(super) fn query(dir: &Path, stop: bool) -> Result<Status> {
    if !inspect(dir, true)? {
        return Ok(Status::disconnected());
    }
    let snapshot = snapshot_file(dir)?;
    let instance = open(&dir.join(INSTANCE), true)?;
    // Only an exclusive holder is a foreground session. A shared holder
    // preparing the service's device ID must not intercept its stop request.
    if lock_acquired(FileExt::try_lock_shared(&instance))? {
        // A crash can leave a well-formed snapshot behind. Never trust it.
        snapshot.set_len(0)?;
        return Ok(Status::disconnected());
    }
    if stop {
        write_status(&snapshot, Status::stopping())?;
        return Ok(Status::stopping());
    }
    read_status(&snapshot)
}

fn prepare_dir(dir: &Path) -> Result<()> {
    if !inspect(dir, true)? {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(dir)
            .context("Cannot create the DexGram VPN state directory.")?;
        check_entry(&dir.symlink_metadata()?, true)?;
    }
    Ok(())
}

pub(super) fn change_login<T>(dir: &Path, change: impl FnOnce() -> Result<T>) -> Result<T> {
    prepare_dir(dir)?;
    let file = open(&dir.join(LOGINS), true)?;
    ensure!(try_lock(&file)?, "Another account change is in progress.");
    change()
}

// The native stores have no shared, scoped enumeration API. Index only
// custom API hashes with empty files. The account stays in the OS vault.
const ORIGIN: &str = "login-";

pub(super) fn index_origin(dir: &Path, id: &str) -> Result<()> {
    ensure!(
        super::uninstall::hash_string(id),
        "Invalid API fingerprint."
    );
    let path = dir.join(format!("{ORIGIN}{id}"));
    let marker = open(&path, true)?;
    ensure!(
        marker.metadata()?.len() == 0,
        "Move the modified login marker {} aside before saving this account.",
        path.display()
    );
    Ok(())
}

pub(super) fn remove_origin(dir: &Path, id: &str) -> Result<()> {
    ensure!(
        super::uninstall::hash_string(id),
        "Invalid API fingerprint."
    );
    let marker = dir.join(format!("{ORIGIN}{id}"));
    if inspect(&marker, false)? {
        if marker.metadata()?.len() != 0 {
            crate::diagnostic(format_args!(
                "Kept modified login marker {}.",
                marker.display()
            ));
            return Ok(());
        }
        fs::remove_file(marker)?;
    }
    Ok(())
}

pub(super) fn remove_origins(dir: &Path, forget: impl Fn(&str) -> Result<()>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if let Some(id) = name.to_str().and_then(|name| name.strip_prefix(ORIGIN))
            && super::uninstall::hash_string(id)
            && inspect(&entry.path(), false)?
        {
            // The name identifies the vault entry even if the file was edited.
            forget(id)?;
            remove_origin(dir, id)?;
        }
    }
    Ok(())
}

// Remove only the small, canonical file emitted by the desktop. Comments,
// unknown keys and manual edits cannot be reconstructed after an uninstall.
fn generated_settings(file: File) -> Result<bool> {
    #[derive(serde::Deserialize, serde::Serialize)]
    #[serde(deny_unknown_fields)]
    struct Overrides {
        language: Option<String>,
        appearance: Option<String>,
    }
    const MAX_BYTES: u64 = 1024;
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_BYTES {
        return Ok(false);
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Ok(false);
    };
    let Ok(settings) = toml::from_str::<Overrides>(text) else {
        return Ok(false);
    };
    Ok(matches!(
        settings.language.as_deref(),
        None | Some("fr" | "en" | "es" | "de")
    ) && matches!(
        settings.appearance.as_deref(),
        None | Some("dark" | "light")
    ) && toml::to_string(&settings)? == text)
}

fn remove_desktop_files(dir: &Path) -> Result<()> {
    for name in [ACTIVATION, APPEARANCE, DESKTOP] {
        let path = dir.join(name);
        if !inspect(&path, false)? {
            continue;
        }
        let generated = if name == APPEARANCE {
            generated_settings(open(&path, false)?)?
        } else {
            path.symlink_metadata()?.len() == 0
        };
        if generated {
            fs::remove_file(&path).with_context(|| format!("Cannot remove {name}."))?;
        } else {
            crate::diagnostic(format_args!("Kept an edited {name}."));
        }
    }
    Ok(())
}

/// Ask the live owner to stop before removing any state. Only the known
/// private files are ours. Never recurse into an application data directory.
pub(super) fn uninstall(dir: &Path, forget: impl FnOnce() -> Result<()>) -> Result<()> {
    prepare_dir(dir)?;
    let logins = open(&dir.join(LOGINS), true)?;
    ensure!(try_lock(&logins)?, "Another account change is in progress.");
    // Keep the desktop from starting while its account and files disappear.
    let desktop = open(&dir.join(DESKTOP), true)?;
    ensure!(
        try_lock(&desktop)?,
        "Quit the desktop before removing DexGram VPN."
    );
    let device = dir.join(DEVICE);
    inspect(&device, false)?;
    // Login, catalog, token, logout and the bounded engine shutdown can all
    // still be pending when a foreground connection is cancelled.
    let deadline = Instant::now() + Duration::from_secs(100);
    let (snapshot, instance) = loop {
        let snapshot = snapshot_file(dir)?;
        let instance = open(&dir.join(INSTANCE), true)?;
        if try_lock(&instance)? {
            break (snapshot, instance);
        }
        ensure!(
            Instant::now() < deadline,
            "The VPN is still stopping. Retry --uninstall once it has stopped."
        );
        write_status(&snapshot, Status::stopping())?;
        drop(snapshot);
        thread::sleep(Duration::from_millis(150));
    };
    forget()?;
    for name in [DEVICE, SNAPSHOT, INSTANCE, LOGINS] {
        let path = dir.join(name);
        if inspect(&path, false)? {
            fs::remove_file(path).with_context(|| format!("Cannot remove {name}."))?;
        }
    }
    remove_desktop_files(dir)?;
    drop((snapshot, instance, logins, desktop));
    super::uninstall::remove_empty_dir(dir)
}

pub(super) struct SessionLock {
    dir: PathBuf,
    _instance: File,
}

impl SessionLock {
    /// The service serializes workers. Exclude foreground starts and removal
    /// until the ID request completes, leaving status and stop to the service.
    pub(super) fn for_service(dir: PathBuf) -> Result<Self> {
        prepare_dir(&dir)?;
        let instance = open(&dir.join(INSTANCE), true)?;
        ensure!(
            lock_acquired(FileExt::try_lock_shared(&instance))?,
            "A foreground session is running. Use status or disconnect first."
        );
        Ok(Self {
            dir,
            _instance: instance,
        })
    }

    pub(super) fn acquire(
        dir: PathBuf,
        check_service_idle: Option<fn() -> Result<()>>,
    ) -> Result<Self> {
        prepare_dir(&dir)?;
        let snapshot = snapshot_file(&dir)?;
        let instance = open(&dir.join(INSTANCE), true)?;
        ensure!(
            try_lock(&instance)?,
            "Another DexGram VPN session is running. Use status or disconnect."
        );
        // The service could have connected while the user was at the account
        // prompt. Recheck under the lock before publishing a foreground owner.
        if let Some(check_idle) = check_service_idle {
            check_idle()?;
        }
        write_status(&snapshot, Status::default())?;
        Ok(Self {
            dir,
            _instance: instance,
        })
    }

    pub(super) fn stopping(&self) -> Result<bool> {
        Ok(read_status(&snapshot_file(&self.dir)?)?.is_stopping())
    }

    pub(super) fn publish(&self, status: Status) -> Result<bool> {
        let snapshot = snapshot_file(&self.dir)?;
        if read_status(&snapshot)?.is_stopping() {
            return Ok(false);
        }
        write_status(&snapshot, status)?;
        Ok(true)
    }

    pub(super) fn release(self) -> Result<()> {
        let snapshot = snapshot_file(&self.dir)?;
        snapshot.set_len(0)?;
        drop(self);
        Ok(())
    }

    pub(super) fn device(&self) -> Result<DeviceFingerprint> {
        let path = self.dir.join(DEVICE);
        if !inspect(&path, false)? {
            let mut new = tempfile::NamedTempFile::new_in(&self.dir)?;
            writeln!(new, "{}", uuid::Uuid::new_v4())?;
            new.as_file().sync_all()?;
            new.persist_noclobber(&path)
                .context("Cannot save the installation ID.")?;
        }
        let mut raw = String::new();
        open(&path, false)?.take(38).read_to_string(&mut raw)?;
        if raw.len() > 37 {
            bail!("Invalid installation ID. Restore the original device-id file.");
        }
        DeviceFingerprint::parse(&raw)
            .context("Cannot read the installation ID. Restore the original device-id file.")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_uses_the_flag_then_the_private_file_then_auto() -> Result<()> {
        let home = tempfile::tempdir()?;
        let dir = home.path().join("DexGram VPN");
        assert_eq!(protocol(&dir, None)?, ProtocolChoice::Auto);
        assert!(!dir.exists());
        prepare_dir(&dir)?;
        let path = dir.join(CONFIG);
        drop(open(&path, true)?);
        for choice in [
            ProtocolChoice::Auto,
            ProtocolChoice::Http2,
            ProtocolChoice::Http3,
        ] {
            let text = format!("protocol = \"{}\"\n", choice.name());
            fs::write(&path, &text)?;
            assert_eq!(protocol(&dir, None)?, choice);
            assert_eq!(
                protocol(&dir, Some(ProtocolChoice::Auto))?,
                ProtocolChoice::Auto
            );
            assert_eq!(fs::read_to_string(&path)?, text);
        }
        for invalid in [
            "protocol = 'private'",
            "protocol = 'http3'\nprotocol = 'http2'",
            "protocol = 'http2'\naccount_id = 'private'",
        ] {
            fs::write(&path, invalid)?;
            assert!(
                !protocol(&dir, None)
                    .unwrap_err()
                    .to_string()
                    .contains("private")
            );
        }
        fs::write(&path, " ".repeat(8193))?;
        assert!(protocol(&dir, None).is_err());
        Ok(())
    }

    #[test]
    fn uninstall_waits_for_the_owner_and_keeps_unrelated_files() -> Result<()> {
        let home = tempfile::tempdir()?;
        let dir = home.path().join("DexGram VPN");
        let session = SessionLock::acquire(dir.clone(), None)?;
        session.device()?;
        let id = "a".repeat(64);
        change_login(&dir, || index_origin(&dir, &id))?;
        fs::write(dir.join("login-not-an-id"), b"user")?;
        let owner = thread::spawn(move || -> Result<()> {
            let deadline = Instant::now() + Duration::from_secs(3);
            while !session.stopping()? {
                ensure!(Instant::now() < deadline, "Missing stop request.");
                thread::sleep(Duration::from_millis(5));
            }
            session.release()
        });
        let removed = std::cell::Cell::new(0);
        uninstall(&dir, || {
            remove_origins(&dir, |key| {
                assert_eq!(key, id);
                removed.set(removed.get() + 1);
                Ok(())
            })
        })?;
        owner.join().unwrap()?;
        assert_eq!(removed.get(), 1);
        assert_eq!(fs::read(dir.join("login-not-an-id"))?, b"user");
        assert_eq!(fs::read_dir(&dir)?.count(), 1);
        Ok(())
    }

    #[test]
    fn uninstall_requires_an_idle_desktop_and_keeps_edited_preferences() -> Result<()> {
        let home = tempfile::tempdir()?;
        let dir = home.path().join("DexGram VPN");
        prepare_dir(&dir)?;
        let lease = open(&dir.join(DESKTOP), true)?;
        assert!(try_lock(&lease)?);
        assert!(
            uninstall(&dir, || panic!("unexpected vault change"))
                .unwrap_err()
                .to_string()
                .contains("Quit the desktop")
        );
        drop(lease);
        let settings = dir.join(APPEARANCE);
        let activation = dir.join(ACTIVATION);
        let edited = b"language = \"fr\"\n# keep this comment\n";
        open(&settings, true)?.write_all(edited)?;
        open(&activation, true)?.write_all(b"mine")?;
        uninstall(&dir, || Ok(()))?;
        assert_eq!(fs::read(&settings)?, edited);
        assert_eq!(fs::read(&activation)?, b"mine");
        fs::write(&settings, b"language = \"fr\"\nappearance = \"dark\"\n")?;
        fs::write(&activation, [])?;
        uninstall(&dir, || Ok(()))?;
        assert!(!dir.try_exists()?);
        Ok(())
    }

    #[test]
    fn uninstall_forgets_the_login_but_preserves_an_edited_marker() -> Result<()> {
        let home = tempfile::tempdir()?;
        let dir = home.path().join("DexGram VPN");
        let id = "b".repeat(64);
        change_login(&dir, || index_origin(&dir, &id))?;
        let marker = dir.join(format!("login-{id}"));
        fs::write(&marker, b"edited")?;
        assert!(index_origin(&dir, &id).is_err());
        let forgotten = std::cell::Cell::new(false);
        uninstall(&dir, || {
            remove_origins(&dir, |key| {
                assert_eq!(key, id);
                forgotten.set(true);
                Ok(())
            })
        })?;
        assert!(forgotten.get());
        assert_eq!(fs::read(marker)?, b"edited");
        assert_eq!(fs::read_dir(dir)?.count(), 1);
        Ok(())
    }

    #[test]
    fn a_locked_vault_preserves_the_device_and_origin_for_retry() -> Result<()> {
        let home = tempfile::tempdir()?;
        let dir = home.path().join("DexGram VPN");
        let id = "f".repeat(64);
        let session = SessionLock::acquire(dir.clone(), None)?;
        let device = session.device()?;
        session.release()?;
        change_login(&dir, || index_origin(&dir, &id))?;
        let failed = uninstall(&dir, || remove_origins(&dir, |_| bail!("Locked")));
        assert!(failed.is_err());
        assert!(dir.join(format!("login-{id}")).is_file());
        let session = SessionLock::acquire(dir.clone(), None)?;
        assert_eq!(device.as_str(), session.device()?.as_str());
        session.release()?;
        uninstall(&dir, || remove_origins(&dir, |_| Ok(())))?;
        assert!(!dir.exists());
        Ok(())
    }

    #[test]
    fn a_service_started_during_the_prompt_prevents_foreground_publication() -> Result<()> {
        let home = tempfile::tempdir()?;
        let dir = home.path().join("private");
        let result = SessionLock::acquire(dir.clone(), Some(|| bail!("Service busy.")));
        let error = result.err().context("Unexpected foreground session.")?;
        assert_eq!(error.to_string(), "Service busy.");
        assert!(fs::read(dir.join(SNAPSHOT))?.is_empty());
        assert!(!dir.join(DEVICE).exists());
        SessionLock::acquire(dir, None)?.release()
    }

    #[test]
    fn service_device_access_excludes_foreground_without_claiming_its_status() -> Result<()> {
        let home = tempfile::tempdir()?;
        let dir = home.path().join("private");
        let service = SessionLock::for_service(dir.clone())?;
        assert!(SessionLock::acquire(dir.clone(), None).is_err());
        assert!(query(&dir, false)?.is_disconnected());
        assert!(query(&dir, true)?.is_disconnected());
        assert!(fs::read(dir.join(SNAPSHOT))?.is_empty());
        assert!(!dir.join(DEVICE).exists());
        let device = service.device()?;
        drop(service);
        let foreground = SessionLock::acquire(dir.clone(), None)?;
        assert!(SessionLock::for_service(dir.clone()).is_err());
        assert_eq!(foreground.device()?.as_str(), device.as_str());
        assert!(query(&dir, true)?.is_stopping());
        foreground.release()
    }

    #[test]
    fn only_a_live_owner_can_publish_and_a_stop_request_wins() -> Result<()> {
        let home = tempfile::tempdir()?;
        let dir = home.path().join("DexGram VPN");
        assert_eq!(query(&dir, false)?.render(), "Disconnected.");
        assert!(!dir.exists());
        let session = SessionLock::acquire(dir.clone(), None)?;
        assert!(SessionLock::acquire(dir.clone(), None).is_err());
        assert_eq!(query(&dir, false)?.render(), "Connecting.");
        assert!(query(&dir, true)?.is_stopping());
        assert!(!session.publish(Status::default())?);
        assert!(session.stopping()?);
        drop(session);
        assert_eq!(query(&dir, false)?.render(), "Disconnected.");
        let next = SessionLock::acquire(dir.clone(), None)?;
        assert!(!next.stopping()?);
        next.release()?;
        assert!(fs::read(dir.join(SNAPSHOT))?.is_empty());
        Ok(())
    }

    #[test]
    fn a_verified_foreground_tun_has_no_proxy_port_or_persistent_kill_switch() -> Result<()> {
        let home = tempfile::tempdir()?;
        let dir = home.path().join("private");
        let session = SessionLock::acquire(dir.clone(), None)?;
        let mut status = Status::decode(
            r#"{"version":1,"state":"connecting","server":{"country":"CA","city":"Québec","domain":"ca.test"}}"#,
        )?;
        status.connected_tun(false, crate::status::Dns::Default, false);
        assert!(session.publish(status.clone())?);
        let reply: serde_json::Value = serde_json::from_slice(&query(&dir, false)?.encode()?)?;
        assert_eq!(reply["state"], "connected");
        assert_eq!(
            reply["connection"],
            serde_json::json!({
                "mode":"tun","killSwitch":false,"dns":"default","dnsWarning":false,"lanDnsOnly":false
            })
        );
        for field in ["killSwitch", "dnsWarning", "lanDnsOnly", "dns", "port"] {
            let mut unsupported = reply.clone();
            unsupported["connection"][field] = match field {
                "dns" => "custom".into(),
                "port" => 1080.into(),
                _ => true.into(),
            };
            assert!(Status::decode_foreground(&unsupported.to_string()).is_err());
        }
        status.recovering();
        assert!(session.publish(status)?);
        assert!(!query(&dir, false)?.connected());
        assert!(query(&dir, true)?.is_stopping());
        session.release()?;
        assert_eq!(query(&dir, false)?.render(), "Disconnected.");
        Ok(())
    }

    #[test]
    fn malformed_or_unsupported_snapshots_are_unknown_while_the_owner_is_alive() -> Result<()> {
        let home = tempfile::tempdir()?;
        let dir = home.path().join("private");
        let session = SessionLock::acquire(dir.clone(), None)?;
        let invalid_mode = r#"{"version":1,"state":"connected","server":{"country":"CA","city":"Québec","domain":"ca.test"},"connection":{"mode":"tun","killSwitch":true,"dns":"default","dnsWarning":false,"lanDnsOnly":false}}"#;
        for invalid in [
            invalid_mode,
            "private-value",
            &"x".repeat(MAX_REPLY_BYTES + 1),
        ] {
            fs::write(dir.join(SNAPSHOT), invalid)?;
            let result = query(&dir, false);
            let mut json = Vec::new();
            let error = crate::status::write_json(result, &mut json).unwrap_err();
            assert!(!format!("{error:#}").contains("private-value"));
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&json)?,
                serde_json::json!({"version":1,"state":"unavailable","reason":"control"})
            );
        }
        // A corrupt status should not prevent the owner from being stopped.
        assert!(query(&dir, true)?.is_stopping());
        assert!(session.stopping()?);
        session.release()
    }

    #[test]
    fn only_device_provisioning_creates_an_id_and_corruption_never_replaces_it() -> Result<()> {
        let home = tempfile::tempdir()?;
        let dir = home.path().join("private");
        let first = SessionLock::acquire(dir.clone(), None)?;
        assert!(!dir.join(DEVICE).exists());
        let id = first.device()?;
        first.release()?;
        let second = SessionLock::acquire(dir.clone(), None)?;
        assert_eq!(id.as_str(), second.device()?.as_str());
        fs::write(dir.join(DEVICE), "private-broken-value")?;
        let error = second.device().err().context("Regenerated an invalid ID")?;
        assert!(!format!("{error:#}").contains("private-broken-value"));
        assert_eq!(
            fs::read_to_string(dir.join(DEVICE))?,
            "private-broken-value"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_and_shared_state_are_rejected() -> Result<()> {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let home = tempfile::tempdir()?;
        let dir = home.path().join("private");
        let session = SessionLock::acquire(dir.clone(), None)?;
        symlink(dir.join(SNAPSHOT), dir.join(DEVICE))?;
        assert!(session.device().is_err());
        session.release()?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;
        assert!(query(&dir, false).is_err());
        Ok(())
    }
}
