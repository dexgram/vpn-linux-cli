//! Per-user lifetime lock, bounded status and installation identity.
//! Only the process holding the lifetime lock can provision a new device.
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use dexgram_core::DeviceFingerprint;
use fs2::FileExt;

use crate::status::{MAX_REPLY_BYTES, Status};

const INSTANCE: &str = "session.lock";
const SNAPSHOT: &str = "status.json";
const DEVICE: &str = "device-id";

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
        options
            .mode(0o600)
            .custom_flags(i32::try_from(rustix::fs::OFlags::NOFOLLOW.bits())?);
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

fn try_lock(file: &File) -> Result<bool> {
    match FileExt::try_lock_exclusive(file) {
        Ok(()) => Ok(true),
        Err(error) if error.raw_os_error() == fs2::lock_contended_error().raw_os_error() => {
            Ok(false)
        }
        Err(error) => Err(error).context("Cannot lock DexGram VPN state."),
    }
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
    if try_lock(&instance)? {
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

pub(super) struct SessionLock {
    dir: PathBuf,
    _instance: File,
}

impl SessionLock {
    pub(super) fn acquire(dir: PathBuf) -> Result<Self> {
        if !inspect(&dir, true)? {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder
                .create(&dir)
                .context("Cannot create the DexGram VPN state directory.")?;
            check_entry(&dir.symlink_metadata()?, true)?;
        }
        let snapshot = snapshot_file(&dir)?;
        let instance = open(&dir.join(INSTANCE), true)?;
        ensure!(
            try_lock(&instance)?,
            "Another DexGram VPN session is running. Use status or disconnect."
        );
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
    fn only_a_live_owner_can_publish_and_a_stop_request_wins() -> Result<()> {
        let home = tempfile::tempdir()?;
        let dir = home.path().join("DexGram VPN");
        assert_eq!(query(&dir, false)?.render(), "Disconnected.");
        assert!(!dir.exists());
        let session = SessionLock::acquire(dir.clone())?;
        assert!(SessionLock::acquire(dir.clone()).is_err());
        assert_eq!(query(&dir, false)?.render(), "Connecting.");
        assert!(query(&dir, true)?.is_stopping());
        assert!(!session.publish(Status::default())?);
        assert!(session.stopping()?);
        drop(session);
        assert_eq!(query(&dir, false)?.render(), "Disconnected.");
        let next = SessionLock::acquire(dir.clone())?;
        assert!(!next.stopping()?);
        next.release()?;
        assert!(fs::read(dir.join(SNAPSHOT))?.is_empty());
        Ok(())
    }

    #[test]
    fn a_verified_foreground_tun_has_no_proxy_port_or_persistent_kill_switch() -> Result<()> {
        let home = tempfile::tempdir()?;
        let dir = home.path().join("private");
        let session = SessionLock::acquire(dir.clone())?;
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
        let session = SessionLock::acquire(dir.clone())?;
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
        let first = SessionLock::acquire(dir.clone())?;
        assert!(!dir.join(DEVICE).exists());
        let id = first.device()?;
        first.release()?;
        let second = SessionLock::acquire(dir.clone())?;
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
        let session = SessionLock::acquire(dir.clone())?;
        symlink(dir.join(SNAPSHOT), dir.join(DEVICE))?;
        assert!(session.device().is_err());
        session.release()?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;
        assert!(query(&dir, false).is_err());
        Ok(())
    }
}
