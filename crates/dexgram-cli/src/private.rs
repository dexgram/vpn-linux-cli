//! Private CLI files. All file operations are relative to the verified
//! directory descriptor.
use std::fs::{DirBuilder, File};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, ensure};
use rustix::fs::{
    AtFlags, FlockOperation, Mode, OFlags, RenameFlags, flock, open, openat, renameat_with,
    unlinkat,
};
use rustix::io::{Errno, retry_on_intr};
use rustix::process::geteuid;
use zeroize::Zeroizing;

const NO_LINK: OFlags = OFlags::CLOEXEC.union(OFlags::NOFOLLOW);

pub(crate) const MAX_PROFILE: u64 = 8192;

// Under sudo the unprivileged helper has no HOME and needs the UID lookup.
pub(crate) fn home_dir() -> Option<std::path::PathBuf> {
    std::env::home_dir().filter(|path| path.is_absolute())
}

pub(crate) struct PrivateDir(File);

/// The directory change is visible, but may be lost after a crash.
/// Preserve any external dependencies until the change is durable.
#[derive(Debug)]
pub(crate) enum DirectorySyncFailed {
    Published,
    Removed,
}

impl std::fmt::Display for DirectorySyncFailed {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let change = match self {
            Self::Published => "published",
            Self::Removed => "removed",
        };
        write!(
            out,
            "File {change}, but the directory could not be synchronized."
        )
    }
}

#[must_use = "keep the directory lock for the entire protected operation"]
pub(crate) struct LockedDir {
    dir: PrivateDir,
}

impl std::ops::Deref for LockedDir {
    type Target = PrivateDir;

    fn deref(&self) -> &PrivateDir {
        &self.dir
    }
}

impl Drop for LockedDir {
    fn drop(&mut self) {
        // A concurrent fork can retain a copy until exec, even with CLOEXEC.
        // Explicitly unlock this open file description before closing our
        // descriptor so a finished TUN cannot be mistaken for a live one.
        if let Err(error) = retry_on_intr(|| flock(&self.dir.0, FlockOperation::Unlock)) {
            crate::warn(format_args!("cannot unlock the private directory. {error}"));
        }
    }
}

impl PrivateDir {
    pub fn open(base: &Path, create: bool) -> Result<Option<Self>> {
        let path = base.join("dexgram-vpn");
        Self::open_path(&path, create)
    }

    pub fn open_path(path: &Path, create: bool) -> Result<Option<Self>> {
        if create {
            DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(path)
                .context("Cannot create the private dexgram-vpn directory.")?;
        }
        let dir = match open(
            path,
            NO_LINK | OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        ) {
            Ok(fd) => File::from(fd),
            Err(Errno::NOENT) if !create => return Ok(None),
            Err(error) => {
                return Err(error)
                    .context("Cannot open the dexgram-vpn directory without following a symlink.");
            }
        };
        let info = dir.metadata()?;
        ensure!(
            info.uid() == geteuid().as_raw() && info.mode() & 0o077 == 0,
            "The directory must be private (mode 700) and owned by the current user."
        );
        Ok(Some(Self(dir)))
    }

    pub fn lock(self) -> Result<LockedDir> {
        flock(&self.0, FlockOperation::LockExclusive).context("Cannot lock the directory.")?;
        Ok(LockedDir { dir: self })
    }

    pub fn try_lock(self) -> Result<Option<LockedDir>> {
        match flock(&self.0, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(Some(LockedDir { dir: self })),
            Err(Errno::AGAIN) => Ok(None),
            Err(error) => Err(error).context("Cannot acquire the directory lock."),
        }
    }

    pub fn read(&self, name: &str, limit: u64) -> Result<Option<Zeroizing<String>>> {
        self.read_locked(name, limit, FlockOperation::LockShared)
    }

    // A personal profile lookup can run on a switch worker. Do not strand
    // disconnect behind a file lock held by an external editor.
    pub fn try_read(&self, name: &str, limit: u64) -> Result<Option<Zeroizing<String>>> {
        self.read_locked(name, limit, FlockOperation::NonBlockingLockShared)
    }

    fn read_locked(
        &self,
        name: &str,
        limit: u64,
        lock: FlockOperation,
    ) -> Result<Option<Zeroizing<String>>> {
        let file = match openat(
            &self.0,
            name,
            NO_LINK | OFlags::RDONLY | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => File::from(fd),
            Err(Errno::NOENT) => return Ok(None),
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("Cannot read {name} without following a symlink."));
            }
        };
        let info = file.metadata()?;
        ensure!(
            info.is_file()
                && info.nlink() == 1
                && info.uid() == geteuid().as_raw()
                && info.mode() & 0o077 == 0,
            "{name} must be a private regular file (mode 600) owned by the current user."
        );
        // Also honor the lock used by the original Python client when writing a UUID.
        flock(&file, lock).with_context(|| format!("Cannot lock {name}."))?;
        let mut text = Zeroizing::new(String::new());
        file.take(limit + 1)
            .read_to_string(&mut text)
            .with_context(|| format!("Cannot read {name}."))?;
        ensure!(text.len() as u64 <= limit, "{name} is too long.");
        Ok(Some(text))
    }

    /// Publish atomically. Without replacement, return false if another
    /// instance already installed its file.
    pub fn publish(&self, name: &str, data: &[u8], replace: bool) -> Result<bool> {
        self.publish_checked(name, data, replace, || Ok(()))
    }

    /// Validate the old file after writing and syncing its replacement.
    /// Keep the directory lock across this call. External editors that
    /// ignore it can still race the final check and rename.
    pub fn publish_checked(
        &self,
        name: &str,
        data: &[u8],
        replace: bool,
        check: impl FnOnce() -> Result<()>,
    ) -> Result<bool> {
        static SERIAL: AtomicU64 = AtomicU64::new(0);
        let temp = format!(
            ".{name}.{}.{}.tmp",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        );
        let mut file = File::from(openat(
            &self.0,
            temp.as_str(),
            NO_LINK | OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
            Mode::RUSR | Mode::WUSR,
        )?);
        let result = (|| -> Result<bool> {
            file.write_all(data)?;
            file.sync_all()?;
            let flags = if replace {
                RenameFlags::empty()
            } else {
                RenameFlags::NOREPLACE
            };
            check()?;
            match renameat_with(&self.0, temp.as_str(), &self.0, name, flags) {
                Ok(()) => Ok(true),
                Err(Errno::EXIST) if !replace => Ok(false),
                Err(error) => Err(error.into()),
            }
        })();
        if matches!(result, Ok(true)) {
            self.0.sync_all().context(DirectorySyncFailed::Published)?;
        } else if let Err(error) = unlinkat(&self.0, temp.as_str(), AtFlags::empty()) {
            let message = format!("Cannot remove the temporary file for {name}. {error}");
            return match result {
                Err(failure) => Err(failure.context(message)),
                Ok(_) => Err(anyhow::anyhow!(message)),
            };
        }
        result
    }

    pub fn remove(&self, name: &str) -> Result<()> {
        unlinkat(&self.0, name, AtFlags::empty())?;
        self.0.sync_all().context(DirectorySyncFailed::Removed)
    }
}

#[cfg(test)]
impl LockedDir {
    // Keep the real lock while exercising relative file operations through an
    // O_PATH descriptor. Only the directory fsync fails.
    pub(crate) fn without_directory_sync<T>(&mut self, run: impl FnOnce(&Self) -> T) -> T {
        let fd = openat(
            &self.dir.0,
            ".",
            OFlags::PATH | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .unwrap();
        let original = std::mem::replace(&mut self.dir.0, File::from(fd));
        let result = run(self);
        self.dir.0 = original;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::tests::StateDir;

    #[test]
    fn a_last_minute_conflict_discards_the_prepared_file_and_preserves_the_edit() {
        let temp = StateDir::new();
        let dir = PrivateDir::open(temp.base(), true)
            .unwrap()
            .unwrap()
            .lock()
            .unwrap();
        let folder = temp.base().join("dexgram-vpn");
        let path = folder.join("config.toml");
        dir.publish("config.toml", b"old", false).unwrap();
        let result = dir.publish_checked("config.toml", b"new", true, || {
            let prepared = std::fs::read_dir(&folder)?.any(|entry| {
                let path = entry.unwrap().path();
                path.extension().is_some_and(|ext| ext == "tmp")
                    && std::fs::read(path).unwrap() == b"new"
            });
            assert!(prepared);
            std::fs::write(&path, b"edited")?;
            anyhow::bail!("profile changed")
        });
        assert_eq!(result.unwrap_err().to_string(), "profile changed");
        assert_eq!(std::fs::read(&path).unwrap(), b"edited");
        assert_eq!(std::fs::read_dir(folder).unwrap().count(), 1);
    }

    #[test]
    fn directory_sync_failure_is_distinct_from_a_failed_rename() {
        let temp = StateDir::new();
        // O_PATH supports relative creation and rename, but not fsync.
        let fd = open(temp.base(), OFlags::PATH | OFlags::DIRECTORY, Mode::empty()).unwrap();
        let dir = PrivateDir(File::from(fd));
        let error = dir.publish("config.toml", b"new", false).unwrap_err();
        assert_eq!(
            std::fs::read(temp.base().join("config.toml")).unwrap(),
            b"new"
        );
        assert!(error.is::<DirectorySyncFailed>());
        assert!(error.to_string().contains("published"));
    }

    #[test]
    fn a_duplicate_descriptor_cannot_keep_a_finished_session_locked() {
        let temp = StateDir::new();
        let open = || PrivateDir::open(temp.base(), true).unwrap().unwrap();
        let owner = open().try_lock().unwrap().unwrap();
        // Model the copy a concurrent child holds between fork and exec.
        let inherited = owner.dir.0.try_clone().unwrap();
        assert!(open().try_lock().unwrap().is_none());
        drop(owner);

        let next = open()
            .try_lock()
            .unwrap()
            .expect("the previous session ended");
        drop(inherited);
        assert!(open().try_lock().unwrap().is_none());
        drop(next);
        assert!(open().try_lock().unwrap().is_some());
    }
}
