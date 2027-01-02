//! Only explicit presentation overrides belong here. A missing file follows the OS.
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::app::Appearance;
use crate::language::Language;

#[derive(Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Preferences {
    pub language: Option<Language>,
    pub appearance: Option<Appearance>,
}

pub fn directory() -> io::Result<PathBuf> {
    let absolute = |key| {
        std::env::var_os(key)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    #[cfg(target_os = "linux")]
    let path = absolute("XDG_CONFIG_HOME")
        .or_else(|| absolute("HOME").map(|home| home.join(".config")))
        .map(|base| base.join("dexgram-vpn"));
    #[cfg(windows)]
    let path = absolute("LOCALAPPDATA").map(|base| base.join("DexGram VPN"));
    #[cfg(target_os = "macos")]
    let path = absolute("HOME").map(|base| base.join("Library/Application Support/DexGram VPN"));
    path.ok_or_else(|| io::Error::other("Cannot locate the desktop preferences directory."))
}

pub fn check(meta: &fs::Metadata, directory: bool) -> io::Result<()> {
    #[cfg(unix)]
    let private = {
        use std::os::unix::fs::MetadataExt;
        meta.uid() == rustix::process::geteuid().as_raw()
            && meta.mode() & 0o077 == 0
            && (directory || meta.nlink() == 1)
    };
    #[cfg(windows)]
    let private = {
        use std::os::windows::fs::MetadataExt;
        const REPARSE_POINT: u32 = 0x400;
        meta.file_attributes() & REPARSE_POINT == 0
    };
    if private
        && if directory {
            meta.is_dir()
        } else {
            meta.is_file()
        }
    {
        Ok(())
    } else {
        Err(io::Error::other(
            "Expected a private desktop settings directory and regular file.",
        ))
    }
}

impl Preferences {
    pub fn read(dir: &Path) -> io::Result<Self> {
        // The two enum values need only a few dozen bytes.
        const MAX_BYTES: usize = 1024;
        let file = dir.join("gui.toml");
        for path in [dir, &file] {
            match path.symlink_metadata() {
                Ok(metadata) => check(&metadata, path == dir)?,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
                Err(error) => return Err(error),
            }
        }
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use rustix::fs::OFlags;
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(
                i32::try_from((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits())
                    .map_err(io::Error::other)?,
            );
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            options.custom_flags(OPEN_REPARSE_POINT);
        }
        let input = options.open(file)?;
        check(&input.metadata()?, false)?;
        let mut text = String::new();
        input.take(MAX_BYTES as u64 + 1).read_to_string(&mut text)?;
        if text.len() > MAX_BYTES {
            return Err(io::Error::other("Oversized gui.toml."));
        }
        toml::from_str(&text).map_err(|_| io::Error::other("Invalid gui.toml."))
    }

    pub fn replace(self, dir: &Path, next: Self) -> io::Result<()> {
        // A second Linux display can have its own desktop instance. Lock
        // the directory, as replacing the file also replaces its inode.
        prepare(dir)?;
        #[cfg(target_os = "linux")]
        {
            use rustix::fs::{FlockOperation, flock};
            use rustix::io::retry_on_intr;
            let directory = fs::File::open(dir)?;
            check(&directory.metadata()?, true)?;
            retry_on_intr(|| flock(&directory, FlockOperation::NonBlockingLockExclusive))?;
            let result = self.persist(dir, next);
            // A concurrent CLI launch can inherit this descriptor until exec.
            // Release the lock on the shared open file description now.
            let unlock = retry_on_intr(|| flock(&directory, FlockOperation::Unlock));
            match (result, unlock) {
                (result, Ok(())) => result,
                (Ok(()), Err(error)) => Err(error.into()),
                (Err(error), Err(unlock)) => Err(io::Error::new(
                    error.kind(),
                    format!("{error}. Cannot unlock the settings directory: {unlock}"),
                )),
            }
        }
        #[cfg(not(target_os = "linux"))]
        self.persist(dir, next)
    }

    fn persist(self, dir: &Path, next: Self) -> io::Result<()> {
        if Self::read(dir)? != self {
            return Err(io::Error::other(
                "Desktop settings changed in another session.",
            ));
        }
        if next == self {
            return Ok(());
        }
        let path = dir.join("gui.toml");
        if next == Self::default() {
            return fs::remove_file(path);
        }
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        file.write_all(toml::to_string(&next).map_err(io::Error::other)?.as_bytes())?;
        file.as_file().sync_all()?;
        file.persist(path).map_err(|error| error.error)?;
        Ok(())
    }
}

pub fn prepare(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    check(&dir.symlink_metadata()?, true)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn a_busy_profile_directory_prevents_a_concurrent_settings_write() -> io::Result<()> {
        use rustix::fs::{FlockOperation, flock};

        let root = tempfile::tempdir()?;
        let dir = root.path().join("profile");
        prepare(&dir)?;
        let lock = fs::File::open(&dir)?;
        flock(&lock, FlockOperation::NonBlockingLockExclusive)?;
        let settings = Preferences {
            language: None,
            appearance: Some(Appearance::Light),
        };
        let failure = Preferences::default().replace(&dir, settings).unwrap_err();
        assert_eq!(failure.kind(), io::ErrorKind::WouldBlock);
        assert!(!dir.join("gui.toml").try_exists()?);
        Ok(())
    }

    #[test]
    fn only_manual_choices_create_settings_and_invalid_edits_survive() -> io::Result<()> {
        let root = tempfile::tempdir()?;
        let dir = root.path().join("profile");
        let initial = Preferences::read(&dir)?;
        assert!(!dir.exists());
        let manual = Preferences {
            language: Some(Language::French),
            appearance: Some(Appearance::Dark),
        };
        initial.replace(&dir, manual)?;
        assert!(Preferences::read(&dir)? == manual);
        assert!(
            initial
                .replace(
                    &dir,
                    Preferences {
                        language: Some(Language::Spanish),
                        appearance: None,
                    }
                )
                .is_err()
        );
        assert!(Preferences::read(&dir)? == manual);
        manual.replace(&dir, initial)?;
        let file = dir.join("gui.toml");
        assert!(!file.try_exists()?);
        initial.replace(&dir, manual)?;
        fs::write(&file, "other = true")?;
        assert!(manual.replace(&dir, initial).is_err());
        assert_eq!(fs::read_to_string(file)?, "other = true");
        Ok(())
    }
}
