//! Persistent installation identity. This file never contains the
//! account number or VPN credentials.
use std::env;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};

use crate::private::PrivateDir;

const DEVICE: &str = "device-id";
const INVALID: &str = "Invalid device-id file. Restore this installation's UUID before continuing.";

/// A stable UUID v4 shared across connections for one Linux user.
pub struct DeviceFingerprint(String);

impl DeviceFingerprint {
    /// Read an installation ID in the on-disk format.
    ///
    /// # Errors
    /// Rejects anything other than a lowercase UUID v4, optionally followed by
    /// one newline.
    pub fn parse(raw: &str) -> Result<Self> {
        let id = raw.strip_suffix('\n').unwrap_or(raw);
        let bytes = id.as_bytes();
        ensure!(
            bytes.len() == 36
                && bytes[14] == b'4'
                && matches!(bytes[19], b'8' | b'9' | b'a' | b'b')
                && bytes.iter().enumerate().all(|(i, b)| match i {
                    8 | 13 | 18 | 23 => *b == b'-',
                    _ => b.is_ascii_hexdigit() && !b.is_ascii_uppercase(),
                }),
            INVALID
        );
        Ok(Self(id.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn personal_base() -> Result<PathBuf> {
        state_home(
            env::var_os("XDG_STATE_HOME").map(PathBuf::from),
            crate::private::home_dir,
        )
    }

    /// Reuse the original Python client's UUID or create it once.
    ///
    /// # Errors
    /// Fails on unsafe or unreadable state, an invalid existing ID or failure to
    /// generate and persist a new one.
    pub fn load() -> Result<Self> {
        Self::load_from(&Self::personal_base()?)
    }

    /// Look up the caller's ID without creating a personal profile at system login.
    ///
    /// # Errors
    /// An invalid or inaccessible ID is an error. A missing ID yields
    /// `Ok(None)`.
    pub fn existing() -> Result<Option<Self>> {
        let Some(dir) = PrivateDir::open(&Self::personal_base()?, false)? else {
            return Ok(None);
        };
        Self::read(&dir)
    }

    fn read(dir: &PrivateDir) -> Result<Option<Self>> {
        dir.read(DEVICE, 37)?
            .map(|raw| Self::parse(&raw))
            .transpose()
    }

    /// A valid system ID always wins, including if the service starts concurrently.
    pub(crate) fn import_if_absent(
        base: &Path,
        caller: impl FnOnce() -> Result<Option<Self>>,
    ) -> Result<()> {
        let dir = PrivateDir::open(base, true)?.context("System state directory unavailable.")?;
        if Self::read(&dir)?.is_some() {
            return Ok(());
        }
        let Some(id) = caller()? else {
            return Ok(());
        };
        let value = format!("{}\n", id.as_str());
        if !dir.publish(DEVICE, value.as_bytes(), false)? {
            Self::read(&dir)?.context("Cannot read the system device ID.")?;
        }
        Ok(())
    }

    /// Keep a single machine identity independent of HOME, XDG and sudo.
    ///
    /// # Errors
    /// Fails if the ID under `/var/lib` cannot be safely read or initialized.
    pub fn load_system() -> Result<Self> {
        Self::load_from(Path::new("/var/lib"))
    }

    pub(crate) fn load_from(base: &Path) -> Result<Self> {
        let dir = PrivateDir::open(base, true)
            .context("Cannot open the state directory.")?
            .context("State directory unavailable.")?;
        if let Some(saved) = Self::read(&dir)? {
            return Ok(saved);
        }
        let new_id = std::fs::read_to_string("/proc/sys/kernel/random/uuid")
            .context("Cannot generate the local device ID.")?;
        Self::parse(&new_id)?;
        dir.publish(DEVICE, new_id.as_bytes(), false)
            .context("Cannot save device-id.")?;
        // Another instance may have published its UUID first.
        Self::read(&dir)?.context("Cannot read back device-id.")
    }
}

fn state_home(xdg: Option<PathBuf>, home: impl FnOnce() -> Option<PathBuf>) -> Result<PathBuf> {
    xdg.filter(|p| p.is_absolute())
        .or_else(|| home().map(|p| p.join(".local/state")))
        .context("Cannot locate the state directory. Check XDG_STATE_HOME or HOME.")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::fs::{self, DirBuilder, File, Permissions};
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::Barrier;

    pub(crate) struct StateDir(PathBuf);

    impl StateDir {
        pub(crate) fn base(&self) -> &Path {
            &self.0
        }

        pub(crate) fn new() -> Self {
            let random = fs::read_to_string("/proc/sys/kernel/random/uuid").unwrap();
            let root = env::temp_dir().join(format!("dexgram-test-{}", random.trim()));
            DirBuilder::new().mode(0o700).create(&root).unwrap();
            Self(root)
        }

        fn dir(&self) -> PathBuf {
            self.0.join("dexgram-vpn")
        }

        pub(crate) fn file(&self) -> PathBuf {
            self.dir().join(DEVICE)
        }

        pub(crate) fn load(&self) -> Result<DeviceFingerprint> {
            DeviceFingerprint::load_from(&self.0)
        }
    }

    impl Drop for StateDir {
        fn drop(&mut self) {
            if let Err(error) = fs::remove_dir_all(&self.0) {
                eprintln!("Cannot remove test state {} — {error}", self.0.display());
            }
        }
    }

    #[test]
    fn xdg_and_default_state_directories_are_absolute() {
        let home = || Some(PathBuf::from("/home/alice"));
        assert_eq!(
            state_home(Some("/state".into()), || panic!("unexpected home lookup")).unwrap(),
            Path::new("/state")
        );
        for xdg in [None, Some("".into()), Some("relative".into())] {
            assert_eq!(
                state_home(xdg, home).unwrap(),
                Path::new("/home/alice/.local/state")
            );
        }
        assert!(state_home(None, || None).is_err());
    }

    #[test]
    fn first_load_only_saves_a_private_uuid_and_other_installations_are_distinct() {
        let state = StateDir::new();
        let id = state.load().unwrap();
        assert_eq!(id.as_str().len(), 36);
        assert_eq!(&id.as_str()[14..15], "4");
        assert_eq!(
            fs::read_to_string(state.file()).unwrap(),
            format!("{}\n", id.as_str())
        );
        assert_eq!(fs::metadata(state.file()).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(state.dir()).unwrap().mode() & 0o777, 0o700);
        assert_eq!(fs::read_dir(state.dir()).unwrap().count(), 1);
        assert_eq!(id.as_str(), state.load().unwrap().as_str());
        assert_ne!(id.as_str(), StateDir::new().load().unwrap().as_str());
    }

    #[test]
    fn reads_the_python_uuid_without_rewriting() {
        use std::os::unix::fs::OpenOptionsExt;
        const UUID: &str = "ffa81a79-4059-4a56-a4bc-1a66e9bd73fd";
        let state = StateDir::new();
        DirBuilder::new().mode(0o700).create(state.dir()).unwrap();
        let mut file = File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(state.file())
            .unwrap();
        writeln!(file, "{UUID}").unwrap();
        let before = file.metadata().unwrap();
        assert_eq!(state.load().unwrap().as_str(), UUID);
        let after = fs::metadata(state.file()).unwrap();
        assert_eq!(before.ino(), after.ino());
        assert_eq!(before.modified().unwrap(), after.modified().unwrap());
    }

    #[test]
    fn identity_survives_restarting_the_process() {
        // Run a child with its own environment to avoid changing that of
        // other tests running in parallel.
        const CHILD: &str = "DEXGRAM_TEST_IDENTITY_CHILD";
        if env::var_os(CHILD).is_some() {
            let existed = Path::new("dexgram-vpn/device-id").exists();
            let previous = DeviceFingerprint::existing().unwrap();
            assert_eq!(previous.is_some(), existed);
            assert_eq!(Path::new("dexgram-vpn/device-id").exists(), existed);
            let id = DeviceFingerprint::load().unwrap();
            if let Some(saved) = previous {
                assert_eq!(id.as_str(), saved.as_str());
            }
            let saved = fs::read_to_string("dexgram-vpn/device-id").unwrap();
            assert_eq!(saved.trim_end(), id.as_str());
            return;
        }
        let state = StateDir::new();
        let base = state.0.join(".local/state");
        fs::create_dir_all(&base).unwrap();
        let mut child = std::process::Command::new(env::current_exe().unwrap());
        child
            .args([
                "--exact",
                "device::tests::identity_survives_restarting_the_process",
            ])
            .current_dir(&base)
            .env(CHILD, "1")
            .env("HOME", &state.0)
            .env_remove("XDG_STATE_HOME");
        assert!(child.output().unwrap().status.success());
        let file = base.join("dexgram-vpn/device-id");
        let first = fs::read(&file).unwrap();
        child.env_remove("HOME").env("XDG_STATE_HOME", &base);
        assert!(child.output().unwrap().status.success());
        assert_eq!(first, fs::read(file).unwrap());
    }

    #[test]
    fn simultaneous_first_launches_share_a_single_published_file() {
        let state = StateDir::new();
        let first = Barrier::new(12);
        std::thread::scope(|scope| {
            let jobs: Vec<_> = (0..12)
                .map(|_| {
                    scope.spawn(|| {
                        first.wait();
                        state.load().unwrap()
                    })
                })
                .collect();
            for job in jobs {
                let id = job.join().unwrap();
                assert_eq!(id.as_str(), state.load().unwrap().as_str());
            }
        });
        assert_eq!(fs::read_dir(state.dir()).unwrap().count(), 1);
    }

    #[test]
    fn invalid_or_non_private_files_are_never_replaced() {
        let state = StateDir::new();
        state.load().unwrap();
        for bad in [
            "",
            "not-a-uuid",
            "ffa81a79-4059-1a56-a4bc-1a66e9bd73fd",
            "ffa81a79-4059-4a56-04bc-1a66e9bd73fd",
            "ffa81a79-4059-4a56-a4bc-1a66e9bd73fd\nmore",
        ] {
            fs::write(state.file(), bad).unwrap();
            assert!(state.load().is_err());
            assert_eq!(fs::read_to_string(state.file()).unwrap(), bad);
        }
        fs::write(state.file(), "ffa81a79-4059-4a56-a4bc-1a66e9bd73fd").unwrap();
        fs::set_permissions(state.file(), Permissions::from_mode(0o644)).unwrap();
        assert!(state.load().is_err());
        fs::set_permissions(state.file(), Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(state.dir(), Permissions::from_mode(0o755)).unwrap();
        assert!(state.load().is_err());
    }

    #[test]
    fn links_cannot_redirect_identity_storage() {
        let first = StateDir::new();
        let second = StateDir::new();
        let id = first.load().unwrap();
        symlink(first.dir(), second.dir()).unwrap();
        assert!(second.load().is_err());
        fs::remove_file(second.dir()).unwrap();
        DirBuilder::new().mode(0o700).create(second.dir()).unwrap();
        symlink(first.file(), second.file()).unwrap();
        assert!(second.load().is_err());
        fs::remove_file(second.file()).unwrap();
        fs::hard_link(first.file(), second.file()).unwrap();
        assert!(second.load().is_err());
        fs::remove_file(second.file()).unwrap();
        assert_eq!(id.as_str(), first.load().unwrap().as_str());
    }
}
