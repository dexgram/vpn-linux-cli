//! Remove only this user's DexGram entries and unmodified distribution files.
//! The inventory is a cleanup aid. It is not a signature or a trust anchor.
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use ring::digest::{Context as Digest, SHA256};
use serde::Deserialize;

use super::{Platform, account, state};
use crate::{diagnostic, with_cleanup};

pub const INVENTORY: &str = "dexgram-bundle.json";
pub const WINDOWS: &[&str] = &[
    "dexgram-vpn.exe",
    "trusttunnel_client.exe",
    "wintun.dll",
    "LICENSE.txt",
    "TrustTunnel-LICENSE.txt",
    "Wintun-LICENSE.txt",
    "NOTICE.txt",
    "native-cli.md",
];
pub const MACOS: &[&str] = &[
    "dexgram-vpn",
    "trusttunnel_client",
    "LICENSE.txt",
    "TrustTunnel-LICENSE.txt",
    "NOTICE.txt",
    "native-cli.md",
];

pub(super) fn hash_string(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Stop the personal session, clear this user's local ID and delete only
/// the DexGram credentials referenced by this installation.
///
/// # Errors
/// Returns any stop, filesystem or credential store failure.
pub fn personal(host: &Platform) -> Result<()> {
    let dir = (host.state_dir)()?;
    state::uninstall(&dir, || account::forget_all(host, &dir))
}

pub(super) fn remove_empty_dir(dir: &Path) -> Result<()> {
    match fs::remove_dir(dir) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::DirectoryNotEmpty => {
            diagnostic(format_args!("Kept other files in {}.", dir.display()));
            Ok(())
        }
        #[cfg(windows)]
        Err(error)
            if matches!(error.raw_os_error(), Some(5 | 32))
                && fs::read_dir(dir)?.next().is_none() =>
        {
            // A PowerShell window can still have this as its working directory.
            diagnostic(format_args!(
                "Windows kept the empty directory {}.",
                dir.display()
            ));
            Ok(())
        }
        Err(error) => Err(error).with_context(|| format!("Cannot remove {}.", dir.display())),
    }
}

fn check_entry(meta: &fs::Metadata, directory: bool) -> Result<()> {
    ensure!(
        if directory {
            meta.is_dir()
        } else {
            meta.is_file()
        },
        "Unexpected file type in the DexGram bundle."
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const REPARSE_POINT: u32 = 0x400;
        ensure!(
            meta.file_attributes() & REPARSE_POINT == 0,
            "Refusing a bundle reparse point."
        );
    }
    Ok(())
}

fn regular(path: &Path) -> Result<Option<File>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(i32::try_from((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits())?);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("Cannot open a DexGram bundle file."),
    };
    check_entry(&file.metadata()?, false)?;
    Ok(Some(file))
}

fn checksum(mut file: File) -> Result<String> {
    use std::fmt::Write;
    let mut sha = Digest::new(&SHA256);
    let mut block = [0; 16 * 1024];
    loop {
        let read = file.read(&mut block)?;
        if read == 0 {
            break;
        }
        sha.update(&block[..read]);
    }
    let mut value = String::with_capacity(64);
    for byte in sha.finish().as_ref() {
        write!(value, "{byte:02x}")?;
    }
    Ok(value)
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Inventory {
    version: u8,
    platform: String,
    files: BTreeMap<String, String>,
}

pub struct Bundle {
    dir: PathBuf,
    inventory: Inventory,
    exe: &'static str,
}

impl Bundle {
    /// Locate an official layout next to the executable. Never delete
    /// developer build outputs, a custom engine or a caller-supplied path.
    ///
    /// # Errors
    /// Rejects unrecognized or unsafe inventories before removing anything.
    pub fn current() -> Result<Option<Self>> {
        let exe = std::env::current_exe()?;
        let dir = exe.parent().context("Cannot locate the DexGram bundle.")?;
        let Some(bundle) = Self::find(dir)? else {
            diagnostic("No bundle inventory. Keeping the standalone executable and its directory.");
            return Ok(None);
        };
        ensure!(
            exe.file_name() == Some(bundle.exe.as_ref()),
            "Unexpected DexGram executable name."
        );
        Ok(Some(bundle))
    }

    /// Check the exact file allowlist for this platform. Paths in the
    /// inventory are never used before the allowlist check.
    ///
    /// # Errors
    /// Rejects unknown versions, path components and malformed digests.
    pub fn load(dir: &Path) -> Result<Self> {
        Self::find(dir)?.context("Missing DexGram bundle inventory.")
    }

    fn find(dir: &Path) -> Result<Option<Self>> {
        // Eight short filenames and their SHA-256 values fit in 2 KiB.
        const LIMIT: u64 = 2048;
        check_entry(&dir.symlink_metadata()?, true)?;
        let Some(file) = regular(&dir.join(INVENTORY))? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        file.take(LIMIT + 1).read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64 <= LIMIT, "Oversized DexGram inventory.");
        let inventory: Inventory =
            serde_json::from_slice(&bytes).context("Invalid DexGram bundle inventory.")?;
        let (platform, files, exe) = if cfg!(windows) {
            ("windows", WINDOWS, "dexgram-vpn.exe")
        } else {
            ("macos", MACOS, "dexgram-vpn")
        };
        ensure!(
            inventory.version == 1
                && inventory.platform == platform
                && inventory.files.len() == files.len()
                && inventory
                    .files
                    .iter()
                    .all(|(name, hash)| files.contains(&name.as_str()) && hash_string(hash)),
            "Unrecognized DexGram bundle inventory."
        );
        Ok(Some(Self {
            dir: dir.to_owned(),
            inventory,
            exe,
        }))
    }

    /// Recheck the validated cleanup list after a potentially blocking step.
    ///
    /// # Errors
    /// Rejects a missing, unsafe or changed inventory before removal.
    pub fn check_inventory(&self) -> Result<()> {
        ensure!(
            Self::load(&self.dir)?.inventory == self.inventory,
            "The DexGram bundle inventory changed. Retry uninstall."
        );
        Ok(())
    }

    /// Require every file in an installed copy to match the supplied bundle.
    ///
    /// # Errors
    /// Reports a missing, modified or unreadable distribution file.
    pub fn verify(&self) -> Result<()> {
        for (name, expected) in &self.inventory.files {
            let file =
                regular(&self.dir.join(name))?.with_context(|| format!("Missing {name}."))?;
            ensure!(
                checksum(file)? == *expected,
                "Missing or modified {name}. Extract the complete bundle."
            );
        }
        Ok(())
    }

    /// Remove matching files, then let the platform remove the executable.
    /// The callback may need to defer deletion until the caller exits.
    ///
    /// # Errors
    /// Reports failed removals and preserves any unrecognized files.
    pub fn remove(self, remove_exe: impl FnOnce(&Path) -> Result<()>) -> Result<()> {
        self.check_inventory()?;
        let mut executable = None;
        let mut cleanup = Ok(());
        for (name, expected) in &self.inventory.files {
            let path = self.dir.join(name);
            let result: Result<()> = (|| {
                let Some(file) = regular(&path)? else {
                    return Ok(());
                };
                if checksum(file)? != *expected {
                    diagnostic(format_args!("Kept modified file {name}."));
                } else if name == self.exe {
                    executable = Some(path);
                } else {
                    fs::remove_file(&path)?;
                }
                Ok(())
            })();
            cleanup = with_cleanup(
                cleanup,
                result.with_context(|| format!("Cannot remove {name}.")),
            );
        }
        // Keep the CLI and its inventory for a retry if any file failed.
        cleanup?;
        self.check_inventory()?;
        if let Some(exe) = executable {
            remove_exe(&exe)?;
        }
        fs::remove_file(self.dir.join(INVENTORY)).context("Cannot remove the bundle inventory.")?;
        // Never delete a parent such as Downloads just because it is empty.
        let packaged = self
            .dir
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                matches!(
                    name,
                    "dexgram-vpn-windows-x86_64"
                        | "dexgram-vpn-macos-aarch64"
                        | "dexgram-vpn-macos-x86_64"
                        | "DexGram VPN"
                )
            });
        if packaged {
            remove_empty_dir(&self.dir)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::api_id;

    fn package(dir: &Path) -> Result<Inventory> {
        fs::create_dir(dir)?;
        let (platform, files) = if cfg!(windows) {
            ("windows", WINDOWS)
        } else {
            ("macos", MACOS)
        };
        let mut hashes = BTreeMap::new();
        for name in files {
            let path = dir.join(name);
            fs::write(&path, name)?;
            hashes.insert(name.to_string(), checksum(File::open(path)?)?);
        }
        let bytes = serde_json::to_vec(&serde_json::json!({
            "version": 1, "platform":platform, "files":hashes
        }))?;
        fs::write(dir.join(INVENTORY), &bytes)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    #[test]
    fn only_valid_custom_origin_hashes_qualify() {
        let hash = api_id("https://example.test").unwrap();
        assert!(hash_string(&hash));
        assert!(!hash_string("1234"));
        assert!(!hash_string(&"X".repeat(64)));
        assert!(!hash_string(&"A".repeat(64)));
    }

    #[test]
    fn removal_preserves_edits_user_files_and_unrelated_executables() -> Result<()> {
        let home = tempfile::tempdir()?;
        let dir = home.path().join("DexGram VPN");
        package(&dir)?;
        let bundle = Bundle::load(&dir)?;
        bundle.verify()?;
        fs::write(dir.join("native-cli.md"), "modified")?;
        fs::write(dir.join("mine"), "personal")?;
        assert!(bundle.verify().is_err());
        bundle.remove(|path| Ok(fs::remove_file(path)?))?;
        assert_eq!(fs::read_to_string(dir.join("native-cli.md"))?, "modified");
        assert_eq!(fs::read_to_string(dir.join("mine"))?, "personal");
        assert_eq!(fs::read_dir(dir)?.count(), 2);
        Ok(())
    }

    #[test]
    fn removal_can_retry_an_interrupted_cleanup_without_recursing() -> Result<()> {
        let home = tempfile::tempdir()?;
        let dir = home.path().join("DexGram VPN");
        package(&dir)?;
        let bundle = Bundle::load(&dir)?;
        assert!(bundle.remove(|_| anyhow::bail!("Busy")).is_err());
        assert!(dir.join(INVENTORY).is_file());
        Bundle::load(&dir)?.remove(|path| Ok(fs::remove_file(path)?))?;
        assert!(!dir.exists() && home.path().exists());
        Ok(())
    }

    #[test]
    fn a_changed_inventory_blocks_removal_before_any_file_is_deleted() -> Result<()> {
        let home = tempfile::tempdir()?;
        let dir = home.path().join("DexGram VPN");
        let mut inventory = package(&dir)?;
        let bundle = Bundle::load(&dir)?;
        inventory
            .files
            .insert("native-cli.md".into(), "0".repeat(64));
        fs::write(
            dir.join(INVENTORY),
            serde_json::to_vec(&serde_json::json!({
                "version":1,"platform":inventory.platform,"files":inventory.files
            }))?,
        )?;
        assert!(bundle.check_inventory().is_err());
        assert!(bundle.remove(|_| panic!("unexpected removal")).is_err());
        assert_eq!(fs::read_dir(dir)?.count(), inventory.files.len() + 1);
        Ok(())
    }

    #[test]
    fn a_failed_file_removal_keeps_the_installer_but_cleans_independent_files() -> Result<()> {
        let home = tempfile::tempdir()?;
        let dir = home.path().join("DexGram VPN");
        package(&dir)?;
        let bundle = Bundle::load(&dir)?;
        let exe = dir.join(bundle.exe);
        for name in ["LICENSE.txt", "NOTICE.txt"] {
            fs::remove_file(dir.join(name))?;
            fs::create_dir(dir.join(name))?;
        }
        let error = bundle.remove(|_| panic!("unexpected removal")).unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("LICENSE.txt") && message.contains("NOTICE.txt"),
            "{message}"
        );
        assert!(!dir.join("native-cli.md").try_exists()?);
        assert!(exe.is_file() && dir.join(INVENTORY).is_file());
        Ok(())
    }

    #[test]
    fn an_inventory_cannot_add_a_path_outside_the_bundle() -> Result<()> {
        let home = tempfile::tempdir()?;
        let dir = home.path().join("DexGram VPN");
        let mut inventory = package(&dir)?;
        let outside = home.path().join("mine");
        fs::write(&outside, "personal")?;
        inventory.files.remove("native-cli.md");
        inventory
            .files
            .insert("../mine".to_owned(), checksum(File::open(&outside)?)?);
        fs::write(
            dir.join(INVENTORY),
            serde_json::to_vec(&serde_json::json!({
                "version":1,"platform":inventory.platform,"files":inventory.files
            }))?,
        )?;
        assert!(Bundle::load(&dir).is_err());
        assert_eq!(fs::read_to_string(&outside)?, "personal");
        fs::write(dir.join(INVENTORY), [b' '; 2049])?;
        assert!(Bundle::load(&dir).is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_rejects_linked_directories_and_files() -> Result<()> {
        use std::os::unix::fs::symlink;
        let home = tempfile::tempdir()?;
        let dir = home.path().join("DexGram VPN");
        package(&dir)?;
        let link = home.path().join("link");
        symlink(&dir, &link)?;
        assert!(Bundle::load(&link).is_err());
        let outside = home.path().join("notes");
        let inside = dir.join("native-cli.md");
        fs::rename(&inside, &outside)?;
        symlink(&outside, &inside)?;
        let bundle = Bundle::load(&dir)?;
        assert!(bundle.verify().is_err());
        assert!(bundle.remove(|_| Ok(())).is_err());
        assert_eq!(fs::read_to_string(outside)?, "native-cli.md");
        assert!(inside.is_symlink() && dir.join(INVENTORY).exists());
        Ok(())
    }
}
