//! Verify desktop setup or stage a portable bundle in a fresh machine directory.
//! Never register a service in Downloads or inherit a source file's ACL.
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use dexgram_cli_support::foreground::uninstall::{Bundle, INVENTORY, WINDOWS};
use dexgram_cli_support::with_cleanup;
use winsafe::{HKEY, RegistryValue, co};

use crate::wintun;

pub(super) const EXE: &str = "dexgram-vpn.exe";
pub(super) const PENDING: &str = "setup-pending";
const REPARSE_POINT: u32 = 0x400;

pub(super) fn directory() -> Result<PathBuf> {
    // ProgramFiles in a user's environment is not a trusted install root.
    let RegistryValue::Sz(root) = HKEY::LOCAL_MACHINE.RegGetValue(
        Some(r"SOFTWARE\Microsoft\Windows\CurrentVersion"),
        Some("ProgramFilesDir"),
        co::RRF::RT_REG_SZ | co::RRF::SUBKEY_WOW6464KEY,
    )?
    else {
        bail!("Missing Windows Program Files directory.");
    };
    let root = PathBuf::from(root);
    let meta = root.symlink_metadata()?;
    ensure!(
        root.is_absolute() && meta.is_dir() && meta.file_attributes() & REPARSE_POINT == 0,
        "Expected a local Program Files directory."
    );
    let dir = root.join("DexGram VPN");
    match dir.symlink_metadata() {
        Ok(meta) => ensure!(
            meta.is_dir() && meta.file_attributes() & REPARSE_POINT == 0,
            "Refusing an unsafe Windows service directory."
        ),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("Cannot inspect the Windows service directory."),
    }
    Ok(dir)
}

pub(super) fn verify_desktop(dir: &Path) -> Result<()> {
    ensure!(
        std::env::current_exe()?.canonicalize()? == dir.join(EXE).canonicalize()?,
        "Use the installed desktop CLI in Program Files."
    );
    for name in ["dexgram-vpn-gui.exe", "unins000.dat"] {
        let meta = dir
            .join(name)
            .symlink_metadata()
            .context("Missing desktop installation.")?;
        ensure!(
            meta.is_file() && meta.file_attributes() & REPARSE_POINT == 0,
            "Untrusted desktop installation."
        );
    }
    Bundle::load(dir)?.verify()
}

pub(super) fn pending(dir: &Path) -> Result<bool> {
    let meta = match dir.join(PENDING).symlink_metadata() {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error).context("Cannot inspect the setup marker."),
    };
    ensure!(
        meta.is_file() && meta.len() == 0 && meta.file_attributes() & REPARSE_POINT == 0,
        "Unrecognized desktop setup marker."
    );
    Ok(true)
}

fn copy(source: &Path, target: &Path) -> Result<()> {
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_SHARE_READ: u32 = 1;
    let mut input = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .share_mode(FILE_SHARE_READ)
        .open(source)?;
    let meta = input.metadata()?;
    ensure!(
        meta.is_file() && meta.len() > 0 && meta.file_attributes() & REPARSE_POINT == 0,
        "Expected a regular, nonempty bundle file."
    );
    let mut output = File::create_new(target)?;
    ensure!(
        io::copy(&mut input, &mut output)? == meta.len(),
        "Incomplete bundle copy."
    );
    output.sync_all()?;
    Ok(())
}

pub(super) fn stage(dir: &Path) -> Result<()> {
    let source = std::env::current_exe()?;
    let driver = wintun::open_driver(&source.with_file_name("wintun.dll"))?;
    fs::create_dir(dir).with_context(|| format!(
        "Cannot create {}. Use an administrator terminal. An existing directory will never be overwritten.", dir.display()
    ))?;
    let result = (|| {
        for name in WINDOWS.iter().copied().chain([INVENTORY]) {
            let from = if name == EXE {
                source.clone()
            } else {
                source.with_file_name(name)
            };
            copy(&from, &dir.join(name)).with_context(|| {
                format!("Cannot install {name}. Extract the complete Windows bundle.")
            })?;
        }
        drop(wintun::open_driver(&dir.join("wintun.dll"))?);
        Bundle::load(dir)?.verify()?;
        Ok(())
    })();
    drop(driver);
    if let Err(error) = result {
        return with_cleanup(Err(error), remove(dir));
    }
    Ok(())
}

pub(super) fn remove(dir: &Path) -> Result<()> {
    let meta = dir.symlink_metadata()?;
    ensure!(
        meta.is_dir() && meta.file_attributes() & REPARSE_POINT == 0,
        "Refusing to remove files through a reparse point."
    );
    let mut cleanup = Ok(());
    for name in WINDOWS {
        cleanup = with_cleanup(cleanup, remove_executable(&dir.join(name)));
    }
    // Leave the inventory available for another cleanup if a file is busy.
    cleanup?;
    remove_executable(&dir.join(INVENTORY))?;
    fs::remove_dir(dir).with_context(|| {
        format!(
            "Cannot remove {}. Unrecognized files were preserved.",
            dir.display()
        )
    })
}

pub(super) fn remove_executable(path: &Path) -> Result<()> {
    // SCM can report STOPPED just before the executable mapping closes.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error)
                if matches!(error.raw_os_error(), Some(5 | 32)) && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(error) => {
                return Err(error).with_context(|| format!("Cannot remove {}.", path.display()));
            }
        }
    }
}
