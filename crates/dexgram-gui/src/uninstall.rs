//! Hand off to the installed OS remover. Never elevate an executable next
//! to a development build or accept a command path from the user.
use std::io;
use std::path::Path;

#[cfg(windows)]
pub fn launch() -> io::Result<()> {
    use winsafe::{self as win, HKEY, RegistryValue, co};
    let RegistryValue::Sz(root) = HKEY::LOCAL_MACHINE
        .RegGetValue(
            Some(r"SOFTWARE\Microsoft\Windows\CurrentVersion"),
            Some("ProgramFilesDir"),
            co::RRF::RT_REG_SZ | co::RRF::SUBKEY_WOW6464KEY,
        )
        .map_err(io::Error::other)?
    else {
        return Err(io::Error::other("Missing Program Files directory."));
    };
    let root = Path::new(&root);
    let dir = root.join("DexGram VPN");
    let path = dir.join("unins000.exe");
    for entry in [root, &dir, &path] {
        use std::os::windows::fs::MetadataExt;
        const REPARSE_POINT: u32 = 0x400;
        let meta = entry.symlink_metadata()?;
        if !entry.is_absolute()
            || meta.file_attributes() & REPARSE_POINT != 0
            || !(if entry == path {
                meta.is_file()
            } else {
                meta.is_dir()
            })
        {
            return Err(io::Error::other("Invalid installed uninstaller path."));
        }
    }
    win::ShellExecuteEx(&win::SHELLEXECUTEINFO {
        verb: Some("runas"),
        file: path
            .to_str()
            .ok_or_else(|| io::Error::other("Unsupported installation path."))?,
        show: co::SW::SHOW,
        ..Default::default()
    })
    .map_err(io::Error::other)
}

#[cfg(target_os = "macos")]
pub fn launch() -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let path = Path::new("/Library/PrivilegedHelperTools/com.dexgram.VPN/uninstall.applescript");
    let meta = path.symlink_metadata()?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(io::Error::other("Untrusted macOS remover."));
    }
    // The remover has its own confirmation and failure dialogs. It must
    // outlive this GUI so the CLI can acquire the desktop lease.
    std::process::Command::new("/usr/bin/osascript")
        .arg(path)
        .stdin(std::process::Stdio::null())
        .spawn()?;
    Ok(())
}
