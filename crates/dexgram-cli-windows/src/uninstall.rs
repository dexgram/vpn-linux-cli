//! Remove the caller's portable bundle and the optional machine service.
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use dexgram_cli_support::foreground::uninstall;
use dexgram_cli_support::{diagnostic, output};
use ring::rand::{SecureRandom, SystemRandom};
use winsafe::{self as win, co, prelude::Handle};

use crate::service;

fn remove_executable(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if matches!(error.raw_os_error(), Some(5 | 32)) => {
            // Never queue the original filename. A new copy installed before
            // the next boot must survive. MoveFile refuses existing names.
            let mut random = [0; 16];
            SystemRandom::new()
                .fill(&mut random)
                .map_err(|_| anyhow::anyhow!("Cannot allocate a unique cleanup name."))?;
            let dir = path.parent().context("Missing Windows bundle directory.")?;
            let parent = match dir.file_name().and_then(|name| name.to_str()) {
                Some("DexGram VPN" | "dexgram-vpn-windows-x86_64") => dir.parent().unwrap_or(dir),
                _ => dir,
            };
            let pending = parent.join(format!(
                "DexGram-VPN-{:032x}.pending",
                u128::from_be_bytes(random)
            ));
            let name = path
                .to_str()
                .context("Unsupported Windows executable path.")?;
            let pending = pending
                .to_str()
                .context("Unsupported Windows cleanup path.")?;
            win::MoveFile(name, pending).context("Cannot move the running CLI for removal.")?;
            if let Err(error) = win::MoveFileEx(pending, None, co::MOVEFILE::DELAY_UNTIL_REBOOT) {
                let restore = win::MoveFile(pending, name);
                restore.with_context(|| {
                    format!("Cannot schedule removal ({error}) or restore the CLI from {pending}.")
                })?;
                return Err(error)
                    .context("Cannot schedule CLI removal. Retry --uninstall as administrator.");
            }
            diagnostic("Windows will remove the locked DexGram executable at the next restart.");
            Ok(())
        }
        Err(error) => Err(error).context("Cannot remove the Windows executable."),
    }
}

pub(super) fn run() -> Result<()> {
    let bundle = uninstall::Bundle::current()?;
    if bundle.is_some() {
        // A mapped executable may require removal at reboot. Check the
        // effective token before clearing the account or any bundle files.
        let admins = win::ConvertStringSidToSid("S-1-5-32-544")?;
        ensure!(
            win::HACCESSTOKEN::NULL.CheckTokenMembership(&admins)?,
            "Run --uninstall in PowerShell as administrator using the same Windows account."
        );
    }
    service::uninstall_and_clear_user()?;
    if let Some(bundle) = bundle {
        bundle.remove(remove_executable)?;
    }
    output("Removed the Windows service and DexGram VPN data for this user.")
}
