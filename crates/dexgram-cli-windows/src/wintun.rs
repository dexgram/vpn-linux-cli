//! Validate the signed Wintun 0.14.1 AMD64 binary supplied in the test bundle.
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use ring::digest::{SHA256, digest};

const DRIVER_SIZE: u64 = 427_552;
const DRIVER_SHA256: [u8; 32] = [
    0xe5, 0xda, 0x84, 0x47, 0xdc, 0x2c, 0x32, 0x0e, 0xdc, 0x0f, 0xc5, 0x2f, 0xa0, 0x18, 0x85, 0xc1,
    0x03, 0xde, 0x8c, 0x11, 0x84, 0x81, 0xf6, 0x83, 0x64, 0x3c, 0xac, 0xc3, 0x22, 0x0d, 0xaf, 0xce,
];

pub(super) fn open_driver(path: &Path) -> Result<File> {
    const FILE_SHARE_READ: u32 = 1;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    const INVALID: &str = "Invalid wintun.dll. Restore the complete Windows x64 bundle.";

    // Deny replacement or writes between verification and LoadLibraryEx.
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .context(
            "Cannot open wintun.dll next to TrustTunnel. Extract the complete Windows bundle.",
        )?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file()
            && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
            && meta.len() == DRIVER_SIZE,
        "{INVALID}"
    );
    let mut bytes = Vec::new();
    (&file).take(DRIVER_SIZE + 1).read_to_end(&mut bytes)?;
    ensure!(
        digest(&SHA256, &bytes).as_ref() == DRIVER_SHA256,
        "{INVALID}"
    );
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_truncated_and_replaced_drivers_are_rejected() -> Result<()> {
        let bundle = tempfile::tempdir()?;
        let dll = bundle.path().join("wintun.dll");
        assert!(open_driver(&dll).is_err());
        std::fs::write(&dll, b"MZ")?;
        assert!(open_driver(&dll).is_err());
        File::create(&dll)?.set_len(DRIVER_SIZE)?;
        assert!(open_driver(&dll).is_err());
        Ok(())
    }
}
