//! Generate packaging assets from the desktop logo without an image editor.
use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::Path;

#[path = "../src/logo.rs"]
mod logo;

fn windows(output: &Path) -> Result<(), Box<dyn Error>> {
    // ICO encodes 256 pixels as zero in its one-byte dimension fields.
    let sizes = [16_u16, 24, 32, 48, 64, 128, 256];
    let mut file = fs::File::create(output.join("DexGram.ico"))?;
    file.write_all(&[0, 0, 1, 0])?;
    file.write_all(&u16::try_from(sizes.len())?.to_le_bytes())?;
    let header = 6 + 16 * sizes.len();
    let mut images = Vec::new();
    for size in sizes {
        let png = logo::render(size)?.encode_png()?;
        let side = if size == 256 { 0 } else { u8::try_from(size)? };
        file.write_all(&[side, side, 0, 0, 1, 0, 32, 0])?;
        file.write_all(&u32::try_from(png.len())?.to_le_bytes())?;
        file.write_all(&u32::try_from(header + images.len())?.to_le_bytes())?;
        images.extend_from_slice(&png);
    }
    file.write_all(&images)?;
    file.sync_all()?;
    Ok(())
}

fn macos(output: &Path) -> Result<(), Box<dyn Error>> {
    let directory = output.join("DexGram.iconset");
    fs::create_dir_all(&directory)?;
    for size in [16, 32, 128, 256, 512] {
        for (scale, suffix) in [(1, ""), (2, "@2x")] {
            let path = directory.join(format!("icon_{size}x{size}{suffix}.png"));
            logo::render(size * scale)?.save_png(path)?;
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let output = Path::new("target/desktop-icons");
    fs::create_dir_all(output)?;
    match std::env::args().nth(1).as_deref() {
        Some("windows") => windows(output),
        Some("macos") => macos(output),
        _ => Err("Expected windows or macos.".into()),
    }
}
