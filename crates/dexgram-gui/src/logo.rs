//! The window, tray and installer use the same centered square rendering.
use resvg::{tiny_skia::Pixmap, usvg};

pub const SVG: &[u8] = include_bytes!("../assets/logo.svg");

pub fn render(size: u16) -> Result<Pixmap, Box<dyn std::error::Error>> {
    let dimension = u32::from(size);
    let tree = usvg::Tree::from_data(SVG, &usvg::Options::default())?;
    let mut pixels =
        Pixmap::new(dimension, dimension).ok_or("Cannot allocate the application icon.")?;
    let scale = f32::from(size) / tree.size().width();
    let top = (f32::from(size) - tree.size().height() * scale) / 2.0;
    let transform = resvg::tiny_skia::Transform::from_scale(scale, scale).post_translate(0.0, top);
    resvg::render(&tree, transform, &mut pixels.as_mut());
    Ok(pixels)
}
