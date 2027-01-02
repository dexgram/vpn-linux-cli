//! Single-stroke symbols use the same palette as their labels.
use iced::Color;
use iced::widget::{Svg, svg};
use std::sync::{LazyLock, OnceLock};

pub fn logo() -> Svg<'static> {
    static LOGO: LazyLock<svg::Handle> =
        LazyLock::new(|| svg::Handle::from_memory(crate::tray::LOGO));
    svg(LOGO.clone()).width(38).height(32)
}

#[derive(Clone, Copy)]
pub enum Icon {
    Settings,
    Hide,
    Shield,
    Servers,
    User,
    Start,
    Check,
    Offline,
    Pending,
    Question,
    Monitor,
    Globe,
    Protected,
    Arrow,
    Refresh,
    Auto,
    Protocol,
}

impl Icon {
    pub fn draw(self, size: u32, color: Color) -> Svg<'static> {
        // Each match arm owns one immutable handle. Tint and size stay on the widget.
        macro_rules! symbol {
            ($path:literal, $weight:literal) => {{
                static HANDLE: LazyLock<svg::Handle> = LazyLock::new(|| {
                    svg::Handle::from_memory(concat!(
                        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="none" stroke="black" stroke-width=""#,
                        $weight,
                        r#"" stroke-linecap="round" stroke-linejoin="round" d=""#,
                        $path, r#""/></svg>"#
                    ).as_bytes())
                });
                HANDLE.clone()
            }};
        }
        let handle = match self {
            Self::Hide => symbol!("M4 5h16M12 9v12M7 16l5 5 5-5", "1.9"),
            Self::Settings => symbol!(
                "M10 2h4l.6 2.4 2 .9 2.2-1.1 2.9 3.6-1.8 1.9.4 2.2 2 1.4-1.1 4.1-2.6.1-1.4 1.6.2 2L13 22l-1-2-2-.3-1.7 1.5-3.8-2.3.8-2.4-1.1-1.8-2.3-.6.1-4.3 2.2-.6L5.4 7 4.8 5l3.4-2L10 4Z M15.5 12a3.5 3.5 0 1 1-7 0 3.5 3.5 0 0 1 7 0Z",
                "1.9"
            ),
            Self::Shield => symbol!("M12 2 3 5.5V10q0 7.7 9 12 9-4.3 9-12V5.5Z", "1.9"),
            Self::Servers => symbol!(
                "M5 3h14q3 0 3 3v2q0 3-3 3H5q-3 0-3-3V6q0-3 3-3ZM5 13h14q3 0 3 3v2q0 3-3 3H5q-3 0-3-3v-2q0-3 3-3ZM6 7h.2M9.5 7h.2M6 17h.2M9.5 17h.2",
                "1.9"
            ),
            Self::User => symbol!(
                "M17 7a5 5 0 1 1-10 0 5 5 0 0 1 10 0M2.5 22q.8-7.5 9.5-7.5t9.5 7.5",
                "1.9"
            ),
            Self::Start => symbol!("M12 2.3v9M6.5 5.7a9 9 0 1 0 11 0", "2.4"),
            Self::Check => symbol!(
                "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M7.5 12l3 3 6-6",
                "1.9"
            ),
            Self::Offline => symbol!("M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M7.8 12H16", "1.9"),
            Self::Pending => symbol!("M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M12 6v6l4 2", "1.9"),
            Self::Question => symbol!(
                "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M9 9a3 3 0 1 1 4 2.8q-1 .4-1 1.7M12 17v.1",
                "1.9"
            ),
            Self::Monitor => symbol!("M2 3h20v14H2zM12 17v4M7 21h10", "1.9"),
            Self::Globe => symbol!(
                "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M2 12h20M12 2c-5.8 3.8-5.8 16.2 0 20 5.8-3.8 5.8-16.2 0-20Z",
                "1.9"
            ),
            Self::Protected => symbol!(
                "M12 2 3 5.5V10q0 7.7 9 12 9-4.3 9-12V5.5ZM8 12l3 3 5-6",
                "1.9"
            ),
            Self::Arrow => symbol!("M9 5l7 7-7 7", "1.9"),
            Self::Refresh => symbol!("M21 10a9 9 0 1 0-1 7M21 4v6h-6", "1.9"),
            Self::Auto => symbol!(
                "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M12 1v5M12 18v5M1 12h5M18 12h5M14 12a2 2 0 1 1-4 0 2 2 0 1 1 4 0",
                "1.9"
            ),
            Self::Protocol => symbol!("M4 8h16l-5-5M20 16H4l5 5", "1.9"),
        };
        svg(handle)
            .width(size)
            .height(size)
            .style(move |_, _| svg::Style { color: Some(color) })
    }
}

pub fn halo(connected: bool) -> Svg<'static> {
    static ACTIVE: OnceLock<svg::Handle> = OnceLock::new();
    static IDLE: OnceLock<svg::Handle> = OnceLock::new();
    let handle = if connected { &ACTIVE } else { &IDLE };
    svg(handle.get_or_init(|| halo_handle(connected)).clone())
        .width(208)
        .height(164)
}

fn halo_handle(connected: bool) -> svg::Handle {
    let color = if connected { "#16cf72" } else { "#239cff" };
    let document = format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 208 164">
        <defs><radialGradient id="glow"><stop offset=".76" stop-color="{color}" stop-opacity=".38"/>
        <stop offset="1" stop-color="{color}" stop-opacity="0"/></radialGradient></defs>
        <ellipse cx="104" cy="82" rx="98" ry="83" fill="url(#glow)"/>
        <circle cx="104" cy="82" r="74.5" stroke="{color}" stroke-width="3" fill="none"/>
        <path fill="#18adff" d="M151 157l6-3-2 6zM164 151l7 3-6 4zM176 144l5 6-7-1zM187 144l6-1-3 5zM168 134l5 7-8-1zM178 127l6 3-5 5zM188 119l-5 5-2-6zM196 128l5-2-2 5zM186 108l6 3-5 3zM194 102l-3-3 4-2z"/>
    </svg>"##
    );
    svg::Handle::from_memory(document.into_bytes())
}
