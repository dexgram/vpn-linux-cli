use iced::widget::{button, container, text_input};
use iced::{Background, Color, Degrees, Font, Theme, border, color, font, gradient};

pub const BOLD: Font = Font {
    weight: font::Weight::Bold,
    ..Font::DEFAULT
};
pub const MEDIUM: Font = Font {
    weight: font::Weight::Semibold,
    ..Font::DEFAULT
};
pub const BLUE: Color = color!(0x1f6bff);
pub const DEEP_BLUE: Color = color!(0x1242c5);

#[derive(Clone, Copy)]
pub struct Palette {
    pub ink: Color,
    pub muted: Color,
    pub accent: Color,
    pub positive: Color,
    pub warning: Color,
    pub surface: Color,
    pub bar: Color,
    pub line: Color,
    pub tint: Color,
    backdrop: [Color; 2],
}

pub fn gradient(top: Color, bottom: Color) -> Background {
    gradient::Linear::new(Degrees(180.0))
        .add_stop(0.0, top)
        .add_stop(1.0, bottom)
        .into()
}

impl Palette {
    pub fn new(theme: &Theme) -> Self {
        match theme {
            Theme::Dark => Self {
                ink: color!(0xf4f7ff),
                muted: color!(0xadc2e4),
                accent: color!(0x3eb7ff),
                positive: color!(0x56eda2),
                warning: color!(0xffc270),
                surface: color!(0x142b4c),
                bar: color!(0x0d1e39),
                line: color!(0x29496f),
                tint: color!(0x1c3961),
                backdrop: [color!(0x0c203c), color!(0x08162e)],
            },
            _ => Self {
                ink: color!(0x0b2045),
                muted: color!(0x465f83),
                accent: color!(0x155bea),
                positive: color!(0x07803c),
                warning: color!(0x994410),
                surface: Color::WHITE,
                bar: color!(0xf4f9ff),
                line: color!(0xc9d9f1),
                tint: color!(0xe3efff),
                backdrop: [color!(0xdff2ff), color!(0xf1f5ff)],
            },
        }
    }

    pub fn background(self) -> Background {
        let [top, bottom] = self.backdrop;
        gradient(top, bottom)
    }

    pub fn card(self) -> container::Style {
        container::Style {
            background: Some(self.surface.into()),
            border: border::rounded(14).width(1).color(self.line),
            ..Default::default()
        }
    }

    pub fn tile(self, status: button::Status) -> button::Style {
        let card = self.card();
        let border = match status {
            button::Status::Hovered | button::Status::Pressed => card.border.color(self.accent),
            _ => card.border,
        };
        button::Style {
            border,
            background: card.background,
            shadow: card.shadow,
            ..Default::default()
        }
    }

    pub fn flat(self, status: button::Status) -> button::Style {
        let background = match status {
            button::Status::Hovered | button::Status::Pressed => Some(self.tint.into()),
            _ => None,
        };
        button::Style {
            background,
            text_color: self.ink,
            border: border::rounded(9),
            ..Default::default()
        }
    }

    pub fn field(self, status: text_input::Status) -> text_input::Style {
        let outline = match status {
            text_input::Status::Focused { .. } | text_input::Status::Hovered => self.accent,
            _ => self.line,
        };
        text_input::Style {
            background: self.surface.into(),
            border: border::rounded(10).width(1).color(outline),
            value: self.ink,
            placeholder: self.muted,
            icon: self.muted,
            selection: self.accent.scale_alpha(0.25),
        }
    }
}

pub fn primary(_: &Theme, status: button::Status) -> button::Style {
    let background = match status {
        button::Status::Hovered | button::Status::Pressed => DEEP_BLUE,
        button::Status::Disabled => BLUE.scale_alpha(0.4),
        button::Status::Active => BLUE,
    };
    button::Style {
        background: Some(background.into()),
        text_color: Color::WHITE,
        border: border::rounded(10),
        ..Default::default()
    }
}
