//! Only hide the window after the desktop accepts the icon. Reopen it on
//! panel loss, including failures while updating the native menu.
use crate::language::Language;
use iced::{Size, Task, window};
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use {ksni::Icon, linux::events, tokio::sync::watch};
#[cfg(not(target_os = "linux"))]
mod native;
#[cfg(not(target_os = "linux"))]
use native::{Icon, events};
use resvg::tiny_skia;

use crate::app::Control;
use crate::model::{Scope, Status};

#[cfg(target_os = "linux")]
const APP_ID: &str = "com.dexgram.VPN";
#[cfg(target_os = "linux")]
const NAME: &str = "DexGram VPN";

#[derive(Clone)]
pub struct Icons {
    window: window::Icon,
    tray: Icon,
    connected: Icon,
}

fn rgba(pixels: &tiny_skia::Pixmap) -> Vec<u8> {
    pixels
        .pixels()
        .iter()
        .flat_map(|pixel| {
            let color = pixel.demultiply();
            [color.red(), color.green(), color.blue(), color.alpha()]
        })
        .collect()
}

impl Icons {
    pub fn load() -> Result<Self, Box<dyn std::error::Error>> {
        const SIZE: u16 = 64;
        let side = u32::from(SIZE);
        let mut pixels = crate::logo::render(SIZE)?;
        let window = window::icon::from_rgba(rgba(&pixels), side, side)?;
        // Render both states once. The Linux panel expects network-order ARGB.
        #[cfg(not(target_os = "linux"))]
        let panel_icon = native::icon;
        #[cfg(target_os = "linux")]
        let panel_icon = |pixels: &tiny_skia::Pixmap| {
            let data = pixels
                .pixels()
                .iter()
                .flat_map(|pixel| {
                    let c = pixel.demultiply();
                    [c.alpha(), c.red(), c.green(), c.blue()]
                })
                .collect();
            Icon {
                width: i32::from(SIZE),
                height: i32::from(SIZE),
                data,
            }
        };
        let tray = panel_icon(&pixels);
        for (radius, [r, g, b]) in [(13.0, [11, 32, 69]), (10.0, [86, 237, 162])] {
            let dot = tiny_skia::PathBuilder::from_circle(50.0, 50.0, radius)
                .ok_or("Cannot create the connection indicator.")?;
            let mut paint = tiny_skia::Paint::default();
            paint.set_color_rgba8(r, g, b, 255);
            pixels.fill_path(
                &dot,
                &paint,
                tiny_skia::FillRule::Winding,
                tiny_skia::Transform::identity(),
                None,
            );
        }
        Ok(Self {
            window,
            tray,
            connected: panel_icon(&pixels),
        })
    }
}

pub enum Event {
    #[cfg(not(target_os = "linux"))]
    Install(Icon, Icon),
    #[cfg(target_os = "linux")]
    Ready(watch::Sender<Info>),
    Offline,
    Show,
    Close(window::Id),
    Control(Scope, Control),
    Quit,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Info {
    scope: Scope,
    control: Control,
    language: Language,
    label: &'static str,
    connected: bool,
}

impl Info {
    pub fn new(language: Language, scope: Scope, control: Control, status: &Status) -> Self {
        Self {
            scope,
            control,
            language,
            label: status.label(language.text()),
            connected: matches!(status, Status::Connected { .. }),
        }
    }

    fn description(self) -> String {
        format!(
            "{} · {}",
            self.scope.label(self.language.text()),
            self.label
        )
    }
}

pub struct Panel {
    window: Option<window::Id>,
    icon: window::Icon,
    #[cfg(not(target_os = "linux"))]
    indicator: Option<native::Indicator>,
    #[cfg(target_os = "linux")]
    updates: Option<watch::Sender<Info>>,
}

impl Panel {
    pub fn new(icons: Icons) -> (Self, Task<Event>) {
        let mut panel = Self {
            window: None,
            icon: icons.window,
            #[cfg(not(target_os = "linux"))]
            indicator: None,
            #[cfg(target_os = "linux")]
            updates: None,
        };
        let tray = Task::run(events(icons.tray, icons.connected), std::convert::identity)
            .chain(Task::done(Event::Offline));
        let tasks = Task::batch([panel.show(), tray]);
        (panel, tasks)
    }

    pub fn available(&self) -> bool {
        #[cfg(not(target_os = "linux"))]
        {
            self.indicator.is_some()
        }
        #[cfg(target_os = "linux")]
        self.updates
            .as_ref()
            .is_some_and(|updates| !updates.is_closed())
    }

    pub fn hidden(&self) -> bool {
        self.window.is_none()
    }

    pub fn refresh(&mut self, next: Info) -> Task<Event> {
        #[cfg(not(target_os = "linux"))]
        if let Some(indicator) = &mut self.indicator
            && let Err(error) = indicator.refresh(next)
        {
            eprintln!("Cannot refresh the notification icon: {error}");
            return self.handle(Event::Offline);
        }
        #[cfg(target_os = "linux")]
        if let Some(updates) = &self.updates {
            updates.send_if_modified(|current| {
                let changed = *current != next;
                *current = next;
                changed
            });
        }
        Task::none()
    }

    pub fn show(&mut self) -> Task<Event> {
        if let Some(id) = self.window {
            return window::minimize(id, false).chain(window::gain_focus(id));
        }
        let (id, task) = window::open(window::Settings {
            size: Size::new(420.0, 620.0),
            min_size: Some(Size::new(360.0, 500.0)),
            position: window::Position::Centered,
            icon: Some(self.icon.clone()),
            exit_on_close_request: false,
            #[cfg(target_os = "linux")]
            platform_specific: window::settings::PlatformSpecific {
                application_id: APP_ID.into(),
                ..Default::default()
            },
            ..Default::default()
        });
        self.window = Some(id);
        task.discard()
    }

    pub fn minimize(&mut self) -> Task<Event> {
        let Some(id) = self.window else {
            return Task::none();
        };
        if self.available() {
            self.window = None;
            window::close(id)
        } else {
            window::minimize(id, true)
        }
    }

    pub fn handle(&mut self, event: Event) -> Task<Event> {
        match event {
            #[cfg(not(target_os = "linux"))]
            Event::Install(icon, connected) => match native::Indicator::new(icon, connected) {
                Ok(indicator) => self.indicator = Some(indicator),
                Err(error) => eprintln!("Cannot install the notification icon: {error}"),
            },
            #[cfg(target_os = "linux")]
            Event::Ready(updates) => self.updates = Some(updates),
            Event::Offline => {
                #[cfg(target_os = "linux")]
                {
                    self.updates = None;
                }
                #[cfg(not(target_os = "linux"))]
                {
                    self.indicator = None;
                }
                if self.window.is_none() {
                    return self.show();
                }
            }
            Event::Show => return self.show(),
            Event::Close(id) if self.window == Some(id) => {
                return if self.available() {
                    self.minimize()
                } else {
                    iced::exit()
                };
            }
            Event::Quit => return iced::exit(),
            Event::Close(_) | Event::Control(..) => {}
        }
        Task::none()
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn a_hidden_window_is_always_recoverable() {
        let (mut panel, _) = Panel::new(Icons::load().unwrap());
        let initial = panel.window.unwrap();
        let _minimized = panel.minimize();
        assert_eq!(panel.window, Some(initial));
        let (tx, rx) = watch::channel(Info::new(
            Language::French,
            Scope::System,
            Control::Wait,
            &Status::UNKNOWN,
        ));
        let _registered = panel.handle(Event::Ready(tx));
        let _close = panel.handle(Event::Close(initial));
        assert!(panel.hidden());
        drop(rx);
        assert!(!panel.available());
        let _show = panel.handle(Event::Offline);
        assert!(!panel.hidden());
        assert_ne!(panel.window, Some(initial));
        let _late_close = panel.handle(Event::Close(initial));
        assert!(!panel.hidden());
    }
}
