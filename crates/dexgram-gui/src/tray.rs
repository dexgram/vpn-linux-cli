//! An optional `StatusNotifierItem` on the user's session bus. Only discard
//! the window once a panel has accepted the icon. Reopen it on panel loss.
use crate::language::Language;
use std::time::Duration;

use iced::futures::{SinkExt, Stream};
use iced::{Size, Task, stream, window};
use ksni::{Icon, MenuItem, ToolTip, Tray, TrayMethods, menu::StandardItem};
use resvg::{tiny_skia, usvg};
use tokio::sync::{mpsc, watch};

use crate::app::Control;
use crate::model::{Scope, Status};

pub const LOGO: &[u8] = include_bytes!("../assets/logo.svg");
const APP_ID: &str = "com.dexgram.VPN";
const NAME: &str = "DexGram VPN";

#[derive(Clone)]
pub struct Icons {
    window: window::Icon,
    tray: Icon,
    connected: Icon,
}

impl Icons {
    pub fn load() -> Result<Self, Box<dyn std::error::Error>> {
        const SIZE: u16 = 64;
        let side = u32::from(SIZE);
        let tree = usvg::Tree::from_data(LOGO, &usvg::Options::default())?;
        let mut pixels =
            tiny_skia::Pixmap::new(side, side).ok_or("Cannot allocate the window icon.")?;
        let scale = f32::from(SIZE) / tree.size().width();
        let top = (f32::from(SIZE) - tree.size().height() * scale) / 2.0;
        let transform = tiny_skia::Transform::from_scale(scale, scale).post_translate(0.0, top);
        resvg::render(&tree, transform, &mut pixels.as_mut());
        let rgba = pixels
            .pixels()
            .iter()
            .flat_map(|pixel| {
                let c = pixel.demultiply();
                [c.red(), c.green(), c.blue(), c.alpha()]
            })
            .collect();
        let window = window::icon::from_rgba(rgba, side, side)?;
        // The panel expects ARGB in network byte order. Prepare both variants
        // once so a status update needs no rendering or image decoding.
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
    fn new(language: Language, scope: Scope, control: Control, status: &Status) -> Self {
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

struct Item {
    icon: Icon,
    connected: Icon,
    info: Info,
    events: mpsc::Sender<Event>,
}

impl Item {
    fn notify(&self, event: Event) {
        // A D-Bus callback must never block. Coalesce excess clicks if Iced
        // is already handling a burst, and stop sending once it has exited.
        match self.events.try_send(event) {
            Ok(())
            | Err(mpsc::error::TrySendError::Full(_) | mpsc::error::TrySendError::Closed(_)) => {}
        }
    }
}

impl Tray for Item {
    fn id(&self) -> String {
        APP_ID.into()
    }
    fn title(&self) -> String {
        NAME.into()
    }
    fn icon_pixmap(&self) -> Vec<Icon> {
        let icon = if self.info.connected {
            &self.connected
        } else {
            &self.icon
        };
        vec![icon.clone()]
    }

    fn icon_accessible_desc(&self) -> String {
        self.info.description()
    }
    fn tool_tip(&self) -> ToolTip {
        ToolTip {
            title: self.title(),
            description: self.info.description(),
            ..Default::default()
        }
    }

    fn activate(&mut self, _: i32, _: i32) {
        self.notify(Event::Show);
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let info = self.info;
        let t = info.language.text();
        vec![
            StandardItem {
                label: info.description(),
                enabled: false,
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: t.open.into(),
                activate: Box::new(|item: &mut Self| item.notify(Event::Show)),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: info.control.label(t).into(),
                enabled: info.control != Control::Wait,
                activate: Box::new(move |item: &mut Self| {
                    item.notify(Event::Control(info.scope, info.control));
                }),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: t.quit.into(),
                activate: Box::new(|item: &mut Self| item.notify(Event::Quit)),
                ..Default::default()
            }
            .into(),
        ]
    }

    fn watcher_offline(&self, _: ksni::OfflineReason) -> bool {
        // Shut down the item. Dropping its sender wakes the window owner.
        false
    }
}

fn events(icon: Icon, connected: Icon) -> impl Stream<Item = Event> {
    stream::channel(8, async move |mut output| {
        let (sender, mut clicks) = mpsc::channel(8);
        let info = Info::new(
            Language::English,
            Scope::System,
            Control::Wait,
            &Status::Unavailable,
        );
        let (updates, mut changes) = watch::channel(info);
        let item = Item {
            icon,
            connected,
            info,
            events: sender,
        };
        let Ok(Ok(handle)) = tokio::time::timeout(Duration::from_secs(5), item.spawn()).await
        else {
            // The desktop has no compatible panel. Keep ordinary window behavior.
            return;
        };
        if output.send(Event::Ready(updates)).await.is_err() {
            handle.shutdown().await;
            return;
        }
        loop {
            tokio::select! {
                click = clicks.recv() => {
                    let Some(click) = click else { break };
                    if output.send(click).await.is_err() { break; }
                }
                change = changes.changed() => {
                    if change.is_err() { break; }
                    let info = *changes.borrow_and_update();
                    if handle.update(move |item| item.info = info).await.is_none() { break; }
                }
            }
        }
        if !handle.is_closed() {
            handle.shutdown().await;
        }
    })
}

pub struct Panel {
    window: Option<window::Id>,
    icon: window::Icon,
    updates: Option<watch::Sender<Info>>,
}

impl Panel {
    pub fn new(icons: Icons) -> (Self, Task<Event>) {
        let mut panel = Self {
            window: None,
            icon: icons.window,
            updates: None,
        };
        let tray = Task::run(events(icons.tray, icons.connected), std::convert::identity)
            .chain(Task::done(Event::Offline));
        let tasks = Task::batch([panel.show(), tray]);
        (panel, tasks)
    }

    pub fn available(&self) -> bool {
        self.updates
            .as_ref()
            .is_some_and(|updates| !updates.is_closed())
    }

    pub fn hidden(&self) -> bool {
        self.window.is_none()
    }

    pub fn refresh(&self, language: Language, scope: Scope, control: Control, status: &Status) {
        if let Some(updates) = &self.updates {
            let next = Info::new(language, scope, control, status);
            updates.send_if_modified(|current| {
                let changed = *current != next;
                *current = next;
                changed
            });
        }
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
            Event::Ready(updates) => self.updates = Some(updates),
            Event::Offline => {
                self.updates = None;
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

#[cfg(test)]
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
            &Status::Unavailable,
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

    #[test]
    fn only_a_confirmed_connection_gets_a_green_indicator() {
        let icons = Icons::load().unwrap();
        assert_ne!(icons.tray.data, icons.connected.data);
        let (events, _) = mpsc::channel(1);
        let mut item = Item {
            icon: icons.tray,
            connected: icons.connected,
            events,
            info: Info::new(
                Language::French,
                Scope::System,
                Control::Disconnect,
                &Status::Connecting { server: None },
            ),
        };
        assert_eq!(item.icon_pixmap()[0].data, item.icon.data);
        let connected = Status::decode(true, br#"{"version":2,"state":"connected","server":{"country":"CA","city":null,"domain":"ca.test"},"connection":{"mode":"socks5","port":1080}}
"#);
        item.info = Info::new(
            Language::French,
            Scope::Personal,
            Control::Disconnect,
            &connected,
        );
        assert_eq!(item.icon_pixmap()[0].data, item.connected.data);
        assert_eq!(item.icon_accessible_desc(), "Proxy personnel · Connecté");
        item.info = Info::new(
            Language::French,
            Scope::Personal,
            Control::Refresh,
            &Status::Unavailable,
        );
        assert_eq!(item.icon_pixmap()[0].data, item.icon.data);
    }
}
