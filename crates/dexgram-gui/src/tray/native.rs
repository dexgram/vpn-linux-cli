//! Create and update OS menu objects on Iced's event-loop thread. Only
//! pixels and bounded click notifications cross the asynchronous boundary.
use std::error::Error;

use iced::{
    futures::{SinkExt, Stream},
    stream,
};
use tokio::sync::mpsc;
use tray_icon::{
    TrayIcon, TrayIconBuilder,
    menu::{Menu, MenuEvent, MenuItem},
};

use super::{Control, Event, Info, Scope};

#[derive(Clone)]
pub struct Icon {
    data: Vec<u8>,
    width: u32,
    height: u32,
}

pub(super) fn icon(image: &resvg::tiny_skia::Pixmap) -> Icon {
    Icon {
        data: super::rgba(image),
        width: image.width(),
        height: image.height(),
    }
}

impl Icon {
    fn into_icon(self) -> Result<tray_icon::Icon, tray_icon::BadIcon> {
        tray_icon::Icon::from_rgba(self.data, self.width, self.height)
    }
}

pub(super) struct Indicator {
    tray: TrayIcon,
    idle: tray_icon::Icon,
    active: tray_icon::Icon,
    last: Option<Info>,
}

const ACTIONS: [(&str, Control); 4] = [
    ("connect", Control::Connect),
    ("disconnect", Control::Disconnect),
    ("account", Control::AddAccount),
    ("refresh", Control::Refresh),
];

fn action_id(scope: Scope, name: &str) -> String {
    format!("{}-{name}", scope.flag())
}

impl Indicator {
    pub(super) fn new(icon: Icon, connected: Icon) -> Result<Self, Box<dyn Error>> {
        let idle = icon.into_icon()?;
        let active = connected.into_icon()?;
        let tray = TrayIconBuilder::new()
            .with_icon(idle.clone())
            .with_menu(Box::new(Menu::new()))
            .with_menu_on_left_click(true)
            .build()?;
        Ok(Self {
            tray,
            idle,
            active,
            last: None,
        })
    }

    pub(super) fn refresh(&mut self, info: Info) -> Result<(), Box<dyn Error>> {
        if self.last == Some(info) {
            return Ok(());
        }
        let t = info.language.text();
        let description = info.description();
        let name = ACTIONS
            .iter()
            .find(|(_, control)| *control == info.control)
            .map_or("wait", |(name, _)| *name);
        let menu = Menu::with_items(&[
            &MenuItem::new(&description, false, None),
            &MenuItem::with_id("show", t.open, true, None),
            &MenuItem::with_id(
                action_id(info.scope, name),
                info.control.label(t),
                info.control != Control::Wait,
                None,
            ),
            &MenuItem::with_id("quit", t.quit, true, None),
        ])?;
        self.tray.set_menu(Some(Box::new(menu)));
        self.tray.set_tooltip(Some(description))?;
        let icon = if info.connected {
            &self.active
        } else {
            &self.idle
        };
        self.tray.set_icon(Some(icon.clone()))?;
        self.last = Some(info);
        Ok(())
    }
}

fn click(id: &str) -> Option<Event> {
    match id {
        "show" => Some(Event::Show),
        "quit" => Some(Event::Quit),
        _ => {
            for scope in [Scope::System, Scope::Personal] {
                for (name, control) in ACTIONS {
                    if id == action_id(scope, name) {
                        return Some(Event::Control(scope, control));
                    }
                }
            }
            None
        }
    }
}

pub(super) fn events(icon: Icon, connected: Icon) -> impl Stream<Item = Event> {
    stream::channel(8, async move |mut output| {
        let (sender, mut clicks) = mpsc::channel(8);
        MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
            if let Some(action) = click(event.id().as_ref()) {
                // Never block the window thread during a burst of clicks or shutdown.
                match sender.try_send(action) {
                    Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        eprintln!("The notification menu is busy. Retry the action.");
                    }
                }
            }
        }));
        if output.send(Event::Install(icon, connected)).await.is_err() {
            return;
        }
        while let Some(event) = clicks.recv().await {
            if output.send(event).await.is_err() {
                break;
            }
        }
    })
}
