use super::{APP_ID, Control, Event, Info, Language, NAME, Scope, Status};
use iced::{
    futures::{SinkExt, Stream},
    stream,
};
use ksni::{Icon, MenuItem, ToolTip, Tray, TrayMethods, menu::StandardItem};
use std::time::Duration;
use tokio::sync::{mpsc, watch};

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

pub(super) fn events(icon: Icon, connected: Icon) -> impl Stream<Item = Event> {
    stream::channel(8, async move |mut output| {
        let (sender, mut clicks) = mpsc::channel(8);
        let info = Info::new(
            Language::English,
            Scope::System,
            Control::Wait,
            &Status::UNKNOWN,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tray::Icons;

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
            &Status::UNKNOWN,
        );
        assert_eq!(item.icon_pixmap()[0].data, item.icon.data);
    }
}
