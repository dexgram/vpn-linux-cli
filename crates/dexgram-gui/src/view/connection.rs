use iced::widget::{Column, button, column, container, row, space, stack, text};
use iced::{Center, Color, Fill, border, color};

use super::icons::{self, Icon};
use super::style::{BLUE, BOLD, DEEP_BLUE, MEDIUM, Palette, gradient};
use super::{Content, divider, location, notice};
use crate::app::{App, Control, ExitIp, Page, Pending, Ui};
use crate::model::{Connection, Dns, Mode, NATIVE, Policy, Profile, Rules, Scope, Status};

pub fn page(app: &App, colors: Palette) -> Content<'_> {
    let t = app.language.text();
    let status = app.status(app.scope);
    let (label, icon, color) = heading(app, colors);
    let title = row![icon.draw(27, color), text(label).font(BOLD).size(22)]
        .spacing(9)
        .align_y(Center);
    let mut heading = column![title].align_x(Center);
    let address = match app.exit_ip {
        ExitIp::Idle => None,
        ExitIp::Checking => Some(format!("{} · {}", t.exit_ip, t.checking)),
        ExitIp::Known(ip) => Some(format!("{} · {ip}", t.exit_ip)),
        ExitIp::Unavailable => Some(t.ip_failed.to_owned()),
    };
    if let Some(address) = address {
        heading = heading.push(
            button(text(address).size(14).color(colors.muted))
                .padding([2, 5])
                .on_press_maybe((!matches!(app.exit_ip, ExitIp::Checking)).then_some(Ui::CheckIp))
                .style(move |_, status| colors.flat(status)),
        );
    }
    let mut body = column![
        heading,
        space().height(4),
        power(app, colors),
        space().height(9),
        selector(app, colors),
        space().height(9),
        details(app, colors),
    ]
    .align_x(Center);
    if let Some(message) = warning(app) {
        body = body
            .push(space().height(10))
            .push(notice(message, colors.warning));
    }
    if NATIVE {
        return body.into();
    }
    let other = match app.scope {
        Scope::System => Scope::Personal,
        Scope::Personal => Scope::System,
    };
    let prompt = if app.status(other).active() {
        Some(format!("{} · {}", t.other_session, other.label(t)))
    } else if app.ready && matches!(status, Status::Unavailable { .. }) {
        Some(format!("{} · {}", t.view_profile, other.label(t)))
    } else if other == Scope::System && matches!(app.status(other), Status::Unavailable { .. }) {
        Some(t.system_access.into())
    } else {
        None
    };
    if let Some(prompt) = prompt {
        body = body.push(
            button(text(prompt).size(14).color(colors.accent))
                .on_press_maybe(app.pending.is_none().then_some(Ui::Scope(other)))
                .style(move |_, status| colors.flat(status)),
        );
    }
    body.into()
}

fn selector(app: &App, colors: Palette) -> Content<'_> {
    let t = app.language.text();
    let status = app.status(app.scope);
    if app.protocol_open && can_choose_protocol(app) {
        let options = super::pages::protocols(app, colors, Ui::ApplyProtocol);
        let hint = if status.active() {
            t.reconnect_hint
        } else {
            t.next_protocol
        };
        return column![text(hint).size(13).color(colors.muted), options]
            .spacing(4)
            .into();
    }
    let destination = if status.active() {
        status.location()
    } else {
        app.selection.as_ref()
    };
    let fallback = if status.active() {
        t.finding
    } else if !NATIVE && app.scope == Scope::System {
        t.system_selection
    } else {
        t.automatic
    };
    button(
        row![
            location(destination, fallback, colors, app.language),
            Icon::Arrow.draw(20, colors.muted)
        ]
        .spacing(8)
        .align_y(Center),
    )
    .width(Fill)
    .padding([9, 16])
    .on_press_maybe(app.ready.then_some(Ui::Open(Page::Servers)))
    .style(move |_, status| colors.tile(status))
    .into()
}

fn can_choose_protocol(app: &App) -> bool {
    app.pending.is_none()
        && (app.can_select() || matches!(app.status(app.scope), Status::Disconnected))
}

fn heading(app: &App, colors: Palette) -> (&'static str, Icon, Color) {
    let t = app.language.text();
    if !app.ready {
        return (t.checking, Icon::Pending, colors.accent);
    }
    let status = app.status(app.scope);
    let (icon, color) = match status {
        Status::Connected { .. } => (Icon::Check, colors.positive),
        Status::Disconnected
            if matches!(app.pending, Some(Pending::StartProxy | Pending::Connect)) =>
        {
            return (t.connecting, Icon::Pending, colors.accent);
        }
        Status::Disconnected => (Icon::Offline, colors.muted),
        Status::Connecting { .. } | Status::Verifying { .. } => (Icon::Pending, colors.accent),
        Status::Recovering { .. } => (Icon::Pending, colors.warning),
        Status::Stopping => (Icon::Pending, colors.muted),
        Status::Unavailable { .. } => (Icon::Question, colors.warning),
    };
    (status.label(t), icon, color)
}

fn power(app: &App, colors: Palette) -> Content<'static> {
    let t = app.language.text();
    let control = app.control();
    let glyph = match control {
        Control::Connect | Control::Disconnect => Icon::Start,
        Control::AddAccount => Icon::User,
        Control::Refresh => Icon::Refresh,
        Control::Wait => Icon::Pending,
    };
    let label = match app.pending {
        Some(Pending::StopForRestart(..) | Pending::AwaitStop(..)) => t.recovering,
        Some(Pending::Disconnect) => t.stopping,
        Some(Pending::Connect | Pending::StartProxy) => t.starting,
        _ => control.label(t),
    };
    let connected = matches!(app.status(app.scope), Status::Connected { .. });
    let center = button(
        container(glyph.draw(64, Color::WHITE))
            .center_x(136)
            .center_y(136),
    )
    .padding(0)
    .on_press_maybe((control != Control::Wait).then_some(Ui::Control(control)))
    .style(|_, status| {
        let fill = match status {
            button::Status::Hovered | button::Status::Pressed => gradient(BLUE, DEEP_BLUE),
            button::Status::Disabled => gradient(color!(0x85abcd), color!(0x406699)),
            button::Status::Active => gradient(color!(0x20b2ff), color!(0x0654ff)),
        };
        button::Style {
            background: Some(fill),
            border: border::rounded(68),
            ..Default::default()
        }
    });
    let art = stack![
        icons::halo(connected),
        container(center).center_x(208).center_y(164)
    ];
    column![art, text(label).color(colors.ink).font(BOLD).size(18)]
        .spacing(6)
        .align_x(Center)
        .into()
}

fn mode(app: &App) -> String {
    let t = app.language.text();
    match app.status(app.scope) {
        Status::Connected {
            connection: Connection::Socks5 { port },
            ..
        }
        | Status::Verifying { port, .. } => {
            format!("127.0.0.1:{port}")
        }
        Status::Connected {
            connection: Connection::Tun { .. },
            ..
        } => "TUN".into(),
        _ if app.scope == Scope::Personal => "SOCKS5".into(),
        _ if NATIVE => "TUN".into(),
        _ => match app.profile {
            Some(Profile::Configured {
                mode: Some(Mode::Socks5),
                ..
            }) => "SOCKS5".into(),
            Some(Profile::Configured {
                mode: Some(Mode::Tun),
                ..
            }) => "TUN".into(),
            Some(Profile::Missing { .. }) => t.unconfigured.into(),
            _ => t.unknown.into(),
        },
    }
}

fn protocol_line(app: &App) -> Option<(&'static str, String)> {
    let t = app.language.text();
    let preference = app.current_preference();
    match app.status(app.scope) {
        Status::Connected { protocol, .. } if app.pending.is_none() => {
            let value = match protocol {
                Some(active) if preference == Some(crate::model::Protocol::Auto) => {
                    format!("{} · Auto", active.label())
                }
                Some(active) => active.label().to_owned(),
                None => t.unknown.to_owned(),
            };
            Some((t.protocol, value))
        }
        Status::Disconnected => Some((t.protocol, preference?.label().to_owned())),
        _ => None,
    }
}

fn details(app: &App, colors: Palette) -> Content<'static> {
    let t = app.language.text();
    let mut rows = Vec::new();
    let mut item = |icon: Icon, label: &'static str, value: String, color| {
        let content = row![
            icon.draw(20, colors.muted),
            text(label).font(MEDIUM).size(14).width(Fill),
            text(value).size(14).font(MEDIUM).color(color)
        ]
        .spacing(11)
        .align_y(Center);
        if !rows.is_empty() {
            rows.push(divider(colors));
        }
        rows.push(container(content).center_y(32).into());
    };
    let status = app.status(app.scope);
    item(Icon::Monitor, app.scope.label(t), mode(app), colors.muted);
    match status {
        Status::Connected {
            connection:
                Connection::Tun {
                    kill_switch,
                    dns,
                    dns_warning,
                    lan_dns_only,
                },
            ..
        } => {
            let (switch, color) = if *kill_switch {
                (t.enabled, colors.positive)
            } else {
                (t.disabled, colors.warning)
            };
            item(Icon::Protected, t.kill_switch, switch.into(), color);
            let (resolver, color) = match dns {
                _ if *dns_warning || *lan_dns_only => (t.check_dns, colors.warning),
                Dns::Default => (t.default_dns, colors.muted),
                Dns::Custom => (t.custom, colors.muted),
            };
            item(Icon::Globe, "DNS", resolver.into(), color);
        }
        _ if NATIVE && app.scope == Scope::System => {}
        _ if app.scope == Scope::System => {
            let (firewall, color) = match app.rules {
                Rules::Installed {
                    policy: Policy::Blocked,
                    ..
                } => (t.blocked, colors.warning),
                Rules::Installed { .. } => (t.rules_present, colors.muted),
                Rules::Absent => (t.no_rules, colors.muted),
                Rules::Unavailable => (t.unknown, colors.muted),
            };
            item(Icon::Protected, t.firewall, firewall.into(), color);
        }
        _ => item(Icon::Globe, t.scope, t.apps.into(), colors.muted),
    }
    if let Some((label, value)) = protocol_line(app) {
        rows.push(divider(colors));
        let enabled = can_choose_protocol(app);
        let line = row![
            Icon::Protocol.draw(20, colors.muted),
            text(label).font(MEDIUM).size(14).width(Fill),
            text(value).size(14).font(MEDIUM).color(colors.accent),
            Icon::Arrow.draw(16, colors.accent)
        ]
        .spacing(11)
        .align_y(Center);
        rows.push(
            button(line)
                .padding([6, 0])
                .width(Fill)
                .on_press_maybe(enabled.then_some(Ui::ToggleProtocol))
                .style(move |_, status| colors.flat(status))
                .into(),
        );
    }
    container(Column::from_vec(rows).width(Fill))
        .padding([4, 17])
        .width(Fill)
        .style(move |_| colors.card())
        .into()
}

fn warning(app: &App) -> Option<&'static str> {
    let t = app.language.text();
    if !app.ready {
        return None;
    }
    match app.status(app.scope) {
        Status::Unavailable { cause: Some(_) } => None,
        Status::Unavailable { .. } if NATIVE || app.scope == Scope::System => Some(t.system_error),
        Status::Unavailable { .. } => Some(t.personal_error),
        Status::Connected {
            connection: Connection::Tun {
                lan_dns_only: true, ..
            },
            ..
        } => Some(t.lan_warning),
        Status::Connected {
            connection: Connection::Tun {
                dns_warning: true, ..
            },
            ..
        } => Some(t.dns_warning),
        Status::Disconnected => match app.profile {
            Some(Profile::Unavailable { cause: None }) => Some(t.profile_error),
            Some(Profile::Configured {
                mode: Some(Mode::Socks5),
                ..
            }) => Some(t.tun_required),
            _ if NATIVE && app.scope == Scope::System => Some(t.system_hint),
            _ => None,
        },
        _ => None,
    }
}
