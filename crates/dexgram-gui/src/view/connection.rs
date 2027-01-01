use iced::widget::{Column, button, column, container, row, space, stack, text};
use iced::{Center, Color, Fill, border, color};

use super::icons::{self, Icon};
use super::style::{BLUE, BOLD, DEEP_BLUE, MEDIUM, Palette, gradient};
use super::{Content, divider, location, notice};
use crate::app::{App, Control, Page, Pending, Ui};
use crate::model::{Connection, Dns, Mode, Policy, Profile, Rules, Scope, Status};

pub fn page(app: &App, colors: Palette) -> Content<'_> {
    let status = app.status(app.scope);
    let (label, icon, color) = heading(app, colors);
    let title = row![icon.draw(27, color), text(label).font(BOLD).size(22)]
        .spacing(9)
        .align_y(Center);
    let destination = if status.active() {
        status.location()
    } else {
        app.selection.as_ref()
    };
    let fallback = if status.active() {
        "Recherche du serveur…"
    } else if app.scope == Scope::System {
        "Sélection du profil système"
    } else {
        "Sélection automatique"
    };
    let selector = button(
        row![
            location(destination, fallback, colors),
            Icon::Arrow.draw(20, colors.muted)
        ]
        .spacing(8)
        .align_y(Center),
    )
    .width(Fill)
    .padding([12, 16])
    .on_press_maybe(app.ready.then_some(Ui::Open(Page::Servers)))
    .style(move |_, status| colors.tile(status));
    let mut body = column![
        title,
        space().height(9),
        power(app, colors),
        space().height(15),
        selector,
        space().height(13),
        details(app, colors),
    ]
    .align_x(Center);
    if let Some(message) = warning(app) {
        body = body
            .push(space().height(10))
            .push(notice(message, colors.warning));
    }
    let other = match app.scope {
        Scope::System => Scope::Personal,
        Scope::Personal => Scope::System,
    };
    let prompt = if app.status(other).active() {
        Some(format!("Autre session en cours · {}", other.label()))
    } else if app.ready && matches!(status, Status::Unavailable) {
        Some(format!("Voir le profil · {}", other.label()))
    } else if other == Scope::System && matches!(app.status(other), Status::Unavailable) {
        Some("Accès au VPN système".into())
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

fn heading(app: &App, colors: Palette) -> (&'static str, Icon, Color) {
    if !app.ready {
        return ("Vérification…", Icon::Pending, colors.accent);
    }
    let status = app.status(app.scope);
    let (icon, color) = match status {
        Status::Connected { .. } => (Icon::Check, colors.positive),
        Status::Disconnected
            if matches!(app.pending, Some(Pending::StartProxy | Pending::Connect)) =>
        {
            return ("Connexion…", Icon::Pending, colors.accent);
        }
        Status::Disconnected => (Icon::Offline, colors.muted),
        Status::Connecting { .. } | Status::Verifying { .. } => (Icon::Pending, colors.accent),
        Status::Recovering { .. } => (Icon::Pending, colors.warning),
        Status::Stopping => (Icon::Pending, colors.muted),
        Status::Unavailable => (Icon::Question, colors.warning),
    };
    (status.label(), icon, color)
}

fn power(app: &App, colors: Palette) -> Content<'static> {
    let control = app.control();
    let glyph = match control {
        Control::Connect | Control::Disconnect => Icon::Start,
        Control::AddAccount => Icon::User,
        Control::Refresh => Icon::Refresh,
        Control::Wait => Icon::Pending,
    };
    let label = match app.pending {
        Some(Pending::Disconnect) => "Arrêt en cours…",
        Some(Pending::Connect | Pending::StartProxy) => "Connexion en cours…",
        _ => control.label(),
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
        _ => match app.profile {
            Some(Profile::Configured {
                mode: Some(Mode::Socks5),
                ..
            }) => "SOCKS5".into(),
            Some(Profile::Configured {
                mode: Some(Mode::Tun),
                ..
            }) => "TUN".into(),
            Some(Profile::Missing { .. }) => "Non configuré".into(),
            _ => "Inconnu".into(),
        },
    }
}

fn details(app: &App, colors: Palette) -> Content<'static> {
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
        rows.push(container(content).center_y(35).into());
    };
    let status = app.status(app.scope);
    item(Icon::Monitor, app.scope.label(), mode(app), colors.muted);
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
                ("Activé", colors.positive)
            } else {
                ("Désactivé", colors.warning)
            };
            item(Icon::Protected, "Kill switch", switch.into(), color);
            let (resolver, color) = match dns {
                _ if *dns_warning || *lan_dns_only => ("À vérifier", colors.warning),
                Dns::Default => ("Par défaut", colors.muted),
                Dns::Custom => ("Personnalisé", colors.muted),
            };
            item(Icon::Globe, "DNS", resolver.into(), color);
        }
        _ if app.scope == Scope::System => {
            let (firewall, color) = match app.rules {
                Rules::Installed {
                    policy: Policy::Blocked,
                    ..
                } => ("Trafic bloqué", colors.warning),
                Rules::Installed { .. } => ("Règles présentes", colors.muted),
                Rules::Absent => ("Aucune règle", colors.muted),
                Rules::Unavailable => ("Inconnu", colors.muted),
            };
            item(Icon::Protected, "Pare-feu", firewall.into(), color);
        }
        _ => item(
            Icon::Globe,
            "Portée",
            "Applis configurées".into(),
            colors.muted,
        ),
    }
    if let Status::Connected {
        protocol: Some(protocol),
        ..
    } = status
    {
        item(
            Icon::Protocol,
            "Protocole",
            protocol.label().into(),
            colors.muted,
        );
    } else if matches!(status, Status::Disconnected) {
        let preference = app.protocol.or_else(|| app.profile.as_ref()?.protocol());
        if let Some(protocol) = preference {
            item(
                Icon::Protocol,
                "Préférence",
                protocol.label().into(),
                colors.muted,
            );
        }
    }
    container(Column::from_vec(rows).width(Fill))
        .padding([4, 17])
        .width(Fill)
        .style(move |_| colors.card())
        .into()
}

fn warning(app: &App) -> Option<&'static str> {
    if !app.ready {
        return None;
    }
    match app.status(app.scope) {
        Status::Unavailable if app.scope == Scope::System => Some(
            "Accès système indisponible. Vérifiez le groupe dexgram-vpn et le socket dans les réglages.",
        ),
        Status::Unavailable => Some("Impossible de lire la session personnelle."),
        Status::Connected {
            connection: Connection::Tun {
                lan_dns_only: true, ..
            },
            ..
        } => Some("Le kill switch bloque les DNS du réseau local. Vérifiez systemd-resolved."),
        Status::Connected {
            connection: Connection::Tun {
                dns_warning: true, ..
            },
            ..
        } => Some("La configuration DNS du système n’a pas été confirmée."),
        Status::Disconnected => match app.profile {
            Some(Profile::Unavailable) => {
                Some("Profil illisible. Vérifiez les permissions et la configuration.")
            }
            Some(Profile::Configured {
                mode: Some(Mode::Socks5),
                ..
            }) => Some(
                "Le service utilise SOCKS5. Le profil système doit être configuré en mode TUN pour démarrer ici.",
            ),
            _ => None,
        },
        _ => None,
    }
}
