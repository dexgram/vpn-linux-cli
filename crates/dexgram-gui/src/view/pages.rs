use iced::widget::{button, column, row, space, text, text_input};
use iced::{Center, Color, Fill, border};
use zeroize::Zeroizing;

use crate::app::{App, Appearance, Catalog, Page, Pending, Ui};
use crate::directory::Directory;
use crate::model::{NATIVE, Policy, Profile, Protocol, Rules, Scope, Server, Status, Storage};

use super::icons::Icon;
use super::style::{self, BOLD, MEDIUM, Palette};
use super::{Content, card, divider, location, notice, problem};

fn title(name: &'static str) -> Content<'static> {
    text(name).font(BOLD).size(23).into()
}

fn label(name: &'static str) -> Content<'static> {
    text(name).font(MEDIUM).size(15).into()
}

fn action(name: &'static str, message: Option<Ui>) -> Content<'static> {
    button(text(name).font(MEDIUM).size(14).width(Fill).align_x(Center))
        .width(Fill)
        .padding(11)
        .on_press_maybe(message)
        .style(style::primary)
        .into()
}

fn choice(
    name: &'static str,
    selected: bool,
    message: Option<Ui>,
    colors: Palette,
) -> Content<'static> {
    let color = if selected { Color::WHITE } else { colors.muted };
    button(
        text(name)
            .size(14)
            .font(MEDIUM)
            .width(Fill)
            .align_x(Center)
            .color(color),
    )
    .width(Fill)
    .padding([9, 3])
    .on_press_maybe(message.filter(|_| !selected))
    .style(move |_, status| {
        let fill = match status {
            _ if selected => style::BLUE,
            button::Status::Hovered | button::Status::Pressed => colors.line,
            _ => colors.tint,
        };
        button::Style {
            background: Some(fill.into()),
            border: border::rounded(9),
            ..Default::default()
        }
    })
    .into()
}

fn profiles(app: &App, colors: Palette) -> Content<'static> {
    let t = app.language.text();
    let tab = |scope: Scope| {
        choice(
            scope.label(t),
            app.scope == scope,
            (app.pending.is_none()
                && (!NATIVE || matches!(app.status(app.scope), Status::Disconnected)))
            .then_some(Ui::Scope(scope)),
            colors,
        )
    };
    row![tab(Scope::System), tab(Scope::Personal)]
        .spacing(6)
        .into()
}

pub fn servers(app: &App, colors: Palette) -> Content<'_> {
    let t = app.language.text();
    let reload = button(Icon::Refresh.draw(21, colors.accent))
        .padding(6)
        .on_press_maybe((!matches!(app.catalog, Catalog::Loading)).then_some(Ui::Reload))
        .style(move |_, status| colors.flat(status));
    let search = text_input(t.search, &app.search)
        .size(15)
        .padding(12)
        .on_input(Ui::Search)
        .style(move |_, status| colors.field(status));
    let mut summary = row![text(app.scope.label(t)).size(14).color(colors.muted)].align_y(Center);
    if let Catalog::Ready(directory) = &app.catalog {
        let countries = directory.countries.len();
        let servers = directory.servers.len();
        let country_label = if countries == 1 {
            t.country
        } else {
            t.countries
        };
        let server_label = if servers == 1 { t.server } else { t.servers };
        summary = summary.push(space().width(Fill)).push(
            text(format!(
                "{countries} {country_label} · {servers} {server_label}"
            ))
            .size(14)
            .color(colors.accent),
        );
    }
    let mut body = column![
        row![title(t.servers), space().width(Fill), reload].align_y(Center),
        summary,
        search
    ]
    .spacing(10);
    match &app.catalog {
        Catalog::Idle | Catalog::Loading => body = body.push(notice(t.loading, colors.muted)),
        Catalog::Failed(error) => {
            body = body.push(problem(*error, colors, t));
            body = body.push(action(t.view_account, Some(Ui::Open(Page::Account))));
        }
        Catalog::Ready(directory) => {
            if app.can_select() {
                let hint = if app.status(app.scope).active() {
                    t.switch_hint
                } else {
                    t.connect_hint
                };
                body = body.push(notice(hint, colors.muted));
            }
            if !app.status(app.scope).active() && app.selection.is_some() {
                let name = match app.scope.account() {
                    Scope::Personal => t.automatic,
                    Scope::System => t.reset_selection,
                };
                body = body.push(action(name, app.can_select().then_some(Ui::Select(None))));
            }
            body = body.push(results(app, directory, colors));
        }
    }
    body.into()
}

fn results<'a>(app: &App, directory: &'a Directory, colors: Palette) -> Content<'a> {
    let t = app.language.text();
    let mut items = column![].spacing(7);
    let current = app.status(app.scope).location();
    let mut found = false;
    for (index, country) in directory.countries.iter().enumerate() {
        if country.matches.is_empty() {
            continue;
        }
        found = true;
        let active = current.is_some_and(|place| country.code.eq_ignore_ascii_case(&place.country));
        let count = country.count();
        let color = if active
            && matches!(
                app.status(app.scope),
                crate::model::Status::Connected { .. }
            ) {
            colors.positive
        } else {
            colors.accent
        };
        let connect = button(
            row![
                super::flags::flag(&country.code, colors),
                text(country.label()).font(BOLD).width(Fill).size(16),
                text(count.to_string()).size(14).color(color)
            ]
            .align_y(Center)
            .spacing(10),
        )
        .width(Fill)
        .padding(12)
        .on_press_maybe(app.can_select().then_some(Ui::Country(index)))
        .style(move |_, status| colors.tile(status));
        let toggle = button(
            text(if country.expanded { "−" } else { "+" })
                .size(19)
                .align_x(Center)
                .width(24),
        )
        .padding(10)
        .on_press(Ui::Toggle(index))
        .style(move |_, status| colors.tile(status));
        items = items.push(row![connect, toggle].spacing(5).align_y(Center));
        if country.expanded {
            for &id in country.matches.iter().take(country.visible) {
                if let Some(server) = directory.servers.get(id) {
                    items = items.push(server_row(app, id, server, colors));
                }
            }
            if country.visible < country.matches.len() {
                items = items.push(action(t.more, Some(Ui::More(index))));
            }
        }
    }
    if found {
        items.into()
    } else {
        notice(t.empty, colors.muted)
    }
}

fn server_row<'a>(app: &App, index: usize, server: &'a Server, colors: Palette) -> Content<'a> {
    let t = app.language.text();
    let status = app.status(app.scope);
    let selected = status
        .location()
        .is_some_and(|place| place.domain == server.location.domain);
    let mut load = column![
        text(format!("{} %", server.load_rate))
            .size(14)
            .font(MEDIUM)
            .color(colors.muted)
    ];
    if server.premium_only {
        load = load.push(text("Premium").size(12).color(colors.accent));
    }
    let marker = if selected {
        Icon::Check.draw(20, colors.accent)
    } else {
        Icon::Arrow.draw(18, colors.muted)
    };
    button(
        row![
            location(Some(&server.location), t.server, colors, app.language),
            load,
            marker
        ]
        .spacing(8)
        .align_y(Center),
    )
    .width(Fill)
    .padding([11, 12])
    .on_press_maybe((app.can_select() && !selected).then_some(Ui::Select(Some(index))))
    .style(move |_, status| colors.tile(status))
    .into()
}

pub fn account(app: &App, colors: Palette) -> Content<'_> {
    let t = app.language.text();
    let (state, storage) = match &app.profile {
        None => (t.checking, t.reading),
        Some(Profile::Missing { .. }) => (t.no_account, t.add_hint),
        Some(Profile::Unavailable { cause: None }) => (t.profile_unavailable, t.permissions),
        Some(Profile::Unavailable { cause: Some(_) }) => (t.profile_unavailable, t.unknown),
        Some(Profile::Configured { storage, .. }) => (
            t.configured,
            match (app.scope.account(), storage) {
                (Scope::System, _) => t.root_file,
                (Scope::Personal, Storage::Keyring) => t.keyring,
                (Scope::Personal, Storage::File) => t.plain_file,
            },
        ),
    };
    let summary = row![
        Icon::User.draw(24, colors.accent),
        column![label(state), text(storage).size(13).color(colors.muted)].spacing(3)
    ]
    .spacing(12)
    .align_y(Center);
    let mut body = column![title(t.account)].spacing(13);
    if !NATIVE {
        body = body.push(profiles(app, colors));
    }
    body = body.push(card(summary, colors));
    if app.can_edit_login() {
        let prompt = match app.scope.account() {
            Scope::System => t.root_warning,
            Scope::Personal => t.keyring_hint,
        };
        let save = (!app.number.is_empty()).then_some(Ui::Save);
        let input = text_input(t.digits, &app.number)
            .secure(true)
            .size(16)
            .padding(12)
            .on_input(|value| Ui::Number(Zeroizing::new(value)))
            .on_submit_maybe(save.clone())
            .style(move |_, status| colors.field(status));
        let button = if matches!(app.profile, Some(Profile::Configured { .. })) {
            t.replace
        } else {
            t.save
        };
        body = body
            .push(label(t.number))
            .push(input)
            .push(text(prompt).size(13).color(colors.muted))
            .push(action(button, save));
        if app.scope.account() == Scope::Personal
            && matches!(app.profile, Some(Profile::Configured { .. }))
        {
            if app.confirm_forget {
                body = body.push(label(t.forget_prompt)).push(
                    row![
                        action(t.cancel, Some(Ui::ConfirmForget(false))),
                        action(t.forget, Some(Ui::Forget))
                    ]
                    .spacing(8),
                );
            } else {
                body = body.push(button_forget(colors, t));
            }
        }
    } else if matches!(app.pending, Some(Pending::Save | Pending::Forget)) {
        body = body.push(notice(t.updating, colors.muted));
    } else if app.status(app.scope).active() {
        body = body.push(notice(t.disconnect_hint, colors.muted));
    } else if !NATIVE
        && app.scope == Scope::System
        && matches!(app.profile, Some(Profile::Unavailable { cause: None }))
    {
        body = body.push(notice(t.group_hint, colors.warning));
    }
    body.into()
}

fn button_forget(colors: Palette, t: &crate::language::Text) -> Content<'static> {
    button(text(t.forget_personal).size(14).color(colors.warning))
        .on_press(Ui::ConfirmForget(true))
        .style(move |_, status| colors.flat(status))
        .into()
}

pub(super) fn protocols(
    app: &App,
    colors: Palette,
    select: fn(Protocol) -> Ui,
) -> Content<'static> {
    let preference = if app.page == Page::Connection {
        app.current_preference()
    } else {
        app.next_preference()
    };
    let protocol = |value: Protocol| {
        choice(
            value.label(),
            preference == Some(value),
            app.pending.is_none().then_some(select(value)),
            colors,
        )
    };
    row![
        protocol(Protocol::Auto),
        protocol(Protocol::Http2),
        protocol(Protocol::Http3)
    ]
    .spacing(6)
    .into()
}

pub fn settings(app: &App, colors: Palette) -> Content<'static> {
    let t = app.language.text();
    let theme = |name, value| {
        choice(
            name,
            app.preferences.appearance.unwrap_or(Appearance::System) == value,
            Some(Ui::Appearance(value)),
            colors,
        )
    };
    let themes = row![
        theme(t.system, Appearance::System),
        theme(t.light, Appearance::Light),
        theme(t.dark, Appearance::Dark)
    ]
    .spacing(6);
    let hint = match app.scope {
        Scope::System => t.system_hint,
        Scope::Personal => t.personal_hint,
    };
    use crate::language::Language;
    let language = |name, value| {
        choice(
            name,
            app.preferences.language == value,
            Some(Ui::Language(value)),
            colors,
        )
    };
    let options = column![
        label(t.language),
        language(t.system, None),
        row![
            language("English", Some(Language::English)),
            language("Français", Some(Language::French))
        ]
        .spacing(6),
        row![
            language("Español", Some(Language::Spanish)),
            language("Deutsch", Some(Language::German))
        ]
        .spacing(6),
        label(t.profile),
        profiles(app, colors),
        label(t.appearance),
        themes,
        label(t.next_protocol),
        protocols(app, colors, Ui::NextProtocol),
        text(hint).size(13).color(colors.muted)
    ]
    .spacing(8);
    let mut body = column![title(t.settings), card(options, colors)].spacing(11);
    #[cfg(not(target_os = "linux"))]
    {
        let available = app.pending.is_none();
        if matches!(app.status(app.scope), Status::Unavailable { .. }) {
            body = body.push(card(
                column![
                    notice(t.system_error, colors.warning),
                    action(t.recover, available.then_some(Ui::Recover))
                ]
                .spacing(8),
                colors,
            ));
        }
        let remove = if app.confirm_removal {
            column![
                notice(t.removal_warning, colors.warning),
                row![
                    action(t.cancel, Some(Ui::ConfirmRemoval(false))),
                    action(t.uninstall, available.then_some(Ui::Uninstall))
                ]
                .spacing(6)
            ]
            .spacing(8)
        } else {
            column![action(
                t.uninstall,
                available.then_some(Ui::ConfirmRemoval(true))
            )]
        };
        body = body.push(card(remove, colors));
    }
    if !NATIVE {
        body = body.push(protection(app, colors));
    }
    body.into()
}

fn protection(app: &App, colors: Palette) -> Content<'static> {
    let t = app.language.text();
    let firewall = match app.rules {
        Rules::Absent => t.no_rules,
        Rules::Unavailable => t.unknown,
        Rules::Installed { policy, .. } => match policy {
            Policy::Blocked => t.blocked,
            Policy::Bootstrap => t.bootstrap,
            Policy::Api => t.api,
            Policy::Connecting => t.connection,
            Policy::Connected => t.tunnel_rules,
        },
    };
    let lockdown = match &app.lockdown {
        Err(_) => t.unknown,
        Ok(mode) if mode.enabled => t.enabled,
        Ok(_) => t.disabled,
    };
    let item = |name, value| {
        row![
            label(name),
            space().width(Fill),
            text(value).size(14).color(colors.muted)
        ]
        .align_y(Center)
    };
    let mut fields = column![
        item(t.system_firewall, firewall),
        divider(colors),
        item(t.lockdown, lockdown)
    ]
    .spacing(9);
    if let Rules::Installed { exclusions, .. } = app.rules {
        fields = fields.push(divider(colors)).push(item(
            t.exclusions,
            if exclusions { t.active } else { t.none },
        ));
    }
    card(fields, colors)
}
