use iced::widget::{button, column, row, space, text, text_input};
use iced::{Center, Color, Fill, border};
use zeroize::Zeroizing;

use crate::app::{App, Appearance, Catalog, Page, Pending, Ui};
use crate::model::{Policy, Profile, Protocol, Rules, Scope, Server, Storage};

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
    let tab = |scope: Scope| {
        choice(
            scope.label(),
            app.scope == scope,
            app.pending.is_none().then_some(Ui::Scope(scope)),
            colors,
        )
    };
    row![tab(Scope::System), tab(Scope::Personal)]
        .spacing(6)
        .into()
}

pub fn servers(app: &App, colors: Palette) -> Content<'_> {
    let reload = button(Icon::Refresh.draw(21, colors.accent))
        .padding(6)
        .on_press_maybe((!matches!(app.catalog, Catalog::Loading)).then_some(Ui::Reload))
        .style(move |_, status| colors.flat(status));
    let search = text_input("Ville, code pays ou serveur", &app.search)
        .size(15)
        .padding(12)
        .on_input(Ui::Search)
        .style(move |_, status| colors.field(status));
    let mut body = column![
        row![title("Serveurs"), space().width(Fill), reload].align_y(Center),
        text(app.scope.label()).size(14).color(colors.muted),
        search
    ]
    .spacing(10);
    match &app.catalog {
        Catalog::Idle | Catalog::Loading => {
            body = body.push(notice("Chargement des serveurs…", colors.muted))
        }
        Catalog::Failed(error) => {
            body = body.push(problem(*error, colors));
            body = body.push(action("Voir le compte", Some(Ui::Open(Page::Account))));
        }
        Catalog::Ready(servers) => {
            if app.status(app.scope).active() {
                body = body.push(notice(
                    "Choisir un serveur relance la connexion.",
                    colors.muted,
                ));
            } else if app.selection.is_some() {
                let name = match app.scope {
                    Scope::Personal => "Sélection automatique",
                    Scope::System => "Revenir au choix du profil système",
                };
                body = body.push(action(name, app.can_select().then_some(Ui::Select(None))));
            }
            body = body.push(results(app, servers, colors));
        }
    }
    body.into()
}

fn results<'a>(app: &App, servers: &'a [Server], colors: Palette) -> Content<'a> {
    // Bound widget creation even when the CLI returns a very large catalog.
    const PAGE_SIZE: usize = 24;
    let search = app.search.trim().to_lowercase();
    let mut matching = servers
        .iter()
        .enumerate()
        .filter(|(_, server)| server.location.matches(&search))
        .skip(app.results_offset)
        .peekable();
    if matching.peek().is_none() {
        return notice("Aucun serveur trouvé.", colors.muted);
    }
    let mut items = column![].spacing(10);
    for (index, server) in matching.by_ref().take(PAGE_SIZE) {
        items = items.push(server_row(app, index, server, colors));
    }
    let previous = app.results_offset.checked_sub(PAGE_SIZE).map(Ui::Results);
    let next = matching
        .next()
        .map(|_| Ui::Results(app.results_offset + PAGE_SIZE));
    if previous.is_some() || next.is_some() {
        items =
            items.push(row![action("Précédents", previous), action("Suivants", next)].spacing(8));
    }
    items.into()
}

fn server_row<'a>(app: &App, index: usize, server: &'a Server, colors: Palette) -> Content<'a> {
    let status = app.status(app.scope);
    let current = if status.active() {
        status.location()
    } else {
        app.selection.as_ref()
    };
    let selected = current.is_some_and(|place| place.domain == server.location.domain);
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
            location(Some(&server.location), "Serveur", colors),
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
    let (state, storage) = match &app.profile {
        None => ("Vérification…", "Lecture des paramètres locaux."),
        Some(Profile::Missing { .. }) => (
            "Aucun compte",
            "Ajoutez un compte pour accéder aux serveurs.",
        ),
        Some(Profile::Unavailable) => (
            "Profil indisponible",
            "Vérifiez les droits d’accès au profil.",
        ),
        Some(Profile::Configured { storage, .. }) => (
            "Compte configuré",
            match (app.scope, storage) {
                (Scope::System, _) => "Fichier système réservé à root",
                (Scope::Personal, Storage::Keyring) => "Trousseau de la session Linux",
                (Scope::Personal, Storage::File) => "Fichier personnel en clair",
            },
        ),
    };
    let summary = row![
        Icon::User.draw(24, colors.accent),
        column![label(state), text(storage).size(13).color(colors.muted)].spacing(3)
    ]
    .spacing(12)
    .align_y(Center);
    let mut body = column![
        title("Compte"),
        profiles(app, colors),
        card(summary, colors)
    ]
    .spacing(13);
    if app.can_edit_login() {
        let prompt = match app.scope {
            Scope::System => {
                "L’administrateur doit autoriser l’enregistrement en clair dans le fichier réservé à root. Ce compte est partagé par le service."
            }
            Scope::Personal => {
                "Le numéro sera enregistré dans le trousseau Linux de votre session."
            }
        };
        let save = (!app.number.is_empty()).then_some(Ui::Save);
        let input = text_input("16 chiffres", &app.number)
            .secure(true)
            .size(16)
            .padding(12)
            .on_input(|value| Ui::Number(Zeroizing::new(value)))
            .on_submit_maybe(save.clone())
            .style(move |_, status| colors.field(status));
        let button = if matches!(app.profile, Some(Profile::Configured { .. })) {
            "Remplacer le compte"
        } else {
            "Enregistrer"
        };
        body = body
            .push(label("Numéro de compte"))
            .push(input)
            .push(text(prompt).size(13).color(colors.muted))
            .push(action(button, save));
        if app.scope == Scope::Personal && matches!(app.profile, Some(Profile::Configured { .. })) {
            if app.confirm_forget {
                body = body.push(label("Oublier ce compte personnel ?")).push(
                    row![
                        action("Annuler", Some(Ui::ConfirmForget(false))),
                        action("Oublier", Some(Ui::Forget))
                    ]
                    .spacing(8),
                );
            } else {
                body = body.push(button_forget(colors));
            }
        }
    } else if matches!(app.pending, Some(Pending::Save | Pending::Forget)) {
        body = body.push(notice("Mise à jour du profil…", colors.muted));
    } else if app.status(app.scope).active() {
        body = body.push(notice(
            "Déconnectez cette session pour modifier le compte.",
            colors.muted,
        ));
    } else if app.scope == Scope::System && matches!(app.profile, Some(Profile::Unavailable)) {
        body = body.push(notice(
            "Vérifiez le groupe dexgram-vpn et dexgram-vpn-desktop.socket.",
            colors.warning,
        ));
    }
    body.into()
}

fn button_forget(colors: Palette) -> Content<'static> {
    button(
        text("Oublier le compte personnel")
            .size(14)
            .color(colors.warning),
    )
    .on_press(Ui::ConfirmForget(true))
    .style(move |_, status| colors.flat(status))
    .into()
}

pub fn settings(app: &App, colors: Palette) -> Content<'static> {
    let theme = |name, value| {
        choice(
            name,
            app.appearance == value,
            Some(Ui::Appearance(value)),
            colors,
        )
    };
    let themes = row![
        theme("Système", Appearance::System),
        theme("Clair", Appearance::Light),
        theme("Sombre", Appearance::Dark)
    ]
    .spacing(6);
    let preference = app.protocol.or_else(|| app.profile.as_ref()?.protocol());
    let protocol = |value: Protocol| {
        choice(
            value.label(),
            preference == Some(value),
            app.pending.is_none().then_some(Ui::Protocol(value)),
            colors,
        )
    };
    let protocols = row![
        protocol(Protocol::Auto),
        protocol(Protocol::Http2),
        protocol(Protocol::Http3)
    ]
    .spacing(6);
    let hint = match app.scope {
        Scope::System => {
            "Le service enregistre le choix à la prochaine connexion. Accès via le groupe dexgram-vpn et dexgram-vpn-desktop.socket."
        }
        Scope::Personal => {
            "SOCKS5 protège uniquement les applications configurées. Le choix du protocole vaut pour cette fenêtre."
        }
    };
    let options = column![
        label("Profil"),
        profiles(app, colors),
        label("Apparence"),
        themes,
        label("Protocole à la prochaine connexion"),
        protocols,
        text(hint).size(13).color(colors.muted)
    ]
    .spacing(8);
    column![
        title("Réglages"),
        card(options, colors),
        protection(app, colors)
    ]
    .spacing(11)
    .into()
}

fn protection(app: &App, colors: Palette) -> Content<'static> {
    let firewall = match app.rules {
        Rules::Absent => "Aucune règle",
        Rules::Unavailable => "Inconnu",
        Rules::Installed { policy, .. } => match policy {
            Policy::Blocked => "Trafic bloqué",
            Policy::Bootstrap => "Démarrage",
            Policy::Api => "Accès API",
            Policy::Connecting => "Connexion",
            Policy::Connected => "Règles du tunnel",
        },
    };
    let lockdown = match &app.lockdown {
        Err(_) => "Inconnu",
        Ok(mode) if mode.enabled => "Activé",
        Ok(_) => "Désactivé",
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
        item("Pare-feu système", firewall),
        divider(colors),
        item("Verrouillage", lockdown)
    ]
    .spacing(9);
    if let Rules::Installed { exclusions, .. } = app.rules {
        fields = fields.push(divider(colors)).push(item(
            "Exclusions",
            if exclusions { "Actives" } else { "Aucune" },
        ));
    }
    card(fields, colors)
}
