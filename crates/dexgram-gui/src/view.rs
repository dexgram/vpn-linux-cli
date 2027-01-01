mod connection;
mod icons;
mod pages;
mod style;

use iced::widget::{button, column, container, row, rule, scrollable, space, text, tooltip};
use iced::{Center, Color, Element, Fill, border};

use crate::app::{App, Message, Page, Ui};
use crate::model::{Failure, Location};
use icons::Icon;
use style::{BOLD, MEDIUM, Palette};

type Content<'a> = Element<'a, Ui>;

pub fn window(app: &App, _: iced::window::Id) -> Element<'_, Message> {
    let colors = Palette::new(&app.theme());
    let body = match app.page {
        Page::Connection => connection::page(app, colors),
        Page::Servers => pages::servers(app, colors),
        Page::Account => pages::account(app, colors),
        Page::Settings => pages::settings(app, colors),
    };
    let mut content = column![]
        .spacing(12)
        .width(Fill)
        .max_width(500)
        .padding([11, 17]);
    if let Some(error) = app.failure {
        content = content.push(problem(error, colors));
    }
    let rail = scrollable::Scrollbar::new()
        .width(5)
        .margin(2)
        .scroller_width(5);
    let scroll = scrollable(container(content.push(body)).center_x(Fill))
        .direction(scrollable::Direction::Vertical(rail))
        .style(move |theme, status| {
            let mut style = scrollable::default(theme, status);
            style.vertical_rail.background = None;
            style.vertical_rail.scroller.background = colors.muted.scale_alpha(0.4).into();
            style
        })
        .height(Fill);
    // Drop the previous page's scroll position and text-input state.
    let page =
        iced::widget::keyed_column([((app.page, app.results_offset), scroll.into())]).height(Fill);
    let frame: Content<'_> = container(column![
        header(app, colors),
        divider(colors),
        page,
        divider(colors),
        tabs(app, colors)
    ])
    .style(move |_| container::Style {
        background: Some(colors.background()),
        text_color: Some(colors.ink),
        ..Default::default()
    })
    .into();
    frame.map(Message::Ui)
}

fn header(app: &App, colors: Palette) -> Content<'static> {
    let (page, color) = if app.page == Page::Settings {
        (Page::Connection, colors.accent)
    } else {
        (Page::Settings, colors.muted)
    };
    let settings = button(Icon::Settings.draw(22, color))
        .padding(7)
        .on_press_maybe(app.ready.then_some(Ui::Open(page)))
        .style(move |_, status| colors.flat(status));
    let minimize = button(Icon::Hide.draw(21, colors.muted))
        .padding(7)
        .on_press(Ui::Minimize)
        .style(move |_, status| colors.flat(status));
    let hint = if app.panel.available() {
        "Réduire dans le panneau"
    } else {
        "Réduire la fenêtre"
    };
    let brand = row![
        icons::logo(),
        space().width(8),
        text("DEXGRAM ").size(20).font(BOLD),
        text("VPN").size(20).font(BOLD).color(colors.accent),
        space().width(Fill),
        tooltip(minimize, text(hint).size(13), tooltip::Position::Bottom)
            .style(move |_| colors.card()),
        settings
    ]
    .align_y(Center);
    container(brand)
        .padding([8, 16])
        .style(move |_| container::background(colors.bar))
        .into()
}

fn tabs(app: &App, colors: Palette) -> Content<'static> {
    let tab = |page, name: &'static str, icon: Icon| {
        let color = if app.page == page {
            colors.accent
        } else {
            colors.muted
        };
        let label = column![
            icon.draw(23, color),
            text(name).font(MEDIUM).size(14).color(color)
        ]
        .align_x(Center)
        .spacing(3);
        button(container(label).center_x(Fill))
            .padding([6, 0])
            .on_press_maybe(app.ready.then_some(Ui::Open(page)))
            .style(move |_, status| colors.flat(status))
    };
    container(row![
        tab(Page::Connection, "Connexion", Icon::Shield),
        tab(Page::Servers, "Serveurs", Icon::Servers),
        tab(Page::Account, "Compte", Icon::User)
    ])
    .padding([4, 8])
    .style(move |_| container::background(colors.bar))
    .into()
}

fn divider(colors: Palette) -> Content<'static> {
    rule::horizontal(1)
        .style(move |_| rule::Style {
            color: colors.line,
            radius: 0.into(),
            fill_mode: rule::FillMode::Full,
            snap: true,
        })
        .into()
}

fn card<'a>(content: impl Into<Content<'a>>, colors: Palette) -> Content<'a> {
    container(content)
        .width(Fill)
        .padding(15)
        .style(move |_| colors.card())
        .into()
}

fn notice<'a>(label: &'a str, color: Color) -> Content<'a> {
    container(text(label).size(14).color(color))
        .width(Fill)
        .padding([9, 12])
        .style(move |_| container::background(color.scale_alpha(0.09)).border(border::rounded(10)))
        .into()
}

fn problem(error: Failure, colors: Palette) -> Content<'static> {
    let label = match error {
        Failure::InvalidNumber => "Le numéro de compte doit contenir 16 chiffres.",
        Failure::NotInstalled => "Installez dexgram-vpn et vérifiez la disponibilité de systemd.",
        Failure::AccountMissing => "Ajoutez un compte dans l’onglet Compte.",
        Failure::AccountRejected => "Compte refusé. Vérifiez le numéro et l’abonnement.",
        Failure::NoMatchingServers => "Aucun serveur ne correspond à la sélection.",
        Failure::Unavailable => {
            "Opération impossible. Vérifiez la session locale, le service, le compte et le réseau."
        }
        Failure::InvalidResponse => "Réponse incompatible. Vérifiez la version de dexgram-vpn.",
        Failure::Authorization => "Autorisation refusée ou indisponible. Vérifiez l’agent Polkit.",
        Failure::Timeout => "Délai dépassé. Vérifiez l’état avant de réessayer.",
    };
    notice(label, colors.warning)
}

fn location<'a>(
    place: Option<&'a Location>,
    fallback: &'static str,
    colors: Palette,
) -> Content<'a> {
    let Some(place) = place else {
        return row![
            container(Icon::Auto.draw(26, colors.accent)).center_x(42),
            text(fallback).size(16).font(MEDIUM).color(colors.ink)
        ]
        .spacing(13)
        .align_y(Center)
        .width(Fill)
        .into();
    };
    let country = container(
        text(&place.country)
            .font(BOLD)
            .size(16)
            .color(colors.accent),
    )
    .center_x(42)
    .center_y(32)
    .style(move |_| container::background(colors.tint).border(border::rounded(8)));
    let labels = column![
        text(place.name())
            .font(BOLD)
            .size(17)
            .color(colors.ink)
            .wrapping(text::Wrapping::WordOrGlyph),
        text(&place.domain)
            .size(13)
            .color(colors.muted)
            .wrapping(text::Wrapping::WordOrGlyph)
    ]
    .spacing(2)
    .width(Fill);
    row![country, labels]
        .spacing(13)
        .align_y(Center)
        .width(Fill)
        .into()
}
