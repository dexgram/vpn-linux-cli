//! Iced owns the presentation state. A command completion only schedules a
//! refresh. It cannot turn a connection green or clear a firewall warning.
use std::num::NonZeroU16;
use std::time::Duration;

use dexgram_core::Account;
use iced::{Subscription, Task, Theme, futures::future::join, system, theme, time, window};
use zeroize::Zeroizing;

use crate::cli::{self, Action, Target};
use crate::directory::Directory;
use crate::language::Language;
use crate::model::{
    Failure, Location, Lockdown, Mode, Profile, Protocol, Rules, Scope, Server, Status,
};
use crate::tray::{self, Event, Panel};

const POLL_INTERVAL: Duration = Duration::from_secs(2);
const BACKGROUND_INTERVAL: Duration = Duration::from_secs(10);
const SETTINGS_INTERVAL: Duration = Duration::from_secs(30);
// Same upper bound as the CLI's account input. Never submit a truncated value.
const MAX_ACCOUNT_BYTES: usize = 128;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Connection,
    Servers,
    Account,
    Settings,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Appearance {
    System,
    Light,
    Dark,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Control {
    Connect,
    Disconnect,
    AddAccount,
    Refresh,
    Wait,
}

impl Control {
    pub fn label(self, t: &crate::language::Text) -> &'static str {
        match self {
            Self::Connect => t.connect,
            Self::Disconnect => t.disconnect,
            Self::AddAccount => t.add,
            Self::Refresh => t.retry,
            Self::Wait => t.wait,
        }
    }
}

#[derive(Clone)]
pub enum Ui {
    Minimize,
    Open(Page),
    Scope(Scope),
    Appearance(Appearance),
    Language(Language),
    NextProtocol(Protocol),
    ToggleProtocol,
    ApplyProtocol(Protocol),
    Control(Control),
    Search(String),
    Toggle(usize),
    Country(usize),
    More(usize),
    Reload,
    CheckIp,
    Select(Option<usize>),
    Number(Zeroizing<String>),
    Save,
    ConfirmForget(bool),
    Forget,
}

pub enum Message {
    Ui(Ui),
    Tray(Event),
    Theme(theme::Mode),
    Tick,
    ExitIp(u64, Result<std::net::IpAddr, Failure>),
    SettingsTick,
    Snapshot {
        revision: u64,
        scope: Scope,
        status: Status,
    },
    Profile(u64, Result<Profile, Failure>),
    Servers(u64, Result<Vec<Server>, Failure>),
    Protection(Result<Rules, Failure>, Result<Lockdown, Failure>),
    Finished(u64, Result<(), Failure>),
}

pub enum Catalog {
    Idle,
    Loading,
    Ready(Directory),
    Failed(Failure),
}

#[derive(PartialEq, Eq)]
pub struct ProxyRestart {
    domain: String,
    port: NonZeroU16,
    protocol: Protocol,
}

#[derive(PartialEq, Eq)]
pub enum Pending {
    StopForProtocol(ProxyRestart),
    AwaitStop(ProxyRestart),
    StartProxy,
    Connect,
    Disconnect,
    Save,
    Forget,
    ConfirmStatus,
}

// Coalesce repeated requests while keeping a refresh requested during a
// state transition. A delayed pre-disconnect probe must not overwrite it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Probe {
    Idle,
    Running,
    Repeat,
}

impl Probe {
    fn start(&mut self) -> bool {
        let start = *self == Self::Idle;
        *self = if start { Self::Running } else { Self::Repeat };
        start
    }

    fn needs_refresh(&mut self) -> bool {
        std::mem::replace(self, Self::Idle) == Self::Repeat
    }
}

#[derive(PartialEq, Eq)]
enum Poll {
    Initial,
    Running,
    Idle,
}

pub enum ExitIp {
    Idle,
    Checking,
    Known(std::net::IpAddr),
    Unavailable,
}

fn confirmed_tun(status: &Status) -> Option<(&str, Option<Protocol>)> {
    match status {
        Status::Connected {
            server,
            connection: crate::model::Connection::Tun { .. },
            protocol,
        } => Some((&server.domain, *protocol)),
        _ => None,
    }
}

pub struct App {
    pub exit_ip: ExitIp,
    ip_revision: u64,
    pub panel: Panel,
    pub page: Page,
    pub scope: Scope,
    pub language: Language,
    pub appearance: Appearance,
    system_theme: theme::Mode,
    system: Status,
    personal: Status,
    pub ready: bool,
    system_poll: Poll,
    personal_poll: Poll,
    protection_probe: Probe,
    profile_probe: Probe,
    pub rules: Rules,
    pub lockdown: Result<Lockdown, Failure>,
    pub profile: Option<Profile>,
    pub catalog: Catalog,
    pub search: String,
    pub selection: Option<Location>,
    next_protocol: Option<Protocol>,
    pub protocol_open: bool,
    pub number: Zeroizing<String>,
    pub confirm_forget: bool,
    pub pending: Option<Pending>,
    failure: Option<Failure>,
    // Profile and catalog replies must belong to this login. A status taken
    // before an action completed cannot supersede the subsequent refresh.
    login_revision: u64,
    action_revision: u64,
}

impl App {
    pub fn new(icons: tray::Icons) -> (Self, Task<Message>) {
        let (panel, task) = Panel::new(icons);
        let mut app = Self {
            exit_ip: ExitIp::Idle,
            ip_revision: 0,
            panel,
            page: Page::Connection,
            scope: Scope::System,
            language: Language::English,
            appearance: Appearance::System,
            system_theme: theme::Mode::None,
            system: Status::UNKNOWN,
            personal: Status::UNKNOWN,
            ready: false,
            system_poll: Poll::Initial,
            personal_poll: Poll::Initial,
            protection_probe: Probe::Idle,
            profile_probe: Probe::Idle,
            rules: Rules::Unavailable,
            lockdown: Err(Failure::Unavailable),
            profile: None,
            catalog: Catalog::Idle,
            search: String::new(),
            selection: None,
            next_protocol: None,
            protocol_open: false,
            number: Zeroizing::default(),
            confirm_forget: false,
            pending: None,
            failure: None,
            login_revision: 0,
            action_revision: 0,
        };
        let tasks = Task::batch([
            task.map(Message::Tray),
            app.poll(),
            system::theme().map(Message::Theme),
        ]);
        (app, tasks)
    }

    pub fn subscription(&self) -> Subscription<Message> {
        let period = if self.panel.hidden() && self.pending.is_none() {
            BACKGROUND_INTERVAL
        } else {
            POLL_INTERVAL
        };
        Subscription::batch([
            time::every(period).map(|_| Message::Tick),
            time::every(SETTINGS_INTERVAL).map(|_| Message::SettingsTick),
            system::theme_changes().map(Message::Theme),
            window::close_requests().map(|id| Message::Tray(Event::Close(id))),
        ])
    }

    pub fn theme(&self) -> Theme {
        match self.appearance {
            Appearance::Dark => Theme::Dark,
            Appearance::System if self.system_theme == theme::Mode::Dark => Theme::Dark,
            _ => Theme::Light,
        }
    }

    pub fn status(&self, scope: Scope) -> &Status {
        match scope {
            Scope::System => &self.system,
            Scope::Personal => &self.personal,
        }
    }

    pub fn problem(&self) -> Option<Failure> {
        // Poll failures belong to their snapshot. A successful refresh
        // clears them without erasing the result of a user action.
        let profile_error = match self.profile {
            Some(Profile::Unavailable { cause }) => cause,
            _ => None,
        };
        self.status(self.scope)
            .failure()
            .or(self.failure)
            .or(profile_error)
    }

    pub fn control(&self) -> Control {
        if !self.ready || self.pending.is_some() {
            return Control::Wait;
        }
        match self.status(self.scope) {
            Status::Stopping => Control::Wait,
            Status::Unavailable { .. } => Control::Refresh,
            Status::Disconnected => match self.profile {
                None => Control::Wait,
                Some(Profile::Missing { .. }) => Control::AddAccount,
                Some(
                    Profile::Configured {
                        mode: Some(Mode::Socks5),
                        ..
                    }
                    | Profile::Unavailable { .. },
                ) => Control::Refresh,
                Some(Profile::Configured { .. }) => Control::Connect,
            },
            _ => Control::Disconnect,
        }
    }

    pub fn can_edit_login(&self) -> bool {
        self.ready
            && self.pending.is_none()
            && matches!(self.status(self.scope), Status::Disconnected)
            && matches!(
                self.profile,
                Some(Profile::Configured { .. } | Profile::Missing { .. })
            )
    }

    pub fn can_select(&self) -> bool {
        matches!(self.control(), Control::Connect)
            || (self.pending.is_none()
                && matches!(self.status(self.scope), Status::Connected { .. })
                && matches!(
                    self.profile,
                    Some(Profile::Configured {
                        mode: None | Some(Mode::Tun),
                        ..
                    })
                ))
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        let task = self.handle(message);
        self.panel.refresh(
            self.language,
            self.scope,
            self.control(),
            self.status(self.scope),
        );
        task
    }

    fn handle(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Tray(event) => return self.tray(event),
            Message::ExitIp(id, result) => {
                if id == self.ip_revision {
                    self.exit_ip = match result {
                        Ok(ip) => ExitIp::Known(ip),
                        Err(_) => ExitIp::Unavailable,
                    };
                }
            }
            Message::Tick => return self.poll(),
            Message::SettingsTick => {
                if self.ready && self.pending.is_none() && !self.panel.hidden() {
                    return self.refresh();
                }
            }
            Message::Theme(mode) => self.system_theme = mode,
            Message::Ui(ui) => return self.interact(ui),
            Message::Snapshot {
                revision,
                scope,
                status,
            } => {
                *self.poll_state(scope) = Poll::Idle;
                if revision != self.action_revision {
                    return self.poll_scope(scope);
                }
                return self.snapshot(scope, status);
            }
            Message::Profile(id, result) if id == self.login_revision => {
                if self.profile_probe.needs_refresh() {
                    return self.inspect_profile();
                }
                self.profile = Some(result.unwrap_or_else(|error| Profile::Unavailable {
                    cause: (error != Failure::Unavailable).then_some(error),
                }));
            }
            Message::Servers(id, result) if id == self.login_revision => {
                self.catalog = match result {
                    Ok(servers) => {
                        Catalog::Ready(Directory::new(servers, &self.search, self.language))
                    }
                    Err(error) => Catalog::Failed(error),
                };
            }
            Message::Protection(rules, lockdown) => {
                if self.protection_probe.needs_refresh() {
                    return self.protection();
                }
                self.rules = rules.unwrap_or(Rules::Unavailable);
                self.lockdown = lockdown;
            }
            Message::Finished(id, result) if id == self.action_revision => {
                return self.finish(result);
            }
            // Late completion from a previous login, proxy or scope.
            Message::Profile(..) | Message::Servers(..) | Message::Finished(..) => {}
        }
        Task::none()
    }

    fn tray(&mut self, event: Event) -> Task<Message> {
        match event {
            Event::Control(scope, control) => {
                if scope != self.scope || control != self.control() {
                    return self.panel.show().map(Message::Tray);
                }
                let action = self.activate(control);
                match control {
                    Control::AddAccount | Control::Refresh => {
                        Task::batch([self.panel.show().map(Message::Tray), action])
                    }
                    _ => action,
                }
            }
            Event::Show => Task::batch([
                self.panel.show().map(Message::Tray),
                self.poll(),
                self.refresh(),
            ]),
            _ => {
                if matches!(event, Event::Close(_)) {
                    self.number = Zeroizing::default();
                }
                self.panel.handle(event).map(Message::Tray)
            }
        }
    }

    fn clear_ip(&mut self) {
        self.ip_revision += 1;
        self.exit_ip = ExitIp::Idle;
    }

    fn check_ip(&mut self) -> Task<Message> {
        if self.scope != Scope::System
            || self.pending.is_some()
            || self.panel.hidden()
            || self.page != Page::Connection
            || !matches!(self.exit_ip, ExitIp::Idle)
        {
            return Task::none();
        }
        let Some((domain, _)) = confirmed_tun(&self.system) else {
            return Task::none();
        };
        self.exit_ip = ExitIp::Checking;
        let revision = self.ip_revision;
        Task::perform(cli::exit_ip(domain.to_owned()), move |result| {
            Message::ExitIp(revision, result)
        })
    }

    fn poll_state(&mut self, scope: Scope) -> &mut Poll {
        match scope {
            Scope::System => &mut self.system_poll,
            Scope::Personal => &mut self.personal_poll,
        }
    }

    fn poll_scope(&mut self, scope: Scope) -> Task<Message> {
        let state = self.poll_state(scope);
        if *state == Poll::Running || (*state == Poll::Idle && !self.ready) {
            return Task::none();
        }
        *self.poll_state(scope) = Poll::Running;
        let revision = self.action_revision;
        Task::perform(cli::status(scope), move |status| Message::Snapshot {
            revision,
            scope,
            status,
        })
    }

    fn poll(&mut self) -> Task<Message> {
        Task::batch([
            self.poll_scope(Scope::System),
            self.poll_scope(Scope::Personal),
        ])
    }

    fn snapshot(&mut self, scope: Scope, status: Status) -> Task<Message> {
        let changed = scope == Scope::System
            && std::mem::discriminant(&status) != std::mem::discriminant(&self.system);
        match scope {
            Scope::System => {
                if confirmed_tun(&self.system) != confirmed_tun(&status) {
                    self.clear_ip();
                }
                self.system = status;
            }
            Scope::Personal => self.personal = status,
        }
        if !self.ready {
            // An active system tunnel has priority. Otherwise wait for both scopes.
            if !self.system.active()
                && (self.system_poll != Poll::Idle || self.personal_poll != Poll::Idle)
            {
                return Task::none();
            }
            self.ready = true;
            if !self.system.active()
                && (self.personal.active()
                    || matches!(self.system, Status::Unavailable { .. })
                        && !matches!(self.personal, Status::Unavailable { .. }))
            {
                self.scope = Scope::Personal;
            }
            return Task::batch([self.refresh(), self.check_ip()]);
        }
        let protection = if changed {
            self.protection()
        } else {
            Task::none()
        };
        if scope != self.scope {
            return protection;
        }
        Task::batch([protection, self.confirm_action(), self.check_ip()])
    }

    fn confirm_action(&mut self) -> Task<Message> {
        match self.pending.take() {
            Some(Pending::AwaitStop(restart)) if matches!(self.personal, Status::Disconnected) => {
                self.next_protocol = Some(restart.protocol);
                return self.start(
                    Pending::StartProxy,
                    Action::Connect {
                        target: Some(Target::Server(restart.domain)),
                        protocol: Some(restart.protocol),
                        port: Some(restart.port),
                    },
                );
            }
            Some(Pending::AwaitStop(_)) if !matches!(self.personal, Status::Stopping) => {
                self.failure = Some(Failure::Unavailable);
            }
            // The user can disconnect as soon as the proxy has a control socket,
            // even though systemd-run --wait will stay alive until the proxy exits.
            Some(Pending::StartProxy) if self.personal.active() => {}
            Some(Pending::ConfirmStatus) => {}
            pending => self.pending = pending,
        }
        Task::none()
    }

    fn protection(&mut self) -> Task<Message> {
        if !self.protection_probe.start() {
            return Task::none();
        }
        Task::perform(join(cli::rules(), cli::lockdown()), |(rules, lockdown)| {
            Message::Protection(rules, lockdown)
        })
    }

    fn inspect_profile(&mut self) -> Task<Message> {
        if !self.profile_probe.start() {
            return Task::none();
        }
        let id = self.login_revision;
        Task::perform(cli::profile(self.scope), move |result| {
            Message::Profile(id, result)
        })
    }

    fn refresh(&mut self) -> Task<Message> {
        let profile = self.inspect_profile();
        let protection = if self.scope == Scope::System {
            self.protection()
        } else {
            Task::none()
        };
        Task::batch([profile, protection])
    }

    fn load_servers(&mut self) -> Task<Message> {
        if matches!(self.catalog, Catalog::Loading) {
            return Task::none();
        }
        self.catalog = Catalog::Loading;
        let id = self.login_revision;
        Task::perform(cli::servers(self.scope), move |result| {
            Message::Servers(id, result)
        })
    }

    fn clear_login(&mut self) {
        self.login_revision += 1;
        self.profile_probe = Probe::Idle;
        self.profile = None;
        self.catalog = Catalog::Idle;
        self.selection = None;
        self.protocol_open = false;
        self.next_protocol = None;
        self.search.clear();
        self.number = Zeroizing::default();
        self.confirm_forget = false;
    }

    fn open(&mut self, page: Page) -> Task<Message> {
        self.protocol_open = false;
        self.page = page;
        self.number = Zeroizing::default();
        self.confirm_forget = false;
        self.failure = None;
        match page {
            Page::Servers if matches!(self.catalog, Catalog::Idle) => self.load_servers(),
            Page::Account => self.refresh(),
            Page::Settings => self.protection(),
            _ => Task::none(),
        }
    }

    fn update_country(&mut self, index: usize, update: fn(&mut crate::directory::Country)) {
        if let Catalog::Ready(directory) = &mut self.catalog
            && let Some(country) = directory.countries.get_mut(index)
        {
            update(country);
        }
    }

    fn interact(&mut self, ui: Ui) -> Task<Message> {
        match ui {
            Ui::Minimize => {
                self.number = Zeroizing::default();
                return self.panel.minimize().map(Message::Tray);
            }
            Ui::Language(language) => {
                self.language = language;
                if let Catalog::Ready(directory) = &mut self.catalog {
                    *directory = Directory::new(
                        std::mem::take(&mut directory.servers),
                        &self.search,
                        language,
                    );
                }
            }
            Ui::Appearance(appearance) => self.appearance = appearance,
            _ if !self.ready => {}
            Ui::Open(page) => return self.open(page),
            Ui::Search(query) => {
                if let Catalog::Ready(directory) = &mut self.catalog {
                    directory.filter(&query, self.language);
                }
                self.search = query;
            }
            Ui::Toggle(index) => self.update_country(index, crate::directory::Country::toggle),
            Ui::More(index) => self.update_country(index, crate::directory::Country::show_more),
            Ui::CheckIp => {
                if !matches!(self.exit_ip, ExitIp::Checking) {
                    self.clear_ip();
                    return self.check_ip();
                }
            }
            Ui::Reload => return self.load_servers(),
            Ui::Number(number) => {
                if number.len() > MAX_ACCOUNT_BYTES {
                    self.number = Zeroizing::default();
                    self.failure = Some(Failure::InvalidNumber);
                } else {
                    self.number = number;
                    self.failure = None;
                }
            }
            Ui::ConfirmForget(confirm) => self.confirm_forget = confirm,
            _ if self.pending.is_some() => {}
            Ui::Scope(scope) => {
                self.clear_ip();
                self.scope = scope;
                self.action_revision += 1;
                self.clear_login();
                self.failure = None;
                return self.refresh();
            }
            Ui::ToggleProtocol => self.protocol_open = !self.protocol_open,
            Ui::ApplyProtocol(value) => {
                if self.protocol_open {
                    self.protocol_open = false;
                    return self.apply_protocol(value);
                }
            }
            Ui::NextProtocol(protocol) => self.next_protocol = Some(protocol),
            Ui::Control(control) if control == self.control() => return self.activate(control),
            Ui::Country(index) if self.can_select() => {
                if let Catalog::Ready(directory) = &self.catalog
                    && let Some(country) = directory.countries.get(index)
                {
                    let code = country.code.clone();
                    self.selection = None;
                    self.page = Page::Connection;
                    return self.connect(Some(Target::Country(code)));
                }
            }
            Ui::Select(index) if self.can_select() => return self.select(index),
            Ui::Save if self.can_edit_login() => return self.save(),
            Ui::Forget
                if self.confirm_forget
                    && self.can_edit_login()
                    && self.scope == Scope::Personal =>
            {
                self.confirm_forget = false;
                return self.start(Pending::Forget, Action::ForgetPersonal);
            }
            Ui::Control(_) | Ui::Country(_) | Ui::Select(_) | Ui::Save | Ui::Forget => {}
        }
        Task::none()
    }

    fn activate(&mut self, control: Control) -> Task<Message> {
        match control {
            Control::AddAccount => self.open(Page::Account),
            Control::Refresh => {
                self.failure = None;
                Task::batch([self.poll(), self.refresh()])
            }
            Control::Connect => self.connect(self.selected_target()),
            Control::Disconnect => self.start(Pending::Disconnect, Action::Disconnect),
            Control::Wait => Task::none(),
        }
    }

    fn select(&mut self, index: Option<usize>) -> Task<Message> {
        self.selection = match index {
            Some(index) => {
                let Catalog::Ready(directory) = &self.catalog else {
                    return Task::none();
                };
                let Some(server) = directory.servers.get(index) else {
                    return Task::none();
                };
                Some(server.location.clone())
            }
            None => None,
        };
        self.page = Page::Connection;
        self.failure = None;
        if self.selection.is_some() {
            self.connect(self.selected_target())
        } else {
            Task::none()
        }
    }

    pub fn next_preference(&self) -> Option<Protocol> {
        self.next_protocol
            .or_else(|| self.profile.as_ref()?.protocol())
    }

    pub fn current_preference(&self) -> Option<Protocol> {
        match self.status(self.scope) {
            Status::Disconnected => self.next_preference(),
            Status::Connected { .. } if self.scope == Scope::System => {
                self.profile.as_ref()?.protocol()
            }
            // A foreground --protocol override is not saved in the profile.
            // JSON v2 only confirms the transport, not whether Auto chose it.
            _ => None,
        }
    }

    fn apply_protocol(&mut self, value: Protocol) -> Task<Message> {
        match (self.scope, self.status(self.scope)) {
            (_, Status::Disconnected) => self.next_protocol = Some(value),
            (
                Scope::System,
                Status::Connected {
                    connection: crate::model::Connection::Tun { .. },
                    ..
                },
            ) if self.can_select() => {
                // Leave the stored destination filter intact on a protocol-only restart.
                self.next_protocol = None;
                return self.start(
                    Pending::Connect,
                    Action::Connect {
                        target: None,
                        protocol: Some(value),
                        port: None,
                    },
                );
            }
            (
                Scope::Personal,
                Status::Connected {
                    server,
                    connection: crate::model::Connection::Socks5 { port },
                    ..
                },
            ) if self.can_select() => {
                return self.start(
                    Pending::StopForProtocol(ProxyRestart {
                        domain: server.domain.clone(),
                        port: *port,
                        protocol: value,
                    }),
                    Action::Disconnect,
                );
            }
            _ => {}
        }
        Task::none()
    }

    fn selected_target(&self) -> Option<Target> {
        self.selection
            .as_ref()
            .map(|location| Target::Server(location.domain.clone()))
    }

    fn connect(&mut self, target: Option<Target>) -> Task<Message> {
        // A running personal client accepts destination changes only.
        let protocol = if self.status(self.scope).active() {
            None
        } else {
            self.next_protocol
        };
        // Even a switch can launch a new foreground proxy if the old one
        // exits between reading its status and submitting the request.
        let pending = match self.scope {
            Scope::Personal => Pending::StartProxy,
            Scope::System => Pending::Connect,
        };
        self.start(
            pending,
            Action::Connect {
                target,
                protocol,
                port: None,
            },
        )
    }

    fn save(&mut self) -> Task<Message> {
        let parsed = Account::parse(&self.number);
        self.number = Zeroizing::default();
        match parsed {
            Ok(account) => self.start(Pending::Save, Action::Login(account)),
            Err(_) => {
                self.failure = Some(Failure::InvalidNumber);
                Task::none()
            }
        }
    }

    fn start(&mut self, pending: Pending, action: Action) -> Task<Message> {
        self.clear_ip();
        self.protocol_open = false;
        self.pending = Some(pending);
        self.failure = None;
        self.action_revision += 1;
        let id = self.action_revision;
        Task::perform(cli::act(self.scope, action), move |result| {
            Message::Finished(id, result)
        })
    }

    fn finish(&mut self, result: Result<(), Failure>) -> Task<Message> {
        match self.pending.take() {
            Some(Pending::Save | Pending::Forget) => self.clear_login(),
            Some(Pending::StopForProtocol(restart)) if result.is_ok() => {
                self.pending = Some(Pending::AwaitStop(restart));
            }
            _ => self.pending = Some(Pending::ConfirmStatus),
        }
        if let Err(error) = result {
            self.failure = Some(error);
        }
        self.action_revision += 1;
        Task::batch([self.poll(), self.refresh()])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Connection, Dns, Storage};

    fn test_app() -> App {
        let (mut app, _) = App::new(tray::Icons::load().unwrap());
        let _poll = app.update(Message::Snapshot {
            revision: 0,
            scope: Scope::System,
            status: Status::Disconnected,
        });
        let _poll_personal = app.update(Message::Snapshot {
            revision: 0,
            scope: Scope::Personal,
            status: Status::Disconnected,
        });
        let _profile = app.update(Message::Profile(
            0,
            Ok(Profile::Configured {
                mode: Some(Mode::Tun),
                storage: Storage::File,
                protocol_preference: Protocol::Auto,
            }),
        ));
        app
    }

    fn location() -> Location {
        Location {
            city: Some("Québec".into()),
            country: "CA".into(),
            domain: "ca.test".into(),
        }
    }

    #[test]
    fn changing_scope_discards_selection_input_and_outstanding_replies() {
        let mut app = test_app();
        app.selection = Some(location());
        app.number = Zeroizing::new("not an account".into());
        let _lookup = app.update(Message::Ui(Ui::Scope(Scope::Personal)));
        let _old_profile = app.update(Message::Profile(
            0,
            Ok(Profile::Missing {
                protocol_preference: None,
            }),
        ));
        let _old_servers = app.update(Message::Servers(0, Err(Failure::AccountRejected)));
        assert!(app.profile.is_none());
        assert!(matches!(app.catalog, Catalog::Idle));
        assert!(app.selection.is_none());
        assert!(app.number.is_empty());
        assert!(app.control() == Control::Wait);
    }

    #[test]
    fn poll_errors_follow_the_selected_scope_and_clear_on_recovery() {
        let mut app = test_app();
        let failed = |revision| Message::Snapshot {
            revision,
            scope: Scope::Personal,
            status: Status::Unavailable {
                cause: Some(Failure::Timeout),
            },
        };
        let _background = app.update(failed(0));
        assert_eq!(app.problem(), None);
        let _change = app.update(Message::Ui(Ui::Scope(Scope::Personal)));
        assert_eq!(app.problem(), Some(Failure::Timeout));
        assert!(app.control() == Control::Refresh);
        let _profile = app.update(Message::Profile(1, Err(Failure::NotInstalled)));
        assert_eq!(app.problem(), Some(Failure::Timeout));
        let _recovered = app.update(Message::Snapshot {
            revision: 1,
            scope: Scope::Personal,
            status: Status::Disconnected,
        });
        assert_eq!(app.problem(), Some(Failure::NotInstalled));
        let _profile = app.update(Message::Profile(
            1,
            Ok(Profile::Missing {
                protocol_preference: None,
            }),
        ));
        let _stale = app.update(failed(0));
        assert_eq!(app.problem(), None);
        assert!(app.control() == Control::AddAccount);
    }

    #[test]
    fn a_successful_command_does_not_confirm_a_connection_or_a_firewall_state() {
        let mut app = test_app();
        let _connect = app.update(Message::Ui(Ui::Control(Control::Connect)));
        assert!(app.control() == Control::Wait);
        let _finish = app.update(Message::Finished(1, Ok(())));
        assert!(app.control() == Control::Wait);
        assert!(matches!(app.system, Status::Disconnected));
        assert!(matches!(app.rules, Rules::Unavailable));
        let _stale = app.update(Message::Snapshot {
            revision: 0,
            scope: Scope::System,
            status: Status::Stopping,
        });
        let _stale_personal = app.update(Message::Snapshot {
            revision: 0,
            scope: Scope::Personal,
            status: Status::Disconnected,
        });
        assert!(matches!(app.system, Status::Disconnected));
        let _new_poll = app.update(Message::Snapshot {
            revision: 2,
            scope: Scope::System,
            status: Status::UNKNOWN,
        });
        let _new_poll_personal = app.update(Message::Snapshot {
            revision: 2,
            scope: Scope::Personal,
            status: Status::Disconnected,
        });
        assert!(app.scope == Scope::System);
        assert!(app.control() == Control::Refresh);
    }

    #[test]
    fn the_confirmed_server_always_takes_priority_over_a_requested_switch() {
        let mut app = test_app();
        app.system = Status::Connected {
            server: location(),
            connection: Connection::Tun {
                kill_switch: true,
                dns: Dns::Default,
                dns_warning: false,
                lan_dns_only: false,
            },
            protocol: Some(Protocol::Http3),
        };
        let other = Location {
            domain: "other.test".into(),
            ..location()
        };
        app.catalog = Catalog::Ready(Directory::new(
            vec![Server {
                location: other,
                premium_only: false,
                load_rate: 10,
            }],
            "",
            app.language,
        ));
        let _switch = app.update(Message::Ui(Ui::Select(Some(0))));
        assert_eq!(app.selection.as_ref().unwrap().domain, "other.test");
        assert_eq!(app.status(app.scope).location().unwrap().domain, "ca.test");
        assert!(app.pending == Some(Pending::Connect));
        assert!(!app.can_edit_login());
    }

    #[test]
    fn an_active_personal_proxy_can_stop_before_its_watcher_exits() {
        let mut app = test_app();
        app.scope = Scope::Personal;
        let _launch = app.update(Message::Ui(Ui::Control(Control::Connect)));
        assert!(app.pending == Some(Pending::StartProxy));
        let _report = app.update(Message::Snapshot {
            revision: 1,
            scope: Scope::System,
            status: Status::UNKNOWN,
        });
        let _report_personal = app.update(Message::Snapshot {
            revision: 1,
            scope: Scope::Personal,
            status: Status::Connecting { server: None },
        });
        assert!(app.control() == Control::Disconnect);
        let _stop = app.update(Message::Ui(Ui::Control(Control::Disconnect)));
        let _late = app.update(Message::Finished(1, Err(Failure::Unavailable)));
        assert!(app.pending == Some(Pending::Disconnect));
        assert!(app.failure.is_none());
    }

    #[test]
    fn invalid_or_oversized_input_cannot_submit_a_partial_account() {
        let mut app = test_app();
        for input in [
            "01234567890123456".to_owned(),
            format!("0123456789012345{}", " ".repeat(128)),
        ] {
            let _edit = app.update(Message::Ui(Ui::Number(Zeroizing::new(input))));
            let _save = app.update(Message::Ui(Ui::Save));
            assert_eq!(app.failure, Some(Failure::InvalidNumber));
            assert!(app.pending.is_none());
            assert!(app.number.is_empty());
        }
    }

    #[test]
    fn startup_prefers_the_active_session_and_never_acts_on_a_stale_menu() {
        let (mut app, _) = App::new(tray::Icons::load().unwrap());
        let _poll = app.update(Message::Snapshot {
            revision: 0,
            scope: Scope::System,
            status: Status::Disconnected,
        });
        let _poll_personal = app.update(Message::Snapshot {
            revision: 0,
            scope: Scope::Personal,
            status: Status::Connecting { server: None },
        });
        assert!(app.scope == Scope::Personal);
        assert!(app.control() == Control::Disconnect);
        for (scope, action) in [
            (Scope::System, Control::Disconnect),
            (Scope::Personal, Control::Connect),
        ] {
            let _show = app.update(Message::Tray(Event::Control(scope, action)));
            assert!(app.pending.is_none());
            assert_eq!(app.action_revision, 0);
        }
    }

    #[test]
    fn a_restarted_proxy_remains_controllable_if_it_exited_during_a_switch() {
        let mut app = test_app();
        app.scope = Scope::Personal;
        app.personal = Status::Connected {
            server: location(),
            connection: Connection::Socks5 {
                port: 1080.try_into().unwrap(),
            },
            protocol: None,
        };
        let next = Location {
            domain: "other.test".into(),
            ..location()
        };
        app.catalog = Catalog::Ready(Directory::new(
            vec![Server {
                location: next.clone(),
                premium_only: false,
                load_rate: 0,
            }],
            "",
            app.language,
        ));
        let _switch = app.update(Message::Ui(Ui::Select(Some(0))));
        assert!(app.control() == Control::Wait);
        // The original proxy exited before the CLI could send the switch.
        // systemd-run is now watching the new proxy until it stops.
        let _status = app.update(Message::Snapshot {
            revision: 1,
            scope: Scope::System,
            status: Status::Disconnected,
        });
        let _status_personal = app.update(Message::Snapshot {
            revision: 1,
            scope: Scope::Personal,
            status: Status::Connecting { server: Some(next) },
        });
        assert!(app.control() == Control::Disconnect);
    }

    #[test]
    fn overlapping_profile_requests_keep_only_one_follow_up() {
        let mut probe = Probe::Idle;
        assert!(probe.start());
        assert!(!probe.start());
        assert!(!probe.start());
        assert!(probe.needs_refresh());
        assert!(probe.start());
        assert!(!probe.needs_refresh());
    }
    fn connected() -> Status {
        Status::Connected {
            server: location(),
            connection: Connection::Tun {
                kill_switch: true,
                dns: Dns::Default,
                dns_warning: false,
                lan_dns_only: false,
            },
            protocol: Some(Protocol::Http3),
        }
    }

    #[test]
    fn exit_ip_is_discarded_on_recovery_even_if_the_reply_arrives_late() {
        let mut app = test_app();
        let _query = app.snapshot(Scope::System, connected());
        assert!(matches!(app.exit_ip, ExitIp::Checking));
        let id = app.ip_revision;
        let _recover = app.snapshot(Scope::System, Status::Recovering { server: location() });
        let _late = app.update(Message::ExitIp(id, Ok("192.0.2.1".parse().unwrap())));
        assert!(matches!(app.exit_ip, ExitIp::Idle));
        let _retry = app.snapshot(Scope::System, connected());
        assert_ne!(app.ip_revision, id);
        let _result = app.update(Message::ExitIp(
            app.ip_revision,
            Ok("2001:db8::1".parse().unwrap()),
        ));
        assert!(matches!(app.exit_ip, ExitIp::Known(_)));
    }

    #[test]
    fn system_protocol_change_requires_a_new_snapshot() {
        let mut app = test_app();
        let _query = app.snapshot(Scope::System, connected());
        let _open = app.update(Message::Ui(Ui::ToggleProtocol));
        let _restart = app.update(Message::Ui(Ui::ApplyProtocol(Protocol::Http2)));
        assert!(app.pending == Some(Pending::Connect));
        assert!(matches!(app.exit_ip, ExitIp::Idle));
        assert_eq!(
            confirmed_tun(&app.system).unwrap().1.unwrap().label(),
            "HTTP/3"
        );
        let _finish = app.update(Message::Finished(1, Ok(())));
        let _other = app.snapshot(Scope::Personal, Status::Disconnected);
        assert!(app.pending == Some(Pending::ConfirmStatus));
    }

    #[test]
    fn personal_protocol_restart_waits_for_confirmed_stop() {
        let mut app = test_app();
        app.scope = Scope::Personal;
        app.profile = Some(Profile::Configured {
            mode: None,
            storage: Storage::Keyring,
            protocol_preference: Protocol::Auto,
        });
        app.personal = Status::Connected {
            server: location(),
            connection: Connection::Socks5 {
                port: 1081.try_into().unwrap(),
            },
            protocol: Some(Protocol::Http3),
        };
        let _settings = app.update(Message::Ui(Ui::NextProtocol(Protocol::Http2)));
        assert!(app.next_preference() == Some(Protocol::Http2));
        assert!(app.current_preference().is_none());
        assert!(matches!(
            app.personal,
            Status::Connected {
                protocol: Some(Protocol::Http3),
                ..
            }
        ));
        let _settings = app.update(Message::Ui(Ui::NextProtocol(Protocol::Auto)));
        let _open = app.update(Message::Ui(Ui::ToggleProtocol));
        let _stop = app.update(Message::Ui(Ui::ApplyProtocol(Protocol::Http2)));
        let _finished = app.update(Message::Finished(1, Ok(())));
        let _wait = app.snapshot(Scope::Personal, Status::Stopping);
        assert!(matches!(
            &app.pending,
            Some(Pending::AwaitStop(ProxyRestart { domain, port, protocol: Protocol::Http2 }))
                if domain == "ca.test" && port.get() == 1081
        ));
        let _restart = app.snapshot(Scope::Personal, Status::Disconnected);
        assert!(app.pending == Some(Pending::StartProxy));
        assert!(app.next_preference() == Some(Protocol::Http2));
        assert!(matches!(app.exit_ip, ExitIp::Idle));
    }
}
