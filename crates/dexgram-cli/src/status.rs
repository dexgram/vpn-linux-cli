//! One connection snapshot drives the human-readable and versioned status replies.
//! The wire format excludes credentials, addresses, raw engine logs and DNS URLs.

use std::fmt;
use std::io::Write;
use std::num::NonZeroU16;

use anyhow::{Context, Result, anyhow, bail, ensure};
use dexgram_core::{Server, valid_country, valid_domain};
use dexgram_vpn::{Event, KillSwitch, Mode};
use serde::{Deserialize, Serialize};

use crate::json;

pub const MAX_REPLY_BYTES: usize = 2048;
const LAN_WARNING: &str = " · Warning — /etc/resolv.conf lists only LAN DNS servers. The kill switch blocks direct DNS to them. Check systemd-resolved.";
// Reserve space for the longest TUN label, including its DNS warning.
const MAX_LOCATION_BYTES: usize = MAX_REPLY_BYTES - LAN_WARNING.len() - 128;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Location {
    country: String,
    city: Option<String>,
    domain: String,
}

impl Location {
    fn new(server: &Server) -> Self {
        // Keep the exact gateway even for a city too long for a short reply.
        let suffix_len = " () · ".len() + server.country.len() + server.domain.len();
        Self {
            country: server.country.clone(),
            city: (server.city.len() + suffix_len <= MAX_LOCATION_BYTES)
                .then(|| server.city.clone()),
            domain: server.domain.clone(),
        }
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            valid_country(&self.country)
                && valid_domain(&self.domain)
                && self
                    .city
                    .as_ref()
                    .is_none_or(|city| !city.chars().any(char::is_control)),
            "Invalid server in the local VPN status."
        );
        Ok(())
    }
}

impl fmt::Display for Location {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(city) = &self.city {
            write!(out, "{city} ")?;
        }
        write!(out, "({}) · {}", self.country, self.domain)
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Dns {
    Default,
    Custom,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(
    tag = "mode",
    rename_all = "lowercase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum Connection {
    Socks5 {
        port: NonZeroU16,
    },
    Tun {
        kill_switch: bool,
        dns: Dns,
        dns_warning: bool,
        lan_dns_only: bool,
    },
}

impl fmt::Display for Connection {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Socks5 { port } => write!(out, "socks5h://127.0.0.1:{port}"),
            Self::Tun {
                kill_switch,
                dns,
                dns_warning,
                lan_dns_only,
            } => {
                let switch = if *kill_switch { "on" } else { "off" };
                let dns = match dns {
                    Dns::Default => "TrustTunnel default",
                    Dns::Custom => "custom",
                };
                write!(out, "TUN · system kill switch {switch} · DNS {dns}")?;
                if *dns_warning {
                    out.write_str(" (system DNS setup unconfirmed)")?;
                }
                if *lan_dns_only {
                    out.write_str(LAN_WARNING)?;
                }
                Ok(())
            }
        }
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Reason {
    // The CLI determines both transport failures locally.
    #[serde(skip_deserializing)]
    Legacy,
    #[serde(skip_deserializing)]
    Control,
    Internal,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "lowercase", deny_unknown_fields)]
enum State {
    #[serde(skip_deserializing)]
    Disconnected,
    Connecting {
        #[serde(skip_serializing_if = "Option::is_none")]
        server: Option<Location>,
    },
    Verifying {
        server: Location,
        port: NonZeroU16,
    },
    Connected {
        server: Location,
        connection: Connection,
    },
    Recovering {
        server: Location,
    },
    // Serde accepts unknown fields on internally tagged unit variants.
    Stopping {},
    Unavailable {
        reason: Reason,
    },
}

impl State {
    const fn server_mut(&mut self) -> Option<&mut Location> {
        match self {
            Self::Connecting { server } => server.as_mut(),
            Self::Verifying { server, .. }
            | Self::Connected { server, .. }
            | Self::Recovering { server } => Some(server),
            Self::Disconnected | Self::Stopping {} | Self::Unavailable { .. } => None,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Status {
    version: u8,
    #[serde(flatten)]
    state: State,
}

impl Default for Status {
    fn default() -> Self {
        Self::new(State::Connecting { server: None })
    }
}

impl Status {
    const fn new(state: State) -> Self {
        Self {
            version: json::VERSION,
            state,
        }
    }

    pub const fn stopping() -> Self {
        Self::new(State::Stopping {})
    }

    pub const fn unavailable() -> Self {
        Self::new(State::Unavailable {
            reason: Reason::Internal,
        })
    }

    pub const fn disconnected() -> Self {
        Self::new(State::Disconnected)
    }

    pub const fn legacy() -> Self {
        Self::new(State::Unavailable {
            reason: Reason::Legacy,
        })
    }

    pub fn decode(text: &str) -> Result<Self> {
        // Decode the original bounded reply so duplicate fields are rejected.
        // Serde errors can include the peer's input. Keep it out of diagnostics.
        let invalid = || anyhow!("Invalid structured status from the running VPN.");
        let mut status: Self = serde_json::from_str(text).map_err(|_| invalid())?;
        ensure!(
            status.version == json::VERSION,
            "Unsupported VPN status version."
        );
        // Serde can also decode enum indices and positional structs. Inspect
        // the original JSON types before trusting the normalized values.
        let wire: serde_json::Value = serde_json::from_str(text).map_err(|_| invalid())?;
        ensure!(
            wire.get("state").is_some_and(serde_json::Value::is_string)
                && wire.get("reason").is_none_or(serde_json::Value::is_string)
                && wire.get("server").is_none_or(|s| s.get("city").is_some())
                && wire.get("connection").is_none_or(|c| {
                    c.get("mode").is_some_and(serde_json::Value::is_string)
                        && c.get("dns").is_none_or(serde_json::Value::is_string)
                }),
            invalid()
        );
        ensure!(
            !matches!(
                status.state,
                State::Connected {
                    connection: Connection::Tun {
                        kill_switch: false,
                        lan_dns_only: true,
                        ..
                    },
                    ..
                }
            ),
            "Unexpected DNS advisory on an unprotected tunnel."
        );
        if let Some(server) = status.state.server_mut() {
            server.validate()?;
        }
        Ok(status)
    }

    fn outcome(&self) -> Result<()> {
        match self.state {
            State::Disconnected
            | State::Connecting { .. }
            | State::Verifying { .. }
            | State::Connected { .. }
            | State::Recovering { .. }
            | State::Stopping {} => Ok(()),
            State::Unavailable {
                reason: Reason::Legacy,
            } => bail!(
                "The running VPN does not support JSON status. Restart it with the updated CLI."
            ),
            State::Unavailable { .. } => bail!("Local VPN status unavailable."),
        }
    }

    pub fn with_dns_advisory(mut self, lan_only: impl FnOnce() -> bool) -> Self {
        if let State::Connected {
            connection:
                Connection::Tun {
                    kill_switch: true,
                    lan_dns_only,
                    ..
                },
            ..
        } = &mut self.state
        {
            *lan_dns_only = lan_only();
        }
        self
    }

    pub fn encode(mut self) -> Result<Vec<u8>> {
        let mut bytes = serde_json::to_vec(&self)?;
        // Quotes and backslashes can fit the text budget but grow when escaped.
        if bytes.len() > MAX_REPLY_BYTES {
            let server = self.state.server_mut().context("Oversized VPN status.")?;
            server.city = None;
            bytes = serde_json::to_vec(&self)?;
        }
        ensure!(bytes.len() <= MAX_REPLY_BYTES, "Oversized VPN status.");
        Ok(bytes)
    }

    pub fn render(&self) -> String {
        let text = match &self.state {
            State::Disconnected => "Disconnected.".into(),
            State::Connecting { server: None } => "Connecting.".into(),
            State::Connecting {
                server: Some(server),
            } => format!("Connecting to {server}…"),
            State::Verifying { server, .. } => format!("Verifying traffic through {server}…"),
            State::Recovering { server } => format!("Reconnecting to {server}…"),
            State::Stopping {} => "Disconnecting.".into(),
            State::Unavailable { .. } => "Status unavailable.".into(),
            State::Connected { server, connection } => {
                format!("Connected to {server} · {connection}")
            }
        };
        if text.len() > MAX_REPLY_BYTES {
            return "Status unavailable.".into();
        }
        text
    }
}

// An unavailable snapshot is still useful to the GUI. Preserve the command
// failure so a caller that checks only the exit code also sees the problem.
pub fn write_json(result: Result<Status>, out: impl Write) -> Result<()> {
    let (status, outcome) = match result {
        Ok(status) => {
            let outcome = status.outcome();
            (status, outcome)
        }
        Err(error) => (
            Status::new(State::Unavailable {
                reason: Reason::Control,
            }),
            Err(error.context("Cannot determine the local VPN status.")),
        ),
    };
    match (outcome, json::write(out, &status)) {
        (Ok(()), output) => output,
        (Err(error), Ok(())) => Err(error),
        (Err(error), Err(output)) => Err(error.context(format!("{output:#}"))),
    }
}

// The socket worker and switch eligibility check read the same snapshot.
// Keep TUN settings and the engine's DNS advisory across recovery.
pub struct ConnectionStatus {
    current: Status,
    protected_tun: bool,
    dns: Dns,
    dns_issue: bool,
}

impl Default for ConnectionStatus {
    fn default() -> Self {
        Self::new(None, false)
    }
}

impl ConnectionStatus {
    pub fn new(protection: Option<KillSwitch>, custom_dns: bool) -> Self {
        Self {
            current: Status::default(),
            protected_tun: protection.is_some_and(|policy| policy.enabled),
            dns: if custom_dns {
                Dns::Custom
            } else {
                Dns::Default
            },
            dns_issue: false,
        }
    }

    pub const fn connected(&self) -> bool {
        matches!(self.current.state, State::Connected { .. })
    }

    pub fn snapshot(&self) -> Status {
        self.current.clone()
    }

    pub fn observe(&mut self, event: &Event<'_>) {
        match event {
            Event::Connecting(s) => {
                self.current.state = State::Connecting {
                    server: Some(Location::new(s)),
                };
                self.dns_issue = false;
            }
            Event::Verifying(port) => self.transition(|server| {
                Some(State::Verifying {
                    server,
                    port: NonZeroU16::new(*port)?,
                })
            }),
            Event::Recovering => self.transition(|server| Some(State::Recovering { server })),
            Event::Connected(Mode::Socks(port)) => self.transition(|server| {
                Some(State::Connected {
                    server,
                    connection: Connection::Socks5 {
                        port: NonZeroU16::new(*port)?,
                    },
                })
            }),
            Event::Connected(Mode::Tun) => {
                let connection = Connection::Tun {
                    kill_switch: self.protected_tun,
                    dns: self.dns,
                    dns_warning: self.dns_issue,
                    lan_dns_only: false,
                };
                self.transition(|server| Some(State::Connected { server, connection }));
            }
            Event::DnsWarning => {
                if let State::Connected {
                    connection: Connection::Tun { dns_warning, .. },
                    ..
                } = &mut self.current.state
                {
                    *dns_warning = true;
                    self.dns_issue = true;
                }
            }
            Event::Failed => self.current = Status::unavailable(),
            Event::Connected(Mode::Check(_))
            | Event::Catalog(_)
            | Event::Checked
            | Event::Retrying(_)
            | Event::Gateway { .. } => {}
        }
    }

    // Move the existing location to the next state. Missing location or an
    // invalid port cannot leave a previous connected state visible.
    fn transition(&mut self, next: impl FnOnce(Location) -> Option<State>) {
        let old = std::mem::replace(&mut self.current, Status::unavailable());
        let (State::Connecting {
            server: Some(server),
        }
        | State::Verifying { server, .. }
        | State::Connected { server, .. }
        | State::Recovering { server }) = old.state
        else {
            return;
        };
        if let Some(state) = next(server) {
            self.current = Status::new(state);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dexgram_core::Catalog;
    use serde_json::{Value, json};

    fn gateway(city: &str) -> Server {
        let data = json!([{
            "country":"CA", "city":city, "domain":"ca.test",
            "ipv4":"192.0.2.1", "ipv6":"2001:db8::1", "token":"private-value",
            "premiumOnly":true, "loadRate":25
        }]);
        Catalog::from_snapshot(&serde_json::to_vec(&data).unwrap())
            .unwrap()
            .into_servers()
            .pop()
            .unwrap()
    }

    fn round_trip(status: Status) -> Value {
        let bytes = status.encode().unwrap();
        assert!(bytes.len() <= MAX_REPLY_BYTES);
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(!text.chars().any(char::is_control));
        let status = Status::decode(text).unwrap();
        let actual = serde_json::to_value(status).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), actual);
        actual
    }

    #[test]
    fn startup_shutdown_and_unavailable_states_are_distinct() {
        assert_eq!(
            round_trip(Status::default()),
            json!({"version":1,"state":"connecting"})
        );
        assert_eq!(
            round_trip(Status::stopping()),
            json!({"version":1,"state":"stopping"})
        );
        assert_eq!(
            round_trip(Status::unavailable()),
            json!({"version":1,"state":"unavailable","reason":"internal"})
        );
    }

    #[test]
    fn a_proxy_only_reports_its_port_after_selection_and_rechecks_after_loss() {
        let mut tracker = ConnectionStatus::new(None, false);
        let selected = gateway("Québec");
        let server = json!({"country":"CA","city":"Québec","domain":"ca.test"});
        for (event, expected) in [
            (
                Event::Connecting(&selected),
                json!({"version":1,"state":"connecting","server":server}),
            ),
            (
                Event::Verifying(1080),
                json!({"version":1,"state":"verifying","port":1080,"server":server}),
            ),
            (
                Event::Connected(Mode::Socks(1080)),
                json!({"version":1,"state":"connected","server":server,"connection":{"mode":"socks5","port":1080}}),
            ),
            (
                Event::Recovering,
                json!({"version":1,"state":"recovering","server":server}),
            ),
            (
                Event::Verifying(1080),
                json!({"version":1,"state":"verifying","port":1080,"server":server}),
            ),
        ] {
            tracker.observe(&event);
            let current = tracker.snapshot();
            assert_eq!(
                round_trip(current.with_dns_advisory(|| panic!("unexpected DNS check"))),
                expected
            );
        }
    }

    #[test]
    fn tun_snapshot_combines_persistent_and_live_dns_advisories_without_resolver_details() {
        let mut tracker = ConnectionStatus::new(Some(KillSwitch::default()), true);
        let selected = gateway("A \"city\" \\ name");
        tracker.observe(&Event::Connecting(&selected));
        tracker.observe(&Event::Connected(Mode::Tun));
        let connected = tracker.snapshot();
        let expected = json!({"version":1,"state":"connected",
           "server":{"country":"CA","city":"A \"city\" \\ name","domain":"ca.test"},
           "connection":{"mode":"tun","killSwitch":true,"dns":"custom","dnsWarning":false,"lanDnsOnly":false}});
        assert_eq!(round_trip(connected), expected);
        tracker.observe(&Event::DnsWarning);
        let warned = tracker.snapshot();
        let mut expected = expected;
        expected["connection"]["dnsWarning"] = json!(true);
        expected["connection"]["lanDnsOnly"] = json!(true);
        assert_eq!(round_trip(warned.with_dns_advisory(|| true)), expected);
        tracker.observe(&Event::Recovering);
        tracker.observe(&Event::Connected(Mode::Tun));
        let recovered = tracker.snapshot();
        expected["connection"]["lanDnsOnly"] = json!(false);
        assert_eq!(round_trip(recovered.with_dns_advisory(|| false)), expected);
    }

    #[test]
    fn escaped_or_oversized_cities_never_displace_the_country_or_domain() {
        let mut tracker = ConnectionStatus::new(Some(KillSwitch::default()), false);
        for city in ["象".repeat(1024), "\\".repeat(1500)] {
            let selected = gateway(&city);
            tracker.observe(&Event::Connecting(&selected));
            tracker.observe(&Event::Connected(Mode::Tun));
            let connected = tracker.snapshot();
            let status = round_trip(connected.with_dns_advisory(|| true));
            assert_eq!(
                status["server"],
                json!({"country":"CA","city":null,"domain":"ca.test"})
            );
            assert_eq!(status["connection"]["lanDnsOnly"], true);
            assert_eq!(selected.city, city);
        }
    }

    #[test]
    fn malformed_or_unsupported_status_never_becomes_a_disconnect_or_leaks_input() {
        for (index, invalid) in [
            "Disconnected.",
            "Connected to private-value",
            r#"{"state":"connecting"}"#,
            r#"{"version":2,"state":"connecting"}"#,
            r#"{"version":1,"state":"disconnected"}"#,
            r#"{"version":1,"state":"unavailable","reason":"legacy"}"#,
            r#"{"version":1,"state":"unavailable","reason":"control"}"#,
            r#"{"version":1,"state":"unknown"}"#,
            r#"{"version":1,"state":"connected"}"#,
            r#"{"version":1,"state":"verifying","server":{"country":"CA","domain":"ca.test","city":null},"port":0}"#,
            r#"{"version":1,"state":"connecting","server":{"country":"Canada","domain":"ca.test","city":null}}"#,
            r#"{"version":1,"state":"connecting","server":{"country":"CA","domain":"ca:443","city":null}}"#,
            r#"{"version":1,"state":"connecting","server":{"country":"CA","domain":"ca.test","city":"private-value\n"}}"#,
            r#"{"version":1,"state":"connecting","token":"private-value"}"#,
            r#"{"version":1,"state":"stopping","token":"private-value"}"#,
            r#"{"version":1,"state":"connecting","state":"stopping"}"#,
            r#"{"version":1,"state":"connected","server":{"country":"CA","city":"Québec","domain":"ca.test","city":null},"connection":{"mode":"socks5","port":0}}"#,
            r#"{"version":1,"state":"connected","server":{"country":"CA","domain":"ca.test","city":null},"connection":{"mode":"socks5","port":1080,"password":"private-value"}}"#,
            r#"{"version":1,"state":"connected","server":{"country":"CA","domain":"ca.test","city":null},"connection":{"mode":"tun","killSwitch":false,"dns":"default","dnsWarning":false,"lanDnsOnly":true}}"#,
        ].into_iter().enumerate() {
            let error = Status::decode(invalid)
                .err()
                .unwrap_or_else(|| panic!("invalid status case {index} accepted"));
            assert!(!format!("{error:#}").contains("private-value"));
        }
    }

    #[test]
    fn control_replies_require_named_tags_and_object_fields() -> Result<()> {
        let valid = json!({
            "version":1,"state":"connected",
            "server":{"country":"FR","city":"Paris","domain":"fr.test"},
            "connection":{"mode":"socks5","port":1080}
        });
        for (field, invalid) in [
            ("state", json!(2)),
            ("connection", json!({"mode":0,"port":1080})),
            (
                "connection",
                json!({"mode":1,"killSwitch":true,"dns":"default","dnsWarning":false,"lanDnsOnly":false}),
            ),
            (
                "connection",
                json!({"mode":"tun","killSwitch":true,"dns":{"default":null},"dnsWarning":false,"lanDnsOnly":false}),
            ),
            ("server", json!(["FR", "Paris", "fr.test"])),
            ("server", json!({"country":"FR","domain":"fr.test"})),
        ] {
            let mut reply = valid.clone();
            reply[field] = invalid;
            assert!(
                Status::decode(&reply.to_string()).is_err(),
                "accepted {reply}"
            );
        }
        for reply in [
            r#"{"version":1,"state":0}"#,
            r#"{"version":1,"state":4}"#,
            r#"{"version":1,"state":"connecting","server":null}"#,
            r#"{"version":1,"state":"unavailable","reason":{"internal":null}}"#,
            r#"{"version":1,"version":1,"state":"connecting"}"#,
            r#"{"version":1,"state":"connecting","server":{"country":"FR","country":"FR","city":"Paris","domain":"fr.test"}}"#,
            r#"{"version":1,"state":"connected","server":{"country":"FR","city":"Paris","domain":"fr.test"},"connection":{"mode":"socks5","port":1080,"port":1081}}"#,
        ] {
            assert!(Status::decode(reply).is_err(), "accepted {reply}");
        }
        // JSON permits escapes, whitespace and any object key order.
        let text = r#"{ "connection":{"port":1080,"mode":"socks5"}, "state":"conn\u0065cted", "server":{"city":"Paris","country":"FR","domain":"fr.test"}, "version":1 }"#;
        assert_eq!(round_trip(Status::decode(text)?), valid);
        Ok(())
    }

    #[test]
    fn an_output_failure_preserves_the_unavailable_status_diagnostic() -> Result<()> {
        for (reply, message) in [
            (Ok(Status::legacy()), "does not support JSON status"),
            (Ok(Status::unavailable()), "Local VPN status unavailable"),
            (Err(anyhow::anyhow!("socket timeout")), "socket timeout"),
        ] {
            let error = write_json(reply, std::io::Cursor::new(&mut [0_u8; 1][..]))
                .err()
                .context("An unavailable status and a failed write reported success.")?;
            let report = format!("{error:#}");
            assert!(report.contains(message), "{report}");
            assert!(report.contains("Cannot write command output"), "{report}");
        }
        Ok(())
    }

    #[test]
    fn failure_or_an_incomplete_event_invalidates_the_connected_snapshot() {
        let mut tracker = ConnectionStatus::default();
        let server = gateway("Québec");
        let unavailable = json!({"version":1,"state":"unavailable","reason":"internal"});
        tracker.observe(&Event::Connected(Mode::Tun));
        assert_eq!(round_trip(tracker.snapshot()), unavailable);
        for event in [
            Event::Verifying(0),
            Event::Connected(Mode::Socks(0)),
            Event::Failed,
        ] {
            tracker.observe(&Event::Connecting(&server));
            tracker.observe(&Event::Connected(Mode::Socks(1080)));
            assert!(tracker.connected());
            tracker.observe(&event);
            assert!(!tracker.connected());
            assert_eq!(tracker.snapshot().render(), "Status unavailable.");
            assert_eq!(round_trip(tracker.snapshot()), unavailable);
        }
    }

    #[test]
    fn a_dns_warning_is_never_connection_confirmation() {
        let mut tracker = ConnectionStatus::new(Some(KillSwitch::default()), false);
        tracker.observe(&Event::Connecting(&gateway("Québec")));
        tracker.observe(&Event::DnsWarning);
        assert!(!tracker.connected());
        tracker.observe(&Event::Connected(Mode::Tun));
        tracker.observe(&Event::Recovering);
        tracker.observe(&Event::DnsWarning);
        assert!(!tracker.connected());
    }
}
