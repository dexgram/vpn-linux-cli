//! One connection snapshot drives the human-readable and versioned status replies.
//! The wire format excludes credentials, addresses, raw engine logs and DNS URLs.

use std::fmt;
use std::io::Write;
use std::num::NonZeroU16;

use anyhow::{Context, Result, anyhow, bail, ensure};
use dexgram_core::{Server, valid_country, valid_domain};
use serde::{Deserialize, Serialize};

use crate::json;
use crate::trusttunnel::Protocol;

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
pub enum Dns {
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
        // The private control channel and JSON v2 carry a confirmed transport.
        #[serde(skip_serializing_if = "Option::is_none")]
        protocol: Option<Protocol>,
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
    #[cfg(target_os = "macos")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) utun: Option<String>,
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
            #[cfg(target_os = "macos")]
            utun: None,
            version: json::VERSION,
            state,
        }
    }

    pub fn connecting(server: &Server) -> Self {
        Self::new(State::Connecting {
            server: Some(Location::new(server)),
        })
    }

    pub(crate) fn tun_domain(&self) -> Result<&str> {
        match &self.state {
            State::Connected {
                server,
                connection: Connection::Tun { .. },
                ..
            } => Ok(&server.domain),
            _ => bail!("A confirmed VPN tunnel is required."),
        }
    }

    pub const fn connected(&self) -> bool {
        matches!(self.state, State::Connected { .. })
    }

    #[cfg(feature = "foreground")]
    pub(crate) fn protected_domain(&self) -> Option<&str> {
        match &self.state {
            State::Connected {
                server,
                connection:
                    Connection::Tun {
                        kill_switch: true, ..
                    },
                ..
            } => Some(&server.domain),
            _ => None,
        }
    }

    /// Check whether this snapshot confirms the requested connection.
    ///
    /// # Errors
    /// Rejects unavailable or unconfirmed sessions and a proxy when TUN is required.
    pub fn require_connection(&self, require_tun: bool) -> Result<()> {
        self.outcome()?;
        let State::Connected { connection, .. } = &self.state else {
            bail!("VPN connection unconfirmed. {}", self.render());
        };
        match connection {
            Connection::Tun { .. } => Ok(()),
            Connection::Socks5 { .. } if !require_tun => Ok(()),
            Connection::Socks5 { .. } => {
                bail!("The active connection is a SOCKS proxy. Disconnect it before starting TUN.")
            }
        }
    }

    pub const fn is_disconnected(&self) -> bool {
        matches!(self.state, State::Disconnected)
    }

    pub const fn is_unavailable(&self) -> bool {
        matches!(self.state, State::Unavailable { .. })
    }

    pub const fn is_stopping(&self) -> bool {
        matches!(self.state, State::Stopping {})
    }

    pub fn verifying(&mut self, port: u16) {
        self.transition(|server| {
            Some(State::Verifying {
                server,
                port: NonZeroU16::new(port)?,
            })
        });
    }

    pub fn recovering(&mut self) {
        self.transition(|server| Some(State::Recovering { server }));
    }

    pub fn connected_socks(&mut self, port: u16) {
        self.transition(|server| {
            Some(State::Connected {
                server,
                protocol: None,
                connection: Connection::Socks5 {
                    port: NonZeroU16::new(port)?,
                },
            })
        });
    }

    pub fn connected_tun(&mut self, kill_switch: bool, dns: Dns, dns_warning: bool) {
        let connection = Connection::Tun {
            kill_switch,
            dns,
            dns_warning,
            lan_dns_only: false,
        };
        self.transition(|server| {
            Some(State::Connected {
                server,
                connection,
                protocol: None,
            })
        });
    }

    pub fn set_protocol(&mut self, transport: Protocol) {
        if let State::Connected { protocol, .. } = &mut self.state {
            *protocol = Some(transport);
        }
    }

    pub fn dns_warning(&mut self) {
        if let State::Connected {
            connection: Connection::Tun { dns_warning, .. },
            ..
        } = &mut self.state
        {
            *dns_warning = true;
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

    /// Decode one bounded status reply without echoing untrusted input.
    ///
    /// # Errors
    /// Rejects unsupported versions, malformed fields and invalid state combinations.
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
                && wire
                    .get("protocol")
                    .is_none_or(serde_json::Value::is_string)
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

    #[cfg(feature = "foreground")]
    pub(crate) fn decode_foreground(text: &str) -> Result<Self> {
        Self::decode_native(text, false)
    }

    #[cfg(feature = "foreground")]
    fn decode_native(text: &str, managed: bool) -> Result<Self> {
        let status = Self::decode(text)?;
        if let State::Connected {
            connection:
                Connection::Tun {
                    kill_switch,
                    dns,
                    dns_warning,
                    lan_dns_only,
                },
            ..
        } = status.state
        {
            ensure!(
                (managed || !kill_switch)
                    && matches!(dns, Dns::Default)
                    && !dns_warning
                    && !lan_dns_only,
                "Unexpected system tunnel settings in local status."
            );
        }
        Ok(status)
    }

    /// Decode a service snapshot using the same TUN policy as the native CLI.
    ///
    /// # Errors
    /// Rejects proxy state and unsupported DNS or kill switch claims.
    #[cfg(feature = "foreground")]
    pub fn decode_managed_tun(text: &str) -> Result<Self> {
        let status = Self::decode_native(text, true)?;
        ensure!(
            !matches!(
                status.state,
                State::Verifying { .. }
                    | State::Connected {
                        connection: Connection::Socks5 { .. },
                        ..
                    }
            ),
            "The VPN service only supports system tunnels."
        );
        Ok(status)
    }

    pub(crate) fn outcome(&self) -> Result<()> {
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

    /// Encode a bounded status for the platform control channel.
    ///
    /// # Errors
    /// Reports serialization failure or a reply exceeding the protocol limit.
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
            State::Connected {
                server,
                connection,
                protocol,
            } => {
                let mut text = format!("Connected to {server} · {connection}");
                if let Some(transport) = protocol {
                    text.push_str(" · ");
                    text.push_str(transport.name());
                }
                text
            }
        };
        if text.len() > MAX_REPLY_BYTES {
            return "Status unavailable.".into();
        }
        text
    }

    // Move the existing location to the next state. Missing location or an
    // invalid port cannot leave a previous connected state visible.
    fn transition(&mut self, next: impl FnOnce(Location) -> Option<State>) {
        let old = std::mem::replace(self, Status::unavailable());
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
            *self = Status::new(state);
        }
    }
}

// An unavailable snapshot is still useful to the GUI. Preserve the command
// failure so a caller that checks only the exit code also sees the problem.
/// Print a versioned status even when a query fails.
///
/// # Errors
/// Returns any query or output failure after attempting to write the snapshot.
pub fn write_json(result: Result<Status>, out: impl Write) -> Result<()> {
    write_json_version(result, json::Version::V1, out)
}

/// Project the local snapshot into the requested public format.
///
/// # Errors
/// Reports an unavailable snapshot or a write failure, preserving both causes.
pub fn write_json_version(
    result: Result<Status>,
    version: json::Version,
    out: impl Write,
) -> Result<()> {
    let (mut status, outcome) = match result {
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
    #[cfg(target_os = "macos")]
    {
        status.utun = None;
    }
    status.version = version.number();
    if version == json::Version::V1
        && let State::Connected { protocol, .. } = &mut status.state
    {
        *protocol = None;
    }
    json::reply(outcome, out, &status)
}
