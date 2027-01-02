//! Decode only the public CLI documents. Neither text output nor a child exit
//! can establish whether a tunnel is active.
use std::num::NonZeroU16;

use dexgram_core::{valid_country, valid_domain};
use serde::{Deserialize, de::DeserializeOwned};

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    System,
    Personal,
}

// Linux has independent accounts and simultaneous status sources. Both
// native modes share one personal login and one exclusive session.
pub const NATIVE: bool = cfg!(any(windows, target_os = "macos"));

impl Scope {
    pub fn account(self) -> Self {
        if NATIVE { Self::Personal } else { self }
    }

    pub fn flag(self) -> &'static str {
        match self {
            Self::System => "--system",
            Self::Personal => "--personal",
        }
    }

    pub fn label(self, t: &crate::language::Text) -> &'static str {
        match self {
            Self::System => t.system_vpn,
            Self::Personal => t.personal_proxy,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Auto,
    Http2,
    Http3,
}

impl Protocol {
    pub fn name(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Http2 => "http2",
            Self::Http3 => "http3",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "Auto",
            Self::Http2 => "HTTP/2",
            Self::Http3 => "HTTP/3",
        }
    }
}

#[derive(Clone, Deserialize)]
pub struct Location {
    pub country: String,
    pub city: Option<String>,
    pub domain: String,
}

impl Location {
    pub fn name(&self) -> &str {
        self.city
            .as_deref()
            .filter(|city| !city.is_empty())
            .unwrap_or(&self.domain)
    }

    pub fn matches(&self, lowercase: &str) -> bool {
        lowercase.is_empty()
            || self.country.to_ascii_lowercase().contains(lowercase)
            || self.domain.to_ascii_lowercase().contains(lowercase)
            || self
                .city
                .as_ref()
                .is_some_and(|city| city.to_lowercase().contains(lowercase))
    }

    fn valid(&self) -> bool {
        valid_country(&self.country)
            && valid_domain(&self.domain)
            && self
                .city
                .as_ref()
                .is_none_or(|city| !city.chars().any(char::is_control))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Dns {
    Default,
    Custom,
}

#[derive(Deserialize)]
#[serde(
    tag = "mode",
    rename_all = "lowercase",
    rename_all_fields = "camelCase"
)]
pub enum Connection {
    Tun {
        kill_switch: bool,
        dns: Dns,
        dns_warning: bool,
        lan_dns_only: bool,
    },
    Socks5 {
        port: NonZeroU16,
    },
}

#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum Status {
    Disconnected,
    Connecting {
        server: Option<Location>,
    },
    Verifying {
        server: Location,
        port: NonZeroU16,
    },
    Connected {
        server: Location,
        connection: Connection,
        protocol: Option<Protocol>,
    },
    Recovering {
        server: Location,
    },
    Stopping,
    Unavailable {
        // Only the local CLI adapter may attach a process failure.
        #[serde(skip)]
        cause: Option<Failure>,
    },
}

impl Status {
    pub const UNKNOWN: Self = Self::Unavailable { cause: None };

    pub const fn failure(&self) -> Option<Failure> {
        match self {
            Self::Unavailable { cause } => *cause,
            _ => None,
        }
    }

    pub fn label(&self, t: &crate::language::Text) -> &'static str {
        match self {
            Self::Connected { .. } => t.connected,
            Self::Connecting { .. } => t.connecting,
            Self::Verifying { .. } => t.verifying,
            Self::Recovering { .. } => t.recovering,
            Self::Stopping => t.disconnecting,
            Self::Disconnected => t.disconnected,
            Self::Unavailable { .. } => t.unknown_status,
        }
    }

    pub fn location(&self) -> Option<&Location> {
        match self {
            Self::Connected { server, .. }
            | Self::Verifying { server, .. }
            | Self::Recovering { server } => Some(server),
            Self::Connecting { server } => server.as_ref(),
            Self::Disconnected | Self::Stopping | Self::Unavailable { .. } => None,
        }
    }

    pub fn active(&self) -> bool {
        !matches!(self, Self::Disconnected | Self::Unavailable { .. })
    }

    pub fn decode(success: bool, output: &[u8]) -> Self {
        if !success {
            return Self::UNKNOWN;
        }
        let status = match document::<Self>(2, output) {
            Ok(status) => status,
            Err(error) => return Self::Unavailable { cause: Some(error) },
        };
        if !status.valid_shape(output)
            || status.location().is_some_and(|location| !location.valid())
            || matches!(
                status,
                Self::Connected {
                    protocol: Some(Protocol::Auto),
                    ..
                } | Self::Connected {
                    connection: Connection::Tun {
                        kill_switch: false,
                        lan_dns_only: true,
                        ..
                    },
                    ..
                }
            )
        {
            return Self::Unavailable {
                cause: Some(Failure::InvalidResponse),
            };
        }
        status
    }

    // Serde accepts some enum indices and positional records. Check the
    // original shape too, while the typed decode above catches duplicate keys.
    fn valid_shape(&self, output: &[u8]) -> bool {
        let Ok(wire) = serde_json::from_slice::<serde_json::Value>(output) else {
            return false;
        };
        if !wire["state"].is_string() {
            return false;
        }
        let server = wire.get("server");
        if self.location().is_some() != server.is_some()
            || server.is_some_and(|server| server.get("city").is_none())
        {
            return false;
        }
        let connection = wire.get("connection");
        if matches!(self, Self::Connected { .. }) {
            connection.is_some_and(|value| {
                value["mode"].is_string()
                    && value.get("dns").is_none_or(serde_json::Value::is_string)
            }) && wire
                .get("protocol")
                .is_none_or(serde_json::Value::is_string)
        } else {
            connection.is_none() && wire.get("protocol").is_none()
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Storage {
    File,
    Keyring,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Tun,
    Socks5,
}

#[derive(Deserialize)]
#[serde(
    tag = "account",
    rename_all = "lowercase",
    rename_all_fields = "camelCase"
)]
pub enum Profile {
    Configured {
        storage: Storage,
        protocol_preference: Protocol,
        mode: Option<Mode>,
    },
    Missing {
        protocol_preference: Option<Protocol>,
    },
    Unavailable {
        #[serde(skip)]
        cause: Option<Failure>,
    },
}

impl Profile {
    pub fn protocol(&self) -> Option<Protocol> {
        match self {
            Self::Configured {
                protocol_preference,
                ..
            } => Some(*protocol_preference),
            Self::Missing {
                protocol_preference,
            } => *protocol_preference,
            Self::Unavailable { .. } => None,
        }
    }

    pub fn decode(scope: Scope, output: &[u8]) -> Self {
        #[derive(Deserialize)]
        struct Scoped {
            scope: Scope,
            #[serde(flatten)]
            profile: Profile,
        }
        let invalid = Self::Unavailable {
            cause: Some(Failure::InvalidResponse),
        };
        let Ok(data) = document::<Scoped>(1, output) else {
            return invalid;
        };
        match (scope, data.profile) {
            (expected, _) if expected != data.scope => invalid,
            (
                Scope::System,
                Self::Configured { mode: None, .. }
                | Self::Configured {
                    storage: Storage::Keyring,
                    ..
                },
            )
            | (Scope::Personal, Self::Configured { mode: Some(_), .. }) => invalid,
            (_, profile) => profile,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Server {
    #[serde(flatten)]
    pub location: Location,
    pub load_rate: u8,
    pub premium_only: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Failure {
    #[cfg(not(target_os = "linux"))]
    #[serde(skip)]
    Removal,
    AccountMissing,
    AccountRejected,
    NoMatchingServers,
    Unavailable,
    #[serde(skip)]
    InvalidResponse,
    #[serde(skip)]
    Timeout,
    #[serde(skip)]
    Authorization,
    #[serde(skip)]
    NotInstalled,
    #[serde(skip)]
    Launch(std::io::ErrorKind),
    #[serde(skip)]
    Cleanup,
    #[serde(skip)]
    InvalidNumber,
}

pub fn catalog(success: bool, output: &[u8]) -> Result<Vec<Server>, Failure> {
    #[derive(Deserialize)]
    struct Catalog {
        servers: Option<Vec<Server>>,
        error: Option<Failure>,
    }
    let response: Catalog = document(2, output)?;
    match (success, response.servers, response.error) {
        (false, None, Some(error)) => Err(error),
        (true, Some(servers), None)
            if !servers.is_empty()
                && servers.iter().all(|server| {
                    server.location.valid()
                        && server.location.city.is_some()
                        && server.load_rate <= 100
                }) =>
        {
            Ok(servers)
        }
        _ => Err(Failure::InvalidResponse),
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Policy {
    Blocked,
    Bootstrap,
    Api,
    Connecting,
    Connected,
}

#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum Rules {
    Absent,
    Installed { policy: Policy, exclusions: bool },
    Unavailable,
}

#[derive(Deserialize)]
pub struct Lockdown {
    pub enabled: bool,
}

/// Check the version before deserializing the payload. Unknown additional
/// fields are allowed, incomplete lines and trailing documents are not.
pub fn document<T: DeserializeOwned>(version: u8, output: &[u8]) -> Result<T, Failure> {
    #[derive(Deserialize)]
    struct Header {
        version: u8,
    }
    let Some(output) = output.strip_suffix(b"\n") else {
        return Err(Failure::InvalidResponse);
    };
    if output.contains(&b'\n')
        || !matches!(serde_json::from_slice::<Header>(output), Ok(header) if header.version == version)
    {
        return Err(Failure::InvalidResponse);
    }
    serde_json::from_slice(output).map_err(|_| Failure::InvalidResponse)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_complete_successful_snapshot_can_report_disconnected() {
        let valid = b"{\"version\":2,\"state\":\"disconnected\",\"future\":true}\n";
        assert!(matches!(Status::decode(true, valid), Status::Disconnected));
        assert!(matches!(
            Status::decode(false, valid),
            Status::Unavailable { .. }
        ));
        for invalid in [
            &valid[..valid.len() - 1],
            b"{\"version\":3,\"state\":\"disconnected\"}\n",
            b"{\"version\":2,\"state\":\"new\"}\n",
            b"{\"version\":2,\"state\":\"connected\"}\n",
            b"{\"version\":2,\"state\":0}\n",
            b"{\"version\":2,\"state\":\"disconnected\",\"state\":\"connected\"}\n",
            b"{\"version\":2,\"state\":\"disconnected\",\"connection\":{\"mode\":\"tun\"}}\n",
            b"{\"version\":2,\"state\":\"disconnected\"}{}\n",
            b"Disconnected.\n",
        ] {
            assert!(matches!(
                Status::decode(true, invalid),
                Status::Unavailable {
                    cause: Some(Failure::InvalidResponse)
                }
            ));
        }
    }

    #[test]
    fn connected_requires_a_supported_connection_and_valid_server() {
        let status = r#"{"version":2,"state":"connected","server":{"country":"CA","city":null,"domain":"ca.test"},"connection":{"mode":"socks5","port":1080},"protocol":"http3"}"#;
        let decode = |s: &str| Status::decode(true, format!("{s}\n").as_bytes());
        let valid = decode(status);
        assert!(matches!(valid, Status::Connected { .. }));
        assert_eq!(valid.location().unwrap().name(), "ca.test");
        for (from, to) in [
            ("socks5", "other"),
            ("1080", "0"),
            ("ca.test", "../bad"),
            ("http3", "auto"),
        ] {
            assert!(matches!(
                decode(&status.replace(from, to)),
                Status::Unavailable { .. }
            ));
        }
        for (from, to) in [
            ("\"http3\"", "2"),
            ("\"socks5\"", "1"),
            ("\"city\":null,", ""),
            (
                r#"{"country":"CA","city":null,"domain":"ca.test"}"#,
                r#"["CA",null,"ca.test"]"#,
            ),
        ] {
            assert!(
                matches!(
                    decode(&status.replace(from, to)),
                    Status::Unavailable { .. }
                ),
                "{from}"
            );
        }
    }

    #[test]
    fn a_profile_for_another_scope_is_never_used() {
        let data = b"{\"version\":1,\"scope\":\"personal\",\"account\":\"missing\",\"protocolPreference\":\"http2\"}\n";
        assert!(matches!(
            Profile::decode(Scope::System, data),
            Profile::Unavailable {
                cause: Some(Failure::InvalidResponse)
            }
        ));
        assert!(Profile::decode(Scope::Personal, data).protocol() == Some(Protocol::Http2));
    }

    #[test]
    fn catalog_requires_an_explicit_result_and_preserves_accented_cities() {
        let data = r#"{"version":2,"servers":[{"country":"CA","city":"Québec","domain":"qc.test","premiumOnly":true,"loadRate":100}]}"#;
        let line = format!("{data}\n");
        let servers = catalog(true, line.as_bytes()).unwrap();
        assert!(servers[0].location.matches("québ"));
        assert!(servers[0].location.matches("qc.test"));
        assert!(servers[0].location.matches("ca"));
        assert!(catalog(false, line.as_bytes()).is_err());
        assert!(catalog(true, line.replace("100", "101").as_bytes()).is_err());
        let denied = b"{\"version\":2,\"error\":\"accountRejected\"}\n";
        assert!(matches!(
            catalog(false, denied),
            Err(Failure::AccountRejected)
        ));
        assert!(matches!(
            catalog(true, denied),
            Err(Failure::InvalidResponse)
        ));
    }
}
