//! Shared TrustTunnel TOML schema. Each platform supplies the listener and transport.
use anyhow::Result;
use dexgram_core::Access;
use serde::Serialize;
use zeroize::Zeroizing;

#[derive(Serialize)]
struct Settings<'a> {
    loglevel: LogLevel,
    vpn_mode: &'static str,
    killswitch_enabled: bool,
    exclusions: [&'static str; 0],
    endpoint: Endpoint<'a>,
    listener: Listener,
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Info,
    Debug,
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Listener {
    Socks {
        address: String,
    },
    Tun {
        device_name: &'static str,
        included_routes: [&'static str; 2],
        excluded_routes: [&'static str; 6],
        change_system_dns: bool,
    },
}

#[derive(Serialize)]
struct Endpoint<'a> {
    hostname: &'a str,
    addresses: Vec<String>,
    username: &'a str,
    password: &'a str,
    upstream_protocol: &'static str,
    skip_verification: bool,
    has_ipv6: bool,
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    dns_upstreams: &'a [String],
}

impl Listener {
    /// Route public traffic and use TrustTunnel's system DNS integration.
    pub fn tun(device_name: &'static str) -> Self {
        Self::Tun {
            device_name,
            included_routes: ["0.0.0.0/0", "2000::/3"],
            excluded_routes: [
                "0.0.0.0/8",
                "10.0.0.0/8",
                "169.254.0.0/16",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "224.0.0.0/3",
            ],
            change_system_dns: true,
        }
    }

    pub fn socks(port: u16) -> Self {
        Self::Socks {
            address: format!("127.0.0.1:{port}"),
        }
    }
}

/// Serialize the selected gateway and credentials for the engine only.
///
/// # Errors
/// Reports serialization failures without exposing the configuration.
pub fn settings(
    access: &Access,
    listener: Listener,
    ipv4_only: bool,
    dns: &[String],
    loglevel: LogLevel,
) -> Result<Zeroizing<String>> {
    let config = Settings {
        loglevel,
        vpn_mode: "general",
        killswitch_enabled: true,
        exclusions: [],
        endpoint: Endpoint {
            hostname: &access.server().domain,
            addresses: access.server().addresses(ipv4_only),
            username: access.username(),
            password: access.password(),
            upstream_protocol: "http2",
            skip_verification: false,
            has_ipv6: true,
            dns_upstreams: if matches!(listener, Listener::Tun { .. }) {
                dns
            } else {
                &[]
            },
        },
        listener,
    };
    toml::to_string(&config)
        .map(Zeroizing::new)
        .map_err(|_| anyhow::anyhow!("Cannot generate the TrustTunnel configuration."))
}
