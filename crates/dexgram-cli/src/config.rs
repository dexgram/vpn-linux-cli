use std::fs::{File, Permissions};
use std::io::{Seek, Write};
use std::os::unix::fs::PermissionsExt;

use anyhow::{Context, Result};
use dexgram_core::Access;
use rustix::fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create};
use serde::Serialize;
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Verify traffic, then stop the engine. Port 0 lets Linux choose the port.
    Check(u16),
    Socks(u16),
    Tun,
}

#[derive(Serialize)]
struct Settings<'a> {
    loglevel: &'static str,
    vpn_mode: &'static str,
    killswitch_enabled: bool,
    exclusions: [&'static str; 0],
    endpoint: Endpoint<'a>,
    listener: Listener,
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum Listener {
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

fn settings(
    access: &Access,
    mode: Mode,
    ipv4_only: bool,
    dns: &[String],
) -> Result<Zeroizing<String>> {
    let listener = match mode {
        Mode::Socks(port) | Mode::Check(port) => Listener::Socks {
            address: format!("127.0.0.1:{port}"),
        },
        Mode::Tun => Listener::Tun {
            device_name: crate::firewall::INTERFACE,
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
        },
    };
    let config = Settings {
        // The engine only reports per-family probe details at debug
        // level. The log readers only emit predefined messages.
        loglevel: if matches!(mode, Mode::Check(_)) {
            "debug"
        } else {
            "info"
        },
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
            dns_upstreams: if mode == Mode::Tun { dns } else { &[] },
        },
        listener,
    };
    toml::to_string(&config)
        .map(Zeroizing::new)
        .map_err(|_| anyhow::anyhow!("Cannot generate the TrustTunnel configuration."))
}

pub fn memory_file(access: &Access, mode: Mode, ipv4_only: bool, dns: &[String]) -> Result<File> {
    sealed_input(settings(access, mode, ipv4_only, dns)?.as_bytes())
}

// Prepare all input before spawning a helper. A full input pipe must never
// prevent the supervisor from draining output or enforcing its deadline.
pub(super) fn sealed_input(data: &[u8]) -> Result<File> {
    let fd = memfd_create(
        "dexgram-vpn",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )
    .context("The kernel must allow memfd_create for in-memory configuration.")?;
    let mut file = File::from(fd);
    file.set_permissions(Permissions::from_mode(0o600))?;
    file.write_all(data)?;
    file.rewind()?;
    fcntl_add_seals(
        &file,
        SealFlags::WRITE | SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL,
    )?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::test_access;
    use std::io::Read;

    #[test]
    fn socks_configuration_is_private_and_escaped() {
        let access = test_access();
        let mut file = memory_file(&access, Mode::Socks(19876), false, &[]).unwrap();
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        assert!(file.write_all(b"mutation").is_err());
        let mut text = String::new();
        file.read_to_string(&mut text).unwrap();
        let doc = text.parse::<toml::Table>().unwrap();
        assert_eq!(doc["loglevel"].as_str(), Some("info"));
        assert_eq!(doc["killswitch_enabled"].as_bool(), Some(true));
        let endpoint = &doc["endpoint"];
        assert_eq!(endpoint["hostname"].as_str(), Some("paris.test"));
        assert_eq!(endpoint["upstream_protocol"].as_str(), Some("http2"));
        assert_eq!(endpoint["skip_verification"].as_bool(), Some(false));
        assert_eq!(endpoint["addresses"].as_array().unwrap().len(), 2);
        assert_eq!(endpoint["username"].as_str(), Some(access.username()));
        assert_eq!(endpoint["password"].as_str(), Some(access.password()));
        assert!(endpoint.get("hash").is_none());
        assert!(endpoint.get("dns_upstreams").is_none());
        assert_eq!(
            doc["listener"]["socks"]["address"].as_str(),
            Some("127.0.0.1:19876")
        );
        assert!(doc["listener"].get("tun").is_none());
    }

    #[test]
    fn only_a_short_check_collects_detailed_engine_events() {
        let text = settings(&test_access(), Mode::Check(19876), true, &[]).unwrap();
        let doc = text.parse::<toml::Table>().unwrap();
        assert_eq!(doc["loglevel"].as_str(), Some("debug"));
        assert_eq!(doc["endpoint"]["skip_verification"].as_bool(), Some(false));
        assert_eq!(doc["endpoint"]["addresses"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn tun_and_ipv4_only_are_independent() {
        let text = settings(
            &test_access(),
            Mode::Tun,
            true,
            &["tls://dns.example".into()],
        )
        .unwrap();
        let doc = text.parse::<toml::Table>().unwrap();
        assert!(doc["listener"].get("socks").is_none());
        let tun = &doc["listener"]["tun"];
        assert_eq!(tun["device_name"].as_str(), Some("dexgram0"));
        assert_eq!(
            doc["endpoint"]["dns_upstreams"][0].as_str(),
            Some("tls://dns.example")
        );
        assert_eq!(tun["change_system_dns"].as_bool(), Some(true));
        assert_eq!(tun["included_routes"].as_array().unwrap().len(), 2);
        let expected = r#"
            device_name = "dexgram0"
            included_routes = ["0.0.0.0/0", "2000::/3"]
            excluded_routes = [
                "0.0.0.0/8", "10.0.0.0/8", "169.254.0.0/16",
                "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3",
            ]
            change_system_dns = true
        "#;
        assert_eq!(
            tun.as_table().unwrap(),
            &expected.parse::<toml::Table>().unwrap()
        );
        assert_eq!(doc["endpoint"]["addresses"].as_array().unwrap().len(), 1);
    }
}
